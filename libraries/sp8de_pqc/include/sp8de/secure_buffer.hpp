// SPDX-License-Identifier: Apache-2.0
// SP8DE Memory-Hardened Enclave Buffer (`secure_buffer.hpp`).
// Provides non-copyable RAII secret storage backed by OS page locking (`VirtualLock` / `mlock`),
// core-dump exclusion (`MADV_DONTDUMP` on Linux), deterministic non-elided zeroization
// (`SecureZeroMemory` / `explicit_bzero` / volatile barrier), and constant-time equality.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#elif !defined(__wasm__) && !defined(__EMSCRIPTEN__)
  #include <sys/mman.h>
  #include <unistd.h>
#endif

namespace sp8de::enclave {

inline void secure_zero(void* ptr, size_t len) noexcept {
    if (ptr == nullptr || len == 0U) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#elif defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    explicit_bzero(ptr, len);
#else
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len-- > 0U) {
        *p++ = 0U;
    }
#endif
}

// Constant-time byte comparison (`0` timing variance on prefix mismatch).
inline bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len) noexcept {
    if (a == nullptr || b == nullptr) {
        return false;
    }
    volatile uint8_t diff = 0U;
    for (size_t i = 0U; i < len; ++i) {
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
    }
    return diff == 0U;
}

template <size_t N>
class SecureBuffer {
public:
    SecureBuffer() noexcept : locked_(false) {
        secure_zero(buf_.data(), N);
        lock_memory();
    }

    explicit SecureBuffer(const uint8_t* src) noexcept : SecureBuffer() {
        if (src != nullptr) {
            std::memcpy(buf_.data(), src, N);
        }
    }

    ~SecureBuffer() noexcept {
        secure_zero(buf_.data(), N);
        unlock_memory();
    }

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept : locked_(false) {
        lock_memory();
        std::memcpy(buf_.data(), other.buf_.data(), N);
        secure_zero(other.buf_.data(), N);
    }

    SecureBuffer& operator=(SecureBuffer&& other) noexcept {
        if (this != &other) {
            std::memcpy(buf_.data(), other.buf_.data(), N);
            secure_zero(other.buf_.data(), N);
        }
        return *this;
    }

    uint8_t* data() noexcept { return buf_.data(); }
    const uint8_t* data() const noexcept { return buf_.data(); }
    constexpr size_t size() const noexcept { return N; }
    bool is_locked() const noexcept { return locked_; }

    void wipe() noexcept { secure_zero(buf_.data(), N); }

private:
    alignas(64) std::array<uint8_t, N> buf_{};
    bool locked_;

    void lock_memory() noexcept {
#if defined(_WIN32)
        locked_ = (VirtualLock(buf_.data(), N) != 0);
#elif defined(_POSIX_MEMLOCK_RANGE) || defined(__linux__) || defined(__APPLE__)
        locked_ = (mlock(buf_.data(), N) == 0);
  #if defined(MADV_DONTDUMP)
        (void)madvise(buf_.data(), N, MADV_DONTDUMP);
  #endif
#else
        locked_ = false;
#endif
    }

    void unlock_memory() noexcept {
        if (!locked_) return;
#if defined(_WIN32)
        (void)VirtualUnlock(buf_.data(), N);
#elif defined(_POSIX_MEMLOCK_RANGE) || defined(__linux__) || defined(__APPLE__)
        (void)munlock(buf_.data(), N);
#endif
        locked_ = false;
    }
};

} // namespace sp8de::enclave
