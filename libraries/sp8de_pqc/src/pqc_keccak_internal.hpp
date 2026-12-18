// SPDX-License-Identifier: Apache-2.0
// Internal FIPS 202 Keccak-f[1600] (streaming SHA3/SHAKE) & FIPS 180-4 SHA-256 helpers
// shared across `sp8de_pqc.cpp`, `sp8de_mldsa.cpp`, and `sp8de_wots_ratchet.cpp`.

#pragma once

#include "sp8de/secure_buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace sp8de::pqc_detail {

inline uint64_t rotl64(uint64_t x, unsigned n) noexcept {
    return (x << n) | (x >> (64U - n));
}

inline uint32_t rotr32(uint32_t x, unsigned n) noexcept {
    return (x >> n) | (x << (32U - n));
}

inline void keccak_f1600(uint64_t st[25]) noexcept {
    static constexpr uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };
    static constexpr unsigned RHO[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
    };
    static constexpr size_t PI_LANE[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
    };

    for (size_t round = 0; round < 24U; ++round) {
        uint64_t bc[5];
        for (size_t i = 0; i < 5U; ++i) {
            bc[i] = st[i] ^ st[i + 5U] ^ st[i + 10U] ^ st[i + 15U] ^ st[i + 20U];
        }
        for (size_t i = 0; i < 5U; ++i) {
            const uint64_t t = bc[(i + 4U) % 5U] ^ rotl64(bc[(i + 1U) % 5U], 1U);
            for (size_t j = 0; j < 25U; j += 5U) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (size_t i = 0; i < 24U; ++i) {
            const size_t j = PI_LANE[i];
            const uint64_t tmp = st[j];
            st[j] = rotl64(t, RHO[i]);
            t = tmp;
        }
        for (size_t j = 0; j < 25U; j += 5U) {
            for (size_t i = 0; i < 5U; ++i) bc[i] = st[j + i];
            for (size_t i = 0; i < 5U; ++i) {
                st[j + i] ^= (~bc[(i + 1U) % 5U]) & bc[(i + 2U) % 5U];
            }
        }
        st[0] ^= RC[round];
    }
}

struct ScopeZero {
    void*  ptr;
    size_t len;
    ScopeZero(void* p, size_t n) noexcept : ptr(p), len(n) {}
    ScopeZero(const ScopeZero&) = delete;
    ScopeZero& operator=(const ScopeZero&) = delete;
    ~ScopeZero() noexcept {
        if (ptr != nullptr && len > 0U) {
            sp8de::enclave::secure_zero(ptr, len);
        }
    }
};

using SecretWipeGuard = ScopeZero;

struct KeccakSponge {
    uint64_t st[25] = {0};
    uint8_t  buf[200] = {0};
    size_t   rate = 136U;
    size_t   pos = 0U;
    size_t   sq_pos = 0U;
    bool     finalized = false;

    static constexpr bool is_valid_rate(size_t r) noexcept {
        return r >= 8U && r <= 200U && (r % 8U) == 0U;
    }

    static constexpr size_t sanitize_rate(size_t r) noexcept {
        return is_valid_rate(r) ? r : 136U;
    }

    explicit KeccakSponge(size_t rate_bytes = 136U) noexcept
        : rate(sanitize_rate(rate_bytes)) {}

    ~KeccakSponge() noexcept {
        sp8de::enclave::secure_zero(st, sizeof(st));
        sp8de::enclave::secure_zero(buf, sizeof(buf));
    }

    void reset(size_t rate_bytes) noexcept {
        sp8de::enclave::secure_zero(st, sizeof(st));
        sp8de::enclave::secure_zero(buf, sizeof(buf));
        rate = sanitize_rate(rate_bytes);
        pos = 0U;
        sq_pos = 0U;
        finalized = false;
    }

    void absorb_block(const uint8_t* blk) noexcept {
        if (blk == nullptr || !is_valid_rate(rate)) return;
        uint64_t lane = 0;
        SecretWipeGuard z_lane(&lane, sizeof(lane));
        for (size_t i = 0; i < rate / 8U; ++i) {
            std::memcpy(&lane, blk + i * 8U, 8U);
            st[i] ^= lane;
        }
        keccak_f1600(st);
    }

    void absorb(const uint8_t* in, size_t len) noexcept {
        if (in == nullptr || len == 0U || finalized || !is_valid_rate(rate) || pos >= rate) return;
        size_t off = 0U;
        if (pos > 0U) {
            const size_t take = (rate - pos < len) ? (rate - pos) : len;
            std::memcpy(buf + pos, in, take);
            pos += take;
            off += take;
            if (pos == rate) {
                absorb_block(buf);
                pos = 0U;
            }
        }
        while (len >= rate && off <= len - rate) {
            std::memcpy(buf, in + off, rate);
            absorb_block(buf);
            off += rate;
        }
        if (off < len) {
            std::memcpy(buf + pos, in + off, len - off);
            pos += (len - off);
        }
    }

    void absorb_u8(uint8_t b) noexcept { absorb(&b, 1U); }

    void finalize(uint8_t delim) noexcept {
        if (finalized || !is_valid_rate(rate) || pos >= rate) return;
        std::memset(buf + pos, 0, rate - pos);
        buf[pos] ^= delim;
        buf[rate - 1U] ^= 0x80U;
        absorb_block(buf);
        pos = 0U;
        sq_pos = 0U;
        finalized = true;
    }

    void squeeze(uint8_t* out, size_t out_len) noexcept {
        if (out == nullptr || out_len == 0U || !is_valid_rate(rate) || sq_pos > rate) return;
        if (!finalized) finalize(0x1FU);
        size_t written = 0U;
        const uint8_t* st_bytes = reinterpret_cast<const uint8_t*>(st);
        while (written < out_len) {
            if (sq_pos == rate) {
                keccak_f1600(st);
                sq_pos = 0U;
            }
            const size_t avail = rate - sq_pos;
            const size_t chunk = (out_len - written < avail) ? (out_len - written) : avail;
            std::memcpy(out + written, st_bytes + sq_pos, chunk);
            written += chunk;
            sq_pos += chunk;
        }
    }
};

inline void sha3_256(const uint8_t* in, size_t len, uint8_t out[32]) noexcept {
    KeccakSponge sp(136U);
    sp.absorb(in, len);
    sp.finalize(0x06U);
    sp.squeeze(out, 32U);
}

inline void sha3_512(const uint8_t* in, size_t len, uint8_t out[64]) noexcept {
    KeccakSponge sp(72U);
    sp.absorb(in, len);
    sp.finalize(0x06U);
    sp.squeeze(out, 64U);
}

inline void shake128(const uint8_t* in, size_t len, uint8_t* out, size_t out_len) noexcept {
    KeccakSponge sp(168U);
    sp.absorb(in, len);
    sp.finalize(0x1FU);
    sp.squeeze(out, out_len);
}

inline void shake256(const uint8_t* in, size_t len, uint8_t* out, size_t out_len) noexcept {
    KeccakSponge sp(136U);
    sp.absorb(in, len);
    sp.finalize(0x1FU);
    sp.squeeze(out, out_len);
}

// Cleanroom FIPS 180-4 SHA-256 (matching Antelope eosio::sha256 bit-for-bit)
struct Sha256 {
    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    uint8_t  buf[64] = {0};
    size_t   buf_len = 0U;
    uint64_t total_bytes = 0ULL;

    ~Sha256() noexcept {
        sp8de::enclave::secure_zero(h, sizeof(h));
        sp8de::enclave::secure_zero(buf, sizeof(buf));
    }

    void compress(const uint8_t blk[64]) noexcept {
        static constexpr uint32_t K[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
        };
        uint32_t w[64];
        SecretWipeGuard z_w(w, sizeof(w));
        for (size_t i = 0; i < 16U; ++i) {
            w[i] = (static_cast<uint32_t>(blk[4U * i]) << 24U) |
                   (static_cast<uint32_t>(blk[4U * i + 1U]) << 16U) |
                   (static_cast<uint32_t>(blk[4U * i + 2U]) << 8U) |
                   static_cast<uint32_t>(blk[4U * i + 3U]);
        }
        for (size_t i = 16; i < 64U; ++i) {
            const uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
            const uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0; i < 64U; ++i) {
            const uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            const uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* in, size_t len) noexcept {
        if (in == nullptr || len == 0U) return;
        total_bytes += len;
        size_t cur = buf_len & 63U;
        size_t off = 0U;
        if (cur > 0U) {
            const size_t space = 64U - cur;
            const size_t take = (space < len) ? space : len;
            std::memcpy(buf + cur, in, take);
            cur += take;
            off += take;
            if (cur == 64U) {
                compress(buf);
                cur = 0U;
            }
        }
        while (len >= 64U && off <= len - 64U) {
            std::memcpy(buf, in + off, 64U);
            compress(buf);
            off += 64U;
        }
        if (off < len) {
            std::memcpy(buf + cur, in + off, len - off);
            cur += (len - off);
        }
        buf_len = cur;
    }

    void update_str(const char* s) noexcept {
        update(reinterpret_cast<const uint8_t*>(s), std::strlen(s));
    }

    void update_u8(uint8_t v) noexcept { update(&v, 1U); }

    void update_le32(uint32_t v) noexcept {
        uint8_t b[4] = {
            static_cast<uint8_t>(v & 0xFFU),
            static_cast<uint8_t>((v >> 8U) & 0xFFU),
            static_cast<uint8_t>((v >> 16U) & 0xFFU),
            static_cast<uint8_t>((v >> 24U) & 0xFFU)
        };
        update(b, 4U);
    }

    void update_le64(uint64_t v) noexcept {
        uint8_t b[8];
        for (size_t i = 0; i < 8U; ++i) b[i] = static_cast<uint8_t>((v >> (8U * i)) & 0xFFULL);
        update(b, 8U);
    }

    void finalize(uint8_t out[32]) noexcept {
        const uint64_t bits = total_bytes * 8ULL;
        uint8_t pad = 0x80U;
        update(&pad, 1U);
        uint8_t zero[64] = {0};
        if (buf_len > 56U) {
            update(zero, 64U - buf_len);
        }
        if (buf_len < 56U) {
            update(zero, 56U - buf_len);
        }
        uint8_t len_be[8];
        for (size_t i = 0; i < 8U; ++i) {
            len_be[7U - i] = static_cast<uint8_t>((bits >> (8U * i)) & 0xFFULL);
        }
        update(len_be, 8U);
        for (size_t i = 0; i < 8U; ++i) {
            out[4U * i]      = static_cast<uint8_t>((h[i] >> 24U) & 0xFFU);
            out[4U * i + 1U] = static_cast<uint8_t>((h[i] >> 16U) & 0xFFU);
            out[4U * i + 2U] = static_cast<uint8_t>((h[i] >> 8U) & 0xFFU);
            out[4U * i + 3U] = static_cast<uint8_t>(h[i] & 0xFFU);
        }
    }
};

inline void sha256_32b(const uint8_t* in, size_t len, uint8_t out[32]) noexcept {
    Sha256 ctx;
    ctx.update(in, len);
    ctx.finalize(out);
}

} // namespace sp8de::pqc_detail
