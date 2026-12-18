// SPDX-License-Identifier: Apache-2.0
// Quantelope mode-0600 32-byte seed loader for non-argv file custody (HR-01).

#pragma once

#include <sp8de/secure_buffer.hpp>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <string>

#if !defined(_WIN32)
  #include <sys/stat.h>
#endif

namespace sp8de::enclave {

inline bool load_32b_seed_file(const char* path, SecureBuffer<32>& out_seed, std::string& err_msg) noexcept {
    if (path == nullptr || *path == '\0') {
        err_msg = "seed file path is empty";
        return false;
    }
#if !defined(_WIN32)
    struct stat st{};
    if (::stat(path, &st) != 0) {
        err_msg = std::string("cannot stat seed file '") + path + "': " + std::strerror(errno);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        err_msg = std::string("seed file '") + path + "' is not a regular file";
        return false;
    }
    if ((st.st_mode & 0077) != 0) {
        err_msg = std::string("seed file '") + path + "' has insecure permissions (require 0600/0400, no group/other bits)";
        return false;
    }
    if (st.st_size != 32) {
        err_msg = std::string("seed file '") + path + "' must be exactly 32 bytes";
        return false;
    }
#endif
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        err_msg = std::string("failed to open seed file '") + path + "'";
        return false;
    }
    const std::streamsize sz = ifs.tellg();
    if (sz != 32) {
        err_msg = std::string("seed file '") + path + "' must be exactly 32 bytes";
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    out_seed.wipe();
    if (!ifs.read(reinterpret_cast<char*>(out_seed.data()), 32) || ifs.gcount() != 32) {
        out_seed.wipe();
        err_msg = std::string("short read from seed file '") + path + "'";
        return false;
    }
    return true;
}

} // namespace sp8de::enclave
