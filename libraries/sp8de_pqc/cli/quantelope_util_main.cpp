// SPDX-License-Identifier: Apache-2.0
// Quantelope v1.0 Command-Line PQC Utility (`quantelope-util pqc ...`).
// Enforces Zero-Key-Visibility (`HR-01`): private seeds are written exclusively to mode-0600 files
// and NEVER printed to stdout or accepted on CLI `argv`.

#include "quantelope/pqc_core.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <string>

#if !defined(_WIN32)
  #include <sys/stat.h>
#endif

namespace {

std::string hex_encode(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2U);
    for (size_t i = 0U; i < len; ++i) {
        out.push_back(HEX[(data[i] >> 4U) & 0x0FU]);
        out.push_back(HEX[data[i] & 0x0FU]);
    }
    return out;
}

bool hex_decode(const std::string& hex, std::vector<uint8_t>& out) {
    if ((hex.size() % 2U) != 0U) return false;
    out.resize(hex.size() / 2U);
    for (size_t i = 0U; i < out.size(); ++i) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nib(hex[2U * i]);
        const int lo = nib(hex[2U * i + 1U]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    using namespace quantelope::pqc;

    if (argc == 2 && (std::string(argv[1]) == "version" || std::string(argv[1]) == "--version")) {
        std::cout << "quantelope-util v1.0.3-quantelope-pqc (FIPS 204 ML-DSA-65 + Savanna 0x5051 Dual-QC)\n";
        return 0;
    }

    if (argc < 3 || std::string(argv[1]) != "pqc") {
        std::cerr << "Quantelope v1.0 PQC Utility (Zero-Key-Visibility HR-01)\n"
                  << "Usage:\n"
                  << "  quantelope-util pqc create-key --seal-file <path> [--finalizer-u64 <u64>]\n"
                  << "  quantelope-util pqc verify-tx --pub <PUB_MLDSA65_...> --digest-hex <64hex> --sig <SIG_MLDSA65_...>\n";
        return 2;
    }

    const std::string sub = argv[2];
    if (sub == "create-key") {
        std::string seal_file;
        uint64_t fin_u64 = 0ULL;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--seal-file" && i + 1 < argc) {
                seal_file = argv[++i];
            } else if (a == "--finalizer-u64" && i + 1 < argc) {
                fin_u64 = std::strtoull(argv[++i], nullptr, 10);
            } else {
                std::cerr << "Unknown or forbidden CLI option: " << a << "\n";
                return 30;
            }
        }
        if (seal_file.empty()) {
            std::cerr << "CRITICAL: --seal-file is mandatory (private seeds are never printed to console, HR-01)\n";
            return 30;
        }

        std::random_device rd;
        Bytes32 xi{};
        for (size_t i = 0U; i < 32U; i += 4U) {
            const uint32_t r = rd();
            xi[i + 0U] = static_cast<uint8_t>(r & 0xFFU);
            xi[i + 1U] = static_cast<uint8_t>((r >> 8U) & 0xFFU);
            xi[i + 2U] = static_cast<uint8_t>((r >> 16U) & 0xFFU);
            xi[i + 3U] = static_cast<uint8_t>((r >> 24U) & 0xFFU);
        }

        RawMldsa65Pk pk{};
        RawMldsa65Sk sk{};
        PubKeyCommit33 commit{};
        if (!generate_keypair_from_seed(xi, pk, sk, commit)) {
            std::cerr << "ML-DSA-65 keygen failed\n";
            return 1;
        }

        {
            std::ofstream ofs(seal_file, std::ios::binary | std::ios::trunc);
            if (!ofs) {
                std::cerr << "Failed writing sealed key file: " << seal_file << "\n";
                return 1;
            }
            ofs.write(reinterpret_cast<const char*>(xi.data()), static_cast<std::streamsize>(xi.size()));
        }
#if !defined(_WIN32)
        ::chmod(seal_file.c_str(), 0600);
#endif
        std::memset(xi.data(), 0, xi.size());

        std::cout << "Public Key Commitment : " << format_pub_mldsa65(commit) << "\n";
        std::cout << "Raw PK Bytes          : " << MLDSA65_RAW_PK_BYTES << "\n";
        if (fin_u64 != 0ULL) {
            RawMldsa65Sig pop{};
            if (!prove_pq_finalizer_pop(fin_u64, pk, sk, pop)) {
                std::cerr << "PoP generation failed\n";
                return 1;
            }
            std::cout << "Finalizer PoP Prefix  : " << hex_encode(pop.data(), 16U) << "...\n";
        }
        std::memset(sk.data(), 0, sk.size());
        return 0;
    }

    if (sub == "verify-tx") {
        std::string pub_str, dig_hex, sig_str;
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--pub" && i + 1 < argc) pub_str = argv[++i];
            else if (a == "--digest-hex" && i + 1 < argc) dig_hex = argv[++i];
            else if (a == "--sig" && i + 1 < argc) sig_str = argv[++i];
        }
        PubKeyCommit33 expected_pub{};
        SigWitness5262 wit{};
        std::vector<uint8_t> dig_vec;
        if (!parse_pub_mldsa65(pub_str, expected_pub) ||
            !parse_sig_mldsa65(sig_str, wit) ||
            !hex_decode(dig_hex, dig_vec) ||
            dig_vec.size() != 32U) {
            std::cerr << "Invalid inputs for verify-tx\n";
            return 1;
        }
        Bytes32 dig{};
        std::memcpy(dig.data(), dig_vec.data(), 32U);
        PubKeyCommit33 recovered{};
        if (!recover_pubkey_commitment(wit, dig, recovered) || recovered != expected_pub) {
            std::cout << "{\"verified\": false}\n";
            return 50;
        }
        std::cout << "{\"verified\": true, \"pub\": \"" << pub_str << "\"}\n";
        return 0;
    }

    std::cerr << "Unsupported pqc subcommand: " << sub << "\n";
    return 2;
}
