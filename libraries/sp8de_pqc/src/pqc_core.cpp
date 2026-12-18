// SPDX-License-Identifier: Apache-2.0
// Quantelope v1.0 Single-Source Post-Quantum Core (`pqc_core.cpp`).

#include "quantelope/pqc_core.hpp"
#include "pqc_keccak_internal.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <thread>

namespace quantelope::pqc {

namespace {

// Cleanroom RFC 1320 / ISO/IEC 10118-3 RIPEMD-160 (strictly for Antelope 4-byte Base58 key/sig checksums,
// matching `fc::ripemd160` + `checksummed_data::calculate_checksum` bit-for-bit).
constexpr uint32_t rotl32(uint32_t x, unsigned n) noexcept {
    return (x << n) | (x >> (32U - n));
}

constexpr uint32_t rmd_f(unsigned j, uint32_t x, uint32_t y, uint32_t z) noexcept {
    if (j < 16U) return x ^ y ^ z;
    if (j < 32U) return (x & y) | (~x & z);
    if (j < 48U) return (x | ~y) ^ z;
    if (j < 64U) return (x & z) | (y & ~z);
    return x ^ (y | ~z);
}

constexpr uint32_t rmd_kl(unsigned j) noexcept {
    if (j < 16U) return 0x00000000U;
    if (j < 32U) return 0x5A827999U;
    if (j < 48U) return 0x6ED9EBA1U;
    if (j < 64U) return 0x8F1BBCDCU;
    return 0xA953FD4EU;
}

constexpr uint32_t rmd_kr(unsigned j) noexcept {
    if (j < 16U) return 0x50A28BE6U;
    if (j < 32U) return 0x5C4DD124U;
    if (j < 48U) return 0x6D703EF3U;
    if (j < 64U) return 0x7A6D76E9U;
    return 0x00000000U;
}

static constexpr uint8_t RMD_RL[80] = {
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
    3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
    1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
    4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13
};

static constexpr uint8_t RMD_RR[80] = {
    5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,
    6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
    15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
    8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
    12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11
};

static constexpr uint8_t RMD_SL[80] = {
    11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,
    7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
    11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
    11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
    9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6
};

static constexpr uint8_t RMD_SR[80] = {
    8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,
    9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
    9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
    15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
    8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11
};

void rmd160_compress(uint32_t state[5], const uint8_t block[64]) noexcept {
    uint32_t x[16];
    for (unsigned i = 0; i < 16U; ++i) {
        const size_t off = i * 4U;
        x[i] = static_cast<uint32_t>(block[off])
             | (static_cast<uint32_t>(block[off + 1U]) << 8U)
             | (static_cast<uint32_t>(block[off + 2U]) << 16U)
             | (static_cast<uint32_t>(block[off + 3U]) << 24U);
    }
    uint32_t al = state[0], bl = state[1], cl = state[2], dl = state[3], el = state[4];
    uint32_t ar = state[0], br = state[1], cr = state[2], dr = state[3], er = state[4];

    for (unsigned j = 0; j < 80U; ++j) {
        uint32_t tl = rotl32(al + rmd_f(j, bl, cl, dl) + x[RMD_RL[j]] + rmd_kl(j), RMD_SL[j]) + el;
        al = el; el = dl; dl = rotl32(cl, 10U); cl = bl; bl = tl;

        uint32_t tr = rotl32(ar + rmd_f(79U - j, br, cr, dr) + x[RMD_RR[j]] + rmd_kr(j), RMD_SR[j]) + er;
        ar = er; er = dr; dr = rotl32(cr, 10U); cr = br; br = tr;
    }
    const uint32_t t = state[1] + cl + dr;
    state[1] = state[2] + dl + er;
    state[2] = state[3] + el + ar;
    state[3] = state[4] + al + br;
    state[4] = state[0] + bl + cr;
    state[0] = t;
}

static constexpr char B58_CHARS[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

void append_le32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
}

void append_le64(std::vector<uint8_t>& buf, uint64_t v) {
    for (unsigned i = 0; i < 8U; ++i) {
        buf.push_back(static_cast<uint8_t>((v >> (8U * i)) & 0xFFU));
    }
}

void append_varuint32(std::vector<uint8_t>& buf, uint32_t v) {
    while (true) {
        uint8_t b = static_cast<uint8_t>(v & 0x7FU);
        v >>= 7U;
        if (v != 0U) {
            buf.push_back(static_cast<uint8_t>(b | 0x80U));
        } else {
            buf.push_back(b);
            break;
        }
    }
}

bool read_varuint32(const uint8_t* data, size_t len, size_t& pos, uint32_t& out) noexcept {
    uint64_t val = 0ULL;
    unsigned shift = 0U;
    for (unsigned i = 0; i < 5U; ++i) {
        if (pos >= len) return false;
        const uint8_t b = data[pos++];
        val |= static_cast<uint64_t>(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0U) {
            if (shift > 0U && b == 0U) return false; // Reject overlong non-canonical varuint32
            if (val > 0xFFFFFFFFULL) return false;
            out = static_cast<uint32_t>(val);
            return true;
        }
        shift += 7U;
    }
    return false;
}

bool read_le32(const uint8_t* data, size_t len, size_t& pos, uint32_t& out) noexcept {
    if (pos + 4U > len) return false;
    out = static_cast<uint32_t>(data[pos])
        | (static_cast<uint32_t>(data[pos + 1U]) << 8U)
        | (static_cast<uint32_t>(data[pos + 2U]) << 16U)
        | (static_cast<uint32_t>(data[pos + 3U]) << 24U);
    pos += 4U;
    return true;
}

bool read_le64(const uint8_t* data, size_t len, size_t& pos, uint64_t& out) noexcept {
    if (pos + 8U > len) return false;
    uint64_t v = 0ULL;
    for (unsigned i = 0; i < 8U; ++i) {
        v |= static_cast<uint64_t>(data[pos + i]) << (8U * i);
    }
    pos += 8U;
    out = v;
    return true;
}

Bytes32 derive_qc_vote_msg(const Bytes32& savanna_qc_digest_32b, bool is_strong) noexcept {
    if (is_strong) {
        return savanna_qc_digest_32b;
    }
    // Mirror Antelope `create_weak_digest(digest)` (`digest_32b || "WEAK"` hashed into unambiguous 32B domain)
    sp8de::pqc_detail::Sha256 sha;
    sha.update(savanna_qc_digest_32b.data(), 32U);
    sha.update_str("WEAK");
    Bytes32 out{};
    sha.finalize(out.data());
    return out;
}

} // namespace

Bytes32 sha256_digest(const uint8_t* data, size_t len) noexcept {
    Bytes32 out{};
    sp8de::pqc_detail::sha256_32b(data, len, out.data());
    return out;
}

std::array<uint8_t, 20> ripemd160_digest(const uint8_t* data, size_t len) noexcept {
    uint32_t state[5] = {
        0x67452301U, 0xEFCDAB89U, 0x98BADCFEU, 0x10325476U, 0xC3D2E1F0U
    };
    size_t off = 0U;
    while (off + 64U <= len) {
        rmd160_compress(state, data + off);
        off += 64U;
    }
    uint8_t tail[128]{};
    const size_t rem = len - off;
    if (rem > 0U) {
        std::memcpy(tail, data + off, rem);
    }
    tail[rem] = 0x80U;
    const size_t pad_blocks = (rem < 56U) ? 1U : 2U;
    const uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    const size_t len_off = pad_blocks * 64U - 8U;
    for (unsigned i = 0; i < 8U; ++i) {
        tail[len_off + i] = static_cast<uint8_t>((bit_len >> (8U * i)) & 0xFFU);
    }
    rmd160_compress(state, tail);
    if (pad_blocks == 2U) {
        rmd160_compress(state, tail + 64U);
    }
    std::array<uint8_t, 20> out{};
    for (unsigned i = 0; i < 5U; ++i) {
        out[i * 4U]      = static_cast<uint8_t>(state[i] & 0xFFU);
        out[i * 4U + 1U] = static_cast<uint8_t>((state[i] >> 8U) & 0xFFU);
        out[i * 4U + 2U] = static_cast<uint8_t>((state[i] >> 16U) & 0xFFU);
        out[i * 4U + 3U] = static_cast<uint8_t>((state[i] >> 24U) & 0xFFU);
    }
    return out;
}

uint32_t antelope_ripemd160_checksum4(
    const uint8_t* payload,
    size_t         payload_len,
    std::string_view suite_suffix
) noexcept {
    std::vector<uint8_t> buf;
    buf.reserve(payload_len + suite_suffix.size());
    buf.insert(buf.end(), payload, payload + payload_len);
    for (char c : suite_suffix) {
        buf.push_back(static_cast<uint8_t>(c));
    }
    const auto h = ripemd160_digest(buf.data(), buf.size());
    return static_cast<uint32_t>(h[0])
         | (static_cast<uint32_t>(h[1]) << 8U)
         | (static_cast<uint32_t>(h[2]) << 16U)
         | (static_cast<uint32_t>(h[3]) << 24U);
}

std::string base58_encode(const uint8_t* data, size_t len) {
    size_t zeros = 0U;
    while (zeros < len && data[zeros] == 0U) {
        ++zeros;
    }
    std::vector<uint8_t> b58(((len - zeros) * 138U) / 100U + 1U, 0U);
    size_t length = 0U;
    for (size_t i = zeros; i < len; ++i) {
        uint32_t carry = data[i];
        size_t j = 0U;
        for (auto it = b58.rbegin(); (carry != 0U || j < length) && it != b58.rend(); ++it, ++j) {
            carry += 256U * (*it);
            *it = static_cast<uint8_t>(carry % 58U);
            carry /= 58U;
        }
        length = j;
    }
    auto it = b58.begin() + static_cast<std::ptrdiff_t>(b58.size() - length);
    while (it != b58.end() && *it == 0U) {
        ++it;
    }
    std::string result(zeros, '1');
    result.reserve(zeros + static_cast<size_t>(b58.end() - it));
    for (; it != b58.end(); ++it) {
        result.push_back(B58_CHARS[*it]);
    }
    return result;
}

bool base58_decode(std::string_view b58, std::vector<uint8_t>& out) {
    out.clear();
    if (b58.empty()) return false;

    static constexpr int8_t MAP[128] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8,-1,-1,-1,-1,-1,-1,
        -1, 9,10,11,12,13,14,15,16,-1,17,18,19,20,21,-1,
        22,23,24,25,26,27,28,29,30,31,32,-1,-1,-1,-1,-1,
        -1,33,34,35,36,37,38,39,40,41,42,43,-1,44,45,46,
        47,48,49,50,51,52,53,54,55,56,57,-1,-1,-1,-1,-1
    };

    size_t zeros = 0U;
    while (zeros < b58.size() && b58[zeros] == '1') {
        ++zeros;
    }
    std::vector<uint8_t> b256(((b58.size() - zeros) * 733U) / 1000U + 1U, 0U);
    size_t length = 0U;
    for (size_t i = zeros; i < b58.size(); ++i) {
        const unsigned char uc = static_cast<unsigned char>(b58[i]);
        if (uc >= 128U || MAP[uc] < 0) return false;
        uint32_t carry = static_cast<uint32_t>(MAP[uc]);
        size_t j = 0U;
        for (auto it = b256.rbegin(); (carry != 0U || j < length) && it != b256.rend(); ++it, ++j) {
            carry += 58U * (*it);
            *it = static_cast<uint8_t>(carry % 256U);
            carry /= 256U;
        }
        length = j;
    }
    auto it = b256.begin() + static_cast<std::ptrdiff_t>(b256.size() - length);
    while (it != b256.end() && *it == 0U) {
        ++it;
    }
    out.assign(zeros, 0U);
    out.insert(out.end(), it, b256.end());
    return true;
}

PubKeyCommit33 compute_pubkey_commitment(const uint8_t* pk_1952b) noexcept {
    sp8de::pqc_detail::Sha256 sha;
    sha.update_str(PUBKEY_DOMAIN_TAG);
    sha.update(pk_1952b, MLDSA65_RAW_PK_BYTES);
    Bytes32 h{};
    sha.finalize(h.data());

    PubKeyCommit33 out{};
    out[0] = MLDSA65_WIRE_TAG;
    std::memcpy(out.data() + 1U, h.data(), 32U);
    return out;
}

bool is_valid_pubkey_commitment(const PubKeyCommit33& commit) noexcept {
    if (commit[0] != MLDSA65_WIRE_TAG) return false;
    uint8_t nonzero = 0U;
    for (size_t i = 1U; i < PUBKEY_COMMITMENT_BYTES; ++i) {
        nonzero = static_cast<uint8_t>(nonzero | commit[i]);
    }
    return nonzero != 0U;
}

bool generate_keypair_from_seed(
    const Bytes32&  xi_seed_32b,
    RawMldsa65Pk&   out_pk_1952b,
    RawMldsa65Sk&   out_sk_4032b,
    PubKeyCommit33& out_commit_33b
) noexcept {
    if (sp8de_mldsa65_keygen(xi_seed_32b.data(), out_pk_1952b.data(), out_sk_4032b.data()) != 1) {
        return false;
    }
    out_commit_33b = compute_pubkey_commitment(out_pk_1952b.data());
    return true;
}

bool sign_transaction_digest(
    const RawMldsa65Sk& sk_4032b,
    const RawMldsa65Pk& pk_1952b,
    const Bytes32&      tx_digest_32b,
    SigWitness5262&     out_witness_5262b
) noexcept {
    out_witness_5262b[0] = MLDSA65_WIRE_TAG;
    std::memcpy(out_witness_5262b.data() + 1U, pk_1952b.data(), MLDSA65_RAW_PK_BYTES);
    const int32_t rc = sp8de_mldsa65_sign(
        sk_4032b.data(),
        tx_digest_32b.data(),
        32U,
        reinterpret_cast<const uint8_t*>(TX_SIGN_CTX),
        sizeof(TX_SIGN_CTX) - 1U,
        nullptr, // deterministic FIPS 204 hedged/internal signing
        out_witness_5262b.data() + 1U + MLDSA65_RAW_PK_BYTES
    );
    return rc == 1;
}

bool recover_pubkey_commitment(
    const SigWitness5262& witness_5262b,
    const Bytes32&        tx_digest_32b,
    PubKeyCommit33&       out_commit_33b
) noexcept {
    out_commit_33b.fill(0U);
    if (witness_5262b[0] != MLDSA65_WIRE_TAG) {
        return false;
    }
    const uint8_t* pk_ptr  = witness_5262b.data() + 1U;
    const uint8_t* sig_ptr = witness_5262b.data() + 1U + MLDSA65_RAW_PK_BYTES;
    const int32_t rc = sp8de_mldsa65_verify(
        pk_ptr,
        tx_digest_32b.data(),
        32U,
        reinterpret_cast<const uint8_t*>(TX_SIGN_CTX),
        sizeof(TX_SIGN_CTX) - 1U,
        sig_ptr
    );
    if (rc != 1) {
        return false;
    }
    out_commit_33b = compute_pubkey_commitment(pk_ptr);
    return true;
}

std::size_t witness_fast_hash(const SigWitness5262& witness_5262b) noexcept {
    // Mix commitment prefix + c_tilde challenge bytes from FIPS 204 signature header
    std::size_t h1 = 0U, h2 = 0U;
    std::memcpy(&h1, witness_5262b.data() + 1U, sizeof(std::size_t));
    std::memcpy(&h2, witness_5262b.data() + 1U + MLDSA65_RAW_PK_BYTES, sizeof(std::size_t));
    return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
}

std::string format_pub_mldsa65(const PubKeyCommit33& commit_33b) {
    const uint32_t chk = antelope_ripemd160_checksum4(commit_33b.data(), PUBKEY_COMMITMENT_BYTES, SUITE_PREFIX);
    std::array<uint8_t, PUBKEY_COMMITMENT_BYTES + 4U> wrapped{};
    std::memcpy(wrapped.data(), commit_33b.data(), PUBKEY_COMMITMENT_BYTES);
    wrapped[PUBKEY_COMMITMENT_BYTES + 0U] = static_cast<uint8_t>(chk & 0xFFU);
    wrapped[PUBKEY_COMMITMENT_BYTES + 1U] = static_cast<uint8_t>((chk >> 8U) & 0xFFU);
    wrapped[PUBKEY_COMMITMENT_BYTES + 2U] = static_cast<uint8_t>((chk >> 16U) & 0xFFU);
    wrapped[PUBKEY_COMMITMENT_BYTES + 3U] = static_cast<uint8_t>((chk >> 24U) & 0xFFU);
    return std::string("PUB_MLDSA65_") + base58_encode(wrapped.data(), wrapped.size());
}

bool parse_pub_mldsa65(std::string_view text, PubKeyCommit33& out_commit_33b) {
    static constexpr std::string_view pfx = "PUB_MLDSA65_";
    if (text.size() <= pfx.size() || text.substr(0U, pfx.size()) != pfx) return false;
    std::vector<uint8_t> raw;
    if (!base58_decode(text.substr(pfx.size()), raw)) return false;
    if (raw.size() != PUBKEY_COMMITMENT_BYTES + 4U) return false;
    const uint32_t got_chk = static_cast<uint32_t>(raw[PUBKEY_COMMITMENT_BYTES])
                           | (static_cast<uint32_t>(raw[PUBKEY_COMMITMENT_BYTES + 1U]) << 8U)
                           | (static_cast<uint32_t>(raw[PUBKEY_COMMITMENT_BYTES + 2U]) << 16U)
                           | (static_cast<uint32_t>(raw[PUBKEY_COMMITMENT_BYTES + 3U]) << 24U);
    const uint32_t exp_chk = antelope_ripemd160_checksum4(raw.data(), PUBKEY_COMMITMENT_BYTES, SUITE_PREFIX);
    if (got_chk != exp_chk) return false;
    std::memcpy(out_commit_33b.data(), raw.data(), PUBKEY_COMMITMENT_BYTES);
    return is_valid_pubkey_commitment(out_commit_33b);
}

std::string format_sig_mldsa65(const SigWitness5262& witness_5262b) {
    const uint32_t chk = antelope_ripemd160_checksum4(witness_5262b.data(), SIGNATURE_WITNESS_BYTES, SUITE_PREFIX);
    std::vector<uint8_t> wrapped(SIGNATURE_WITNESS_BYTES + 4U);
    std::memcpy(wrapped.data(), witness_5262b.data(), SIGNATURE_WITNESS_BYTES);
    wrapped[SIGNATURE_WITNESS_BYTES + 0U] = static_cast<uint8_t>(chk & 0xFFU);
    wrapped[SIGNATURE_WITNESS_BYTES + 1U] = static_cast<uint8_t>((chk >> 8U) & 0xFFU);
    wrapped[SIGNATURE_WITNESS_BYTES + 2U] = static_cast<uint8_t>((chk >> 16U) & 0xFFU);
    wrapped[SIGNATURE_WITNESS_BYTES + 3U] = static_cast<uint8_t>((chk >> 24U) & 0xFFU);
    return std::string("SIG_MLDSA65_") + base58_encode(wrapped.data(), wrapped.size());
}

bool parse_sig_mldsa65(std::string_view text, SigWitness5262& out_witness_5262b) {
    static constexpr std::string_view pfx = "SIG_MLDSA65_";
    if (text.size() <= pfx.size() || text.substr(0U, pfx.size()) != pfx) return false;
    std::vector<uint8_t> raw;
    if (!base58_decode(text.substr(pfx.size()), raw)) return false;
    if (raw.size() != SIGNATURE_WITNESS_BYTES + 4U) return false;
    if (raw[0] != MLDSA65_WIRE_TAG) return false;
    const uint32_t got_chk = static_cast<uint32_t>(raw[SIGNATURE_WITNESS_BYTES])
                           | (static_cast<uint32_t>(raw[SIGNATURE_WITNESS_BYTES + 1U]) << 8U)
                           | (static_cast<uint32_t>(raw[SIGNATURE_WITNESS_BYTES + 2U]) << 16U)
                           | (static_cast<uint32_t>(raw[SIGNATURE_WITNESS_BYTES + 3U]) << 24U);
    const uint32_t exp_chk = antelope_ripemd160_checksum4(raw.data(), SIGNATURE_WITNESS_BYTES, SUITE_PREFIX);
    if (got_chk != exp_chk) return false;
    std::memcpy(out_witness_5262b.data(), raw.data(), SIGNATURE_WITNESS_BYTES);
    return true;
}

std::vector<bool> batch_recover_pubkey_commitments_parallel(
    const SigWitness5262* witnesses,
    const Bytes32*        digests,
    size_t                count,
    std::vector<PubKeyCommit33>& out_commits,
    unsigned              worker_threads
) {
    out_commits.assign(count, PubKeyCommit33{});
    std::vector<uint8_t> ok_flags(count, 0U);
    if (count == 0U) return {};

    unsigned hw = worker_threads != 0U ? worker_threads : std::thread::hardware_concurrency();
    if (hw == 0U) hw = 4U;
    const unsigned n_threads = static_cast<unsigned>(std::min<size_t>(hw, count));

    if (n_threads <= 1U) {
        for (size_t i = 0U; i < count; ++i) {
            ok_flags[i] = recover_pubkey_commitment(witnesses[i], digests[i], out_commits[i]) ? 1U : 0U;
        }
    } else {
        std::atomic<size_t> cursor{0U};
        std::vector<std::thread> pool;
        pool.reserve(n_threads);
        for (unsigned t = 0U; t < n_threads; ++t) {
            pool.emplace_back([&]() {
                while (true) {
                    const size_t idx = cursor.fetch_add(1U, std::memory_order_relaxed);
                    if (idx >= count) break;
                    ok_flags[idx] = recover_pubkey_commitment(witnesses[idx], digests[idx], out_commits[idx]) ? 1U : 0U;
                }
            });
        }
        for (auto& th : pool) th.join();
    }

    std::vector<bool> result(count, false);
    for (size_t i = 0U; i < count; ++i) result[i] = (ok_flags[i] != 0U);
    return result;
}

std::vector<uint8_t> PqQuorumCertExtensionV1::pack_fc_bytes() const {
    std::vector<uint8_t> buf;
    buf.reserve(64U + signer_indices.size() * (2U + MLDSA65_RAW_SIG_BYTES));
    buf.push_back(version);
    append_le64(buf, policy_generation);
    append_le32(buf, qc_block_num);
    buf.push_back(is_strong_qc ? 1U : 0U);
    buf.insert(buf.end(), savanna_qc_digest.begin(), savanna_qc_digest.end());
    append_varuint32(buf, static_cast<uint32_t>(signer_indices.size()));
    for (uint16_t idx : signer_indices) {
        buf.push_back(static_cast<uint8_t>(idx & 0xFFU));
        buf.push_back(static_cast<uint8_t>((idx >> 8U) & 0xFFU));
    }
    append_varuint32(buf, static_cast<uint32_t>(signatures.size()));
    for (const auto& s : signatures) {
        buf.insert(buf.end(), s.begin(), s.end());
    }
    return buf;
}

bool PqQuorumCertExtensionV1::unpack_fc_bytes(const uint8_t* data, size_t len, PqQuorumCertExtensionV1& out) {
    out = PqQuorumCertExtensionV1{};
    size_t pos = 0U;
    if (pos + 1U > len) return false;
    out.version = data[pos++];
    if (out.version != 1U) return false;
    if (!read_le64(data, len, pos, out.policy_generation)) return false;
    if (!read_le32(data, len, pos, out.qc_block_num)) return false;
    if (pos + 1U > len) return false;
    const uint8_t strong_flag = data[pos++];
    if (strong_flag > 1U) return false;
    out.is_strong_qc = (strong_flag == 1U);
    if (pos + 32U > len) return false;
    std::memcpy(out.savanna_qc_digest.data(), data + pos, 32U);
    pos += 32U;

    uint32_t n_idx = 0U;
    if (!read_varuint32(data, len, pos, n_idx) || n_idx == 0U || n_idx > 256U) return false;
    if (pos + static_cast<size_t>(n_idx) * 2U > len) return false;
    out.signer_indices.resize(n_idx);
    for (uint32_t i = 0U; i < n_idx; ++i) {
        out.signer_indices[i] = static_cast<uint16_t>(data[pos])
                              | static_cast<uint16_t>(static_cast<uint16_t>(data[pos + 1U]) << 8U);
        pos += 2U;
    }

    uint32_t n_sigs = 0U;
    if (!read_varuint32(data, len, pos, n_sigs) || n_sigs != n_idx) return false;
    if (pos + static_cast<size_t>(n_sigs) * MLDSA65_RAW_SIG_BYTES != len) return false; // Strict zero trailing bytes
    out.signatures.resize(n_sigs);
    for (uint32_t i = 0U; i < n_sigs; ++i) {
        std::memcpy(out.signatures[i].data(), data + pos, MLDSA65_RAW_SIG_BYTES);
        pos += MLDSA65_RAW_SIG_BYTES;
    }
    return true;
}

void PqPolicyQcSigsV2::append_fc_bytes(std::vector<uint8_t>& buf) const {
    append_le64(buf, policy_generation);
    append_varuint32(buf, static_cast<uint32_t>(strong_indices.size()));
    for (uint16_t idx : strong_indices) {
        buf.push_back(static_cast<uint8_t>(idx & 0xFFU));
        buf.push_back(static_cast<uint8_t>((idx >> 8U) & 0xFFU));
    }
    append_varuint32(buf, static_cast<uint32_t>(strong_sigs.size()));
    for (const auto& s : strong_sigs) {
        buf.insert(buf.end(), s.begin(), s.end());
    }
    append_varuint32(buf, static_cast<uint32_t>(weak_indices.size()));
    for (uint16_t idx : weak_indices) {
        buf.push_back(static_cast<uint8_t>(idx & 0xFFU));
        buf.push_back(static_cast<uint8_t>((idx >> 8U) & 0xFFU));
    }
    append_varuint32(buf, static_cast<uint32_t>(weak_sigs.size()));
    for (const auto& s : weak_sigs) {
        buf.insert(buf.end(), s.begin(), s.end());
    }
}

bool PqPolicyQcSigsV2::read_fc_bytes(const uint8_t* data, size_t len, size_t& pos, PqPolicyQcSigsV2& out) {
    out = PqPolicyQcSigsV2{};
    if (!read_le64(data, len, pos, out.policy_generation)) return false;

    uint32_t n_strong = 0U;
    if (!read_varuint32(data, len, pos, n_strong) || n_strong > 256U) return false;
    if (pos + static_cast<size_t>(n_strong) * 2U > len) return false;
    out.strong_indices.resize(n_strong);
    for (uint32_t i = 0U; i < n_strong; ++i) {
        out.strong_indices[i] = static_cast<uint16_t>(data[pos])
                              | static_cast<uint16_t>(static_cast<uint16_t>(data[pos + 1U]) << 8U);
        pos += 2U;
        if (i > 0U && out.strong_indices[i] <= out.strong_indices[i - 1U]) return false;
    }

    uint32_t n_strong_sigs = 0U;
    if (!read_varuint32(data, len, pos, n_strong_sigs) || n_strong_sigs != n_strong) return false;
    if (pos + static_cast<size_t>(n_strong_sigs) * MLDSA65_RAW_SIG_BYTES > len) return false;
    out.strong_sigs.resize(n_strong_sigs);
    for (uint32_t i = 0U; i < n_strong_sigs; ++i) {
        std::memcpy(out.strong_sigs[i].data(), data + pos, MLDSA65_RAW_SIG_BYTES);
        pos += MLDSA65_RAW_SIG_BYTES;
    }

    uint32_t n_weak = 0U;
    if (!read_varuint32(data, len, pos, n_weak) || n_weak > 256U) return false;
    if (pos + static_cast<size_t>(n_weak) * 2U > len) return false;
    out.weak_indices.resize(n_weak);
    for (uint32_t i = 0U; i < n_weak; ++i) {
        out.weak_indices[i] = static_cast<uint16_t>(data[pos])
                            | static_cast<uint16_t>(static_cast<uint16_t>(data[pos + 1U]) << 8U);
        pos += 2U;
        if (i > 0U && out.weak_indices[i] <= out.weak_indices[i - 1U]) return false;
    }

    uint32_t n_weak_sigs = 0U;
    if (!read_varuint32(data, len, pos, n_weak_sigs) || n_weak_sigs != n_weak) return false;
    if (pos + static_cast<size_t>(n_weak_sigs) * MLDSA65_RAW_SIG_BYTES > len) return false;
    out.weak_sigs.resize(n_weak_sigs);
    for (uint32_t i = 0U; i < n_weak_sigs; ++i) {
        std::memcpy(out.weak_sigs[i].data(), data + pos, MLDSA65_RAW_SIG_BYTES);
        pos += MLDSA65_RAW_SIG_BYTES;
    }

    if (n_strong == 0U && n_weak == 0U) return false;
    size_t a = 0U, b = 0U;
    while (a < out.strong_indices.size() && b < out.weak_indices.size()) {
        if (out.strong_indices[a] == out.weak_indices[b]) return false;
        if (out.strong_indices[a] < out.weak_indices[b]) ++a;
        else ++b;
    }
    return true;
}

std::vector<uint8_t> PqPolicyQcSigsV2::pack_fc_bytes() const {
    std::vector<uint8_t> buf;
    buf.reserve(32U + (strong_indices.size() + weak_indices.size()) * (2U + MLDSA65_RAW_SIG_BYTES));
    append_fc_bytes(buf);
    return buf;
}

bool PqPolicyQcSigsV2::unpack_fc_bytes(const uint8_t* data, size_t len, PqPolicyQcSigsV2& out) {
    size_t pos = 0U;
    if (!read_fc_bytes(data, len, pos, out)) return false;
    return pos == len;
}

std::vector<uint8_t> PqQuorumCertExtensionV2::pack_fc_bytes() const {
    std::vector<uint8_t> buf;
    buf.reserve(96U + (active_policy_sigs.strong_sigs.size() + active_policy_sigs.weak_sigs.size()) * MLDSA65_RAW_SIG_BYTES);
    buf.push_back(version);
    append_le32(buf, qc_block_num);
    buf.insert(buf.end(), savanna_qc_digest.begin(), savanna_qc_digest.end());
    active_policy_sigs.append_fc_bytes(buf);
    buf.push_back(pending_policy_sigs.has_value() ? 1U : 0U);
    if (pending_policy_sigs.has_value()) {
        pending_policy_sigs->append_fc_bytes(buf);
    }
    return buf;
}

bool PqQuorumCertExtensionV2::unpack_fc_bytes(const uint8_t* data, size_t len, PqQuorumCertExtensionV2& out) {
    out = PqQuorumCertExtensionV2{};
    if (data == nullptr || len < 38U) return false;
    size_t pos = 0U;
    out.version = data[pos++];
    if (out.version != 2U) return false;
    if (!read_le32(data, len, pos, out.qc_block_num)) return false;
    if (pos + 32U > len) return false;
    std::memcpy(out.savanna_qc_digest.data(), data + pos, 32U);
    pos += 32U;
    if (!PqPolicyQcSigsV2::read_fc_bytes(data, len, pos, out.active_policy_sigs)) return false;
    if (pos >= len) return false;
    const uint8_t has_pend = data[pos++];
    if (has_pend > 1U) return false;
    if (has_pend == 1U) {
        PqPolicyQcSigsV2 pend;
        if (!PqPolicyQcSigsV2::read_fc_bytes(data, len, pos, pend)) return false;
        out.pending_policy_sigs = std::move(pend);
    }
    return pos == len;
}

Bytes32 compute_pq_finalizer_pop_digest(
    uint64_t            finalizer_name_u64,
    const RawMldsa65Pk& pubkey_1952b
) noexcept {
    sp8de::pqc_detail::Sha256 sha;
    sha.update_str(QC_POP_PREIMAGE);
    for (unsigned i = 0; i < 8U; ++i) {
        sha.update_u8(static_cast<uint8_t>((finalizer_name_u64 >> (8U * i)) & 0xFFU));
    }
    sha.update(pubkey_1952b.data(), MLDSA65_RAW_PK_BYTES);
    Bytes32 out{};
    sha.finalize(out.data());
    return out;
}

bool prove_pq_finalizer_pop(
    uint64_t            finalizer_name_u64,
    const RawMldsa65Pk& pubkey_1952b,
    const RawMldsa65Sk& sk_4032b,
    RawMldsa65Sig&      out_pop_sig_3309b
) noexcept {
    const Bytes32 msg = compute_pq_finalizer_pop_digest(finalizer_name_u64, pubkey_1952b);
    return sp8de_mldsa65_sign(
        sk_4032b.data(),
        msg.data(),
        32U,
        reinterpret_cast<const uint8_t*>(QC_POP_CTX),
        sizeof(QC_POP_CTX) - 1U,
        nullptr,
        out_pop_sig_3309b.data()
    ) == 1;
}

bool verify_pq_finalizer_pop(
    uint64_t             finalizer_name_u64,
    const RawMldsa65Pk&  pubkey_1952b,
    const RawMldsa65Sig& pop_sig_3309b
) noexcept {
    const Bytes32 msg = compute_pq_finalizer_pop_digest(finalizer_name_u64, pubkey_1952b);
    return sp8de_mldsa65_verify(
        pubkey_1952b.data(),
        msg.data(),
        32U,
        reinterpret_cast<const uint8_t*>(QC_POP_CTX),
        sizeof(QC_POP_CTX) - 1U,
        pop_sig_3309b.data()
    ) == 1;
}

bool sign_pq_qc_vote(
    const RawMldsa65Sk& sk_4032b,
    const Bytes32&      savanna_qc_digest_32b,
    bool                is_strong,
    RawMldsa65Sig&      out_vote_sig_3309b
) noexcept {
    const Bytes32 vote_msg = derive_qc_vote_msg(savanna_qc_digest_32b, is_strong);
    return sp8de_mldsa65_sign(
        sk_4032b.data(),
        vote_msg.data(),
        32U,
        reinterpret_cast<const uint8_t*>(QC_VOTE_CTX),
        sizeof(QC_VOTE_CTX) - 1U,
        nullptr,
        out_vote_sig_3309b.data()
    ) == 1;
}

bool verify_pq_qc_single_vote(
    const RawMldsa65Pk&  pk_1952b,
    const Bytes32&       savanna_qc_digest_32b,
    bool                 is_strong,
    const RawMldsa65Sig& vote_sig_3309b
) noexcept {
    const Bytes32 vote_msg = derive_qc_vote_msg(savanna_qc_digest_32b, is_strong);
    return sp8de_mldsa65_verify(
        pk_1952b.data(),
        vote_msg.data(),
        32U,
        reinterpret_cast<const uint8_t*>(QC_VOTE_CTX),
        sizeof(QC_VOTE_CTX) - 1U,
        vote_sig_3309b.data()
    ) == 1;
}

bool verify_pq_quorum_certificate(
    const PqFinalizerPolicy&       policy,
    const PqQuorumCertExtensionV1& pq_qc,
    const Bytes32&                 expected_savanna_qc_digest_32b,
    uint32_t                       expected_qc_block_num,
    bool                           expected_is_strong,
    unsigned                       worker_threads
) {
    if (pq_qc.version != 1U) return false;
    if (policy.finalizers.empty() || policy.quorum_threshold == 0ULL) return false;
    if (pq_qc.policy_generation != policy.generation) return false;
    if (pq_qc.qc_block_num != expected_qc_block_num) return false;
    if (pq_qc.is_strong_qc != expected_is_strong) return false;
    if (pq_qc.savanna_qc_digest != expected_savanna_qc_digest_32b) return false;
    if (pq_qc.signer_indices.empty() || pq_qc.signer_indices.size() != pq_qc.signatures.size()) return false;

    // Validate canonical BFT supermajority floor >= ceil((2 * total_weight) / 3)
    __uint128_t total_policy_weight = 0;
    for (const auto& fin : policy.finalizers) {
        if (fin.weight == 0ULL) return false;
        total_policy_weight += fin.weight;
    }
    const __uint128_t min_bft_quorum = (2U * total_policy_weight + 2U) / 3U;
    if (total_policy_weight >= 2U && static_cast<__uint128_t>(policy.quorum_threshold) <= total_policy_weight / 2U) {
        return false;
    }
    if (static_cast<__uint128_t>(policy.quorum_threshold) < min_bft_quorum) return false;

    __uint128_t verified_weight = 0;
    for (size_t i = 0U; i < pq_qc.signer_indices.size(); ++i) {
        const uint16_t idx = pq_qc.signer_indices[i];
        if (idx >= policy.finalizers.size()) return false;
        if (i > 0U && idx <= pq_qc.signer_indices[i - 1U]) return false; // Strictly ascending (anti-double-vote)
        verified_weight += policy.finalizers[idx].weight;
    }
    if (verified_weight < static_cast<__uint128_t>(policy.quorum_threshold)) {
        return false;
    }

    const Bytes32 vote_msg = derive_qc_vote_msg(expected_savanna_qc_digest_32b, expected_is_strong);
    const size_t n = pq_qc.signatures.size();
    unsigned hw = worker_threads != 0U ? worker_threads : std::thread::hardware_concurrency();
    if (hw == 0U) hw = 4U;
    const unsigned n_threads = static_cast<unsigned>(std::min<size_t>(hw, n));

    std::atomic<bool> all_valid{true};
    if (n_threads <= 1U) {
        for (size_t i = 0U; i < n; ++i) {
            const uint16_t idx = pq_qc.signer_indices[i];
            if (sp8de_mldsa65_verify(
                    policy.finalizers[idx].pubkey_1952b.data(),
                    vote_msg.data(),
                    32U,
                    reinterpret_cast<const uint8_t*>(QC_VOTE_CTX),
                    sizeof(QC_VOTE_CTX) - 1U,
                    pq_qc.signatures[i].data()) != 1) {
                return false;
            }
        }
    } else {
        std::atomic<size_t> cursor{0U};
        std::vector<std::thread> pool;
        pool.reserve(n_threads);
        for (unsigned t = 0U; t < n_threads; ++t) {
            pool.emplace_back([&]() {
                while (all_valid.load(std::memory_order_relaxed)) {
                    const size_t i = cursor.fetch_add(1U, std::memory_order_relaxed);
                    if (i >= n) break;
                    const uint16_t idx = pq_qc.signer_indices[i];
                    if (sp8de_mldsa65_verify(
                            policy.finalizers[idx].pubkey_1952b.data(),
                            vote_msg.data(),
                            32U,
                            reinterpret_cast<const uint8_t*>(QC_VOTE_CTX),
                            sizeof(QC_VOTE_CTX) - 1U,
                            pq_qc.signatures[i].data()) != 1) {
                        all_valid.store(false, std::memory_order_relaxed);
                        break;
                    }
                }
            });
        }
        for (auto& th : pool) th.join();
    }
    return all_valid.load(std::memory_order_relaxed);
}

bool verify_pq_quorum_certificate_v2(
    const PqFinalizerPolicy&       active_policy,
    const PqFinalizerPolicy*       pending_policy,
    const PqQuorumCertExtensionV2& pq_qc,
    const Bytes32&                 expected_savanna_qc_digest_32b,
    uint32_t                       expected_qc_block_num,
    bool                           expected_is_strong,
    unsigned                       worker_threads
) {
    if (pq_qc.version != 2U) return false;
    if (pq_qc.qc_block_num != expected_qc_block_num) return false;
    if (pq_qc.savanna_qc_digest != expected_savanna_qc_digest_32b) return false;
    if (pending_policy != nullptr && !pq_qc.pending_policy_sigs.has_value()) return false;
    if (pending_policy == nullptr && pq_qc.pending_policy_sigs.has_value()) return false;

    const bool active_has_weak = !pq_qc.active_policy_sigs.weak_indices.empty();
    const bool pend_has_weak   = pq_qc.pending_policy_sigs && !pq_qc.pending_policy_sigs->weak_indices.empty();
    const bool pq_is_strong    = (!active_has_weak) && (!pend_has_weak);
    if (pq_is_strong != expected_is_strong) return false;

    struct SigVerifyItem {
        const uint8_t* pk;
        const uint8_t* sig;
        bool           is_strong;
    };
    std::vector<SigVerifyItem> jobs;

    auto validate_policy_part = [&](const PqFinalizerPolicy& pol, const PqPolicyQcSigsV2& sigs) -> bool {
        if (pol.finalizers.empty() || pol.quorum_threshold == 0ULL) return false;
        if (sigs.policy_generation != pol.generation) return false;
        if (sigs.strong_indices.size() != sigs.strong_sigs.size()) return false;
        if (sigs.weak_indices.size() != sigs.weak_sigs.size()) return false;
        if (sigs.strong_indices.empty() && sigs.weak_indices.empty()) return false;

        __uint128_t total_w = 0;
        for (const auto& f : pol.finalizers) {
            if (f.weight == 0ULL) return false;
            total_w += f.weight;
        }
        const __uint128_t min_bft = (2U * total_w + 2U) / 3U;
        if (total_w >= 2U && static_cast<__uint128_t>(pol.quorum_threshold) <= total_w / 2U) return false;
        if (static_cast<__uint128_t>(pol.quorum_threshold) < min_bft) return false;

        __uint128_t strong_w = 0;
        __uint128_t weak_w = 0;
        for (size_t i = 0U; i < sigs.strong_indices.size(); ++i) {
            const uint16_t idx = sigs.strong_indices[i];
            if (idx >= pol.finalizers.size()) return false;
            if (i > 0U && idx <= sigs.strong_indices[i - 1U]) return false;
            strong_w += pol.finalizers[idx].weight;
            jobs.push_back(SigVerifyItem{pol.finalizers[idx].pubkey_1952b.data(), sigs.strong_sigs[i].data(), true});
        }
        for (size_t i = 0U; i < sigs.weak_indices.size(); ++i) {
            const uint16_t idx = sigs.weak_indices[i];
            if (idx >= pol.finalizers.size()) return false;
            if (i > 0U && idx <= sigs.weak_indices[i - 1U]) return false;
            weak_w += pol.finalizers[idx].weight;
            jobs.push_back(SigVerifyItem{pol.finalizers[idx].pubkey_1952b.data(), sigs.weak_sigs[i].data(), false});
        }
        size_t a = 0U, b = 0U;
        while (a < sigs.strong_indices.size() && b < sigs.weak_indices.size()) {
            if (sigs.strong_indices[a] == sigs.weak_indices[b]) return false;
            if (sigs.strong_indices[a] < sigs.weak_indices[b]) ++a;
            else ++b;
        }
        if (sigs.weak_indices.empty()) {
            return strong_w >= static_cast<__uint128_t>(pol.quorum_threshold);
        }
        return (strong_w + weak_w) >= static_cast<__uint128_t>(pol.quorum_threshold);
    };

    if (!validate_policy_part(active_policy, pq_qc.active_policy_sigs)) return false;
    if (pending_policy != nullptr) {
        if (!validate_policy_part(*pending_policy, *pq_qc.pending_policy_sigs)) return false;

        auto vote_state_at = [](const PqPolicyQcSigsV2& sigs, uint16_t idx) -> int {
            if (std::binary_search(sigs.strong_indices.begin(), sigs.strong_indices.end(), idx)) return 2;
            if (std::binary_search(sigs.weak_indices.begin(), sigs.weak_indices.end(), idx)) return 1;
            return 0;
        };
        for (uint16_t ai = 0U; ai < active_policy.finalizers.size(); ++ai) {
            for (uint16_t pi = 0U; pi < pending_policy->finalizers.size(); ++pi) {
                if (active_policy.finalizers[ai].pubkey_1952b == pending_policy->finalizers[pi].pubkey_1952b) {
                    if (vote_state_at(pq_qc.active_policy_sigs, ai) != vote_state_at(*pq_qc.pending_policy_sigs, pi)) {
                        return false;
                    }
                    break;
                }
            }
        }
    }

    const Bytes32 strong_msg = derive_qc_vote_msg(expected_savanna_qc_digest_32b, true);
    const Bytes32 weak_msg   = derive_qc_vote_msg(expected_savanna_qc_digest_32b, false);
    const size_t n = jobs.size();
    unsigned hw = worker_threads != 0U ? worker_threads : std::thread::hardware_concurrency();
    if (hw == 0U) hw = 4U;
    const unsigned n_threads = static_cast<unsigned>(std::min<size_t>(hw, n));

    std::atomic<bool> all_valid{true};
    if (n_threads <= 1U) {
        for (const auto& j : jobs) {
            const Bytes32& msg = j.is_strong ? strong_msg : weak_msg;
            if (sp8de_mldsa65_verify(
                    j.pk,
                    msg.data(),
                    32U,
                    reinterpret_cast<const uint8_t*>(QC_VOTE_CTX),
                    sizeof(QC_VOTE_CTX) - 1U,
                    j.sig) != 1) {
                return false;
            }
        }
        return true;
    }

    std::atomic<size_t> cursor{0U};
    std::vector<std::thread> pool;
    pool.reserve(n_threads);
    for (unsigned t = 0U; t < n_threads; ++t) {
        pool.emplace_back([&]() {
            while (all_valid.load(std::memory_order_relaxed)) {
                const size_t i = cursor.fetch_add(1U, std::memory_order_relaxed);
                if (i >= n) break;
                const auto& j = jobs[i];
                const Bytes32& msg = j.is_strong ? strong_msg : weak_msg;
                if (sp8de_mldsa65_verify(
                        j.pk,
                        msg.data(),
                        32U,
                        reinterpret_cast<const uint8_t*>(QC_VOTE_CTX),
                        sizeof(QC_VOTE_CTX) - 1U,
                        j.sig) != 1) {
                    all_valid.store(false, std::memory_order_relaxed);
                    break;
                }
            }
        });
    }
    for (auto& th : pool) th.join();
    return all_valid.load(std::memory_order_relaxed);
}

bool wasm_assert_mldsa65(
    const uint8_t* pk,  size_t pk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len,
    const uint8_t* sig, size_t sig_len
) noexcept {
    if (pk_len != MLDSA65_RAW_PK_BYTES || sig_len != MLDSA65_RAW_SIG_BYTES || ctx_len > 255U) {
        return false;
    }
    return sp8de_mldsa65_verify(pk, msg, msg_len, ctx, ctx_len, sig) == 1;
}

bool wasm_assert_mldsa87(
    const uint8_t* pk,  size_t pk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len,
    const uint8_t* sig, size_t sig_len
) noexcept {
    if (pk_len != SP8DE_MLDSA87_PK_BYTES || sig_len != SP8DE_MLDSA87_SIG_BYTES || ctx_len > 255U) {
        return false;
    }
    return sp8de_mldsa87_verify(pk, msg, msg_len, ctx, ctx_len, sig) == 1;
}

bool wasm_assert_wots_sha256(
    const uint8_t* pub_seed,    size_t pub_seed_len,
    uint32_t       leaf_index,
    const uint8_t* msg_digest,  size_t msg_digest_len,
    const uint8_t* sig,         size_t sig_len,
    const uint8_t* expected_pk, size_t expected_pk_len
) noexcept {
    if (pub_seed_len != 32U || msg_digest_len != 32U ||
        sig_len != SP8DE_WOTS_SIG_BYTES || expected_pk_len != SP8DE_WOTS_PK_BYTES) {
        return false;
    }
    return sp8de_wots_verify_leaf(pub_seed, leaf_index, msg_digest, sig, expected_pk) == 1;
}

} // namespace quantelope::pqc

extern "C" {

int32_t quantelope_mldsa65_keypair_from_seed(
    const uint8_t* xi_seed_32b,
    uint8_t*       out_pk_1952b,
    uint8_t*       out_sk_4032b,
    uint8_t*       out_commit_33b
) {
    if (!xi_seed_32b || !out_pk_1952b || !out_sk_4032b || !out_commit_33b) return -1;
    if (sp8de_mldsa65_keygen(xi_seed_32b, out_pk_1952b, out_sk_4032b) != 1) return -2;
    const auto commit = quantelope::pqc::compute_pubkey_commitment(out_pk_1952b);
    std::memcpy(out_commit_33b, commit.data(), commit.size());
    return 0;
}

int32_t quantelope_mldsa65_sign_tx(
    const uint8_t* sk_4032b,
    const uint8_t* pk_1952b,
    const uint8_t* tx_digest_32b,
    uint8_t*       out_witness_5262b
) {
    if (!sk_4032b || !pk_1952b || !tx_digest_32b || !out_witness_5262b) return -1;
    out_witness_5262b[0] = quantelope::pqc::MLDSA65_WIRE_TAG;
    std::memcpy(out_witness_5262b + 1U, pk_1952b, quantelope::pqc::MLDSA65_RAW_PK_BYTES);
    const int32_t rc = sp8de_mldsa65_sign(
        sk_4032b,
        tx_digest_32b,
        32U,
        reinterpret_cast<const uint8_t*>(quantelope::pqc::TX_SIGN_CTX),
        sizeof(quantelope::pqc::TX_SIGN_CTX) - 1U,
        nullptr,
        out_witness_5262b + 1U + quantelope::pqc::MLDSA65_RAW_PK_BYTES
    );
    return rc == 1 ? 0 : -2;
}

int32_t quantelope_mldsa65_recover_tx(
    const uint8_t* witness_5262b,
    const uint8_t* tx_digest_32b,
    uint8_t*       out_commit_33b
) {
    if (!witness_5262b || !tx_digest_32b || !out_commit_33b) return -1;
    quantelope::pqc::SigWitness5262 wit{};
    quantelope::pqc::Bytes32 dig{};
    quantelope::pqc::PubKeyCommit33 com{};
    std::memcpy(wit.data(), witness_5262b, wit.size());
    std::memcpy(dig.data(), tx_digest_32b, dig.size());
    if (!quantelope::pqc::recover_pubkey_commitment(wit, dig, com)) return -2;
    std::memcpy(out_commit_33b, com.data(), com.size());
    return 0;
}

int32_t quantelope_mldsa65_sign_qc_vote(
    const uint8_t* sk_4032b,
    const uint8_t* savanna_qc_digest_32b,
    uint8_t        is_strong,
    uint8_t*       out_sig_3309b
) {
    if (!sk_4032b || !savanna_qc_digest_32b || !out_sig_3309b) return -1;
    quantelope::pqc::RawMldsa65Sk sk{};
    quantelope::pqc::Bytes32 dig{};
    quantelope::pqc::RawMldsa65Sig sig{};
    std::memcpy(sk.data(), sk_4032b, sk.size());
    std::memcpy(dig.data(), savanna_qc_digest_32b, dig.size());
    if (!quantelope::pqc::sign_pq_qc_vote(sk, dig, is_strong != 0U, sig)) return -2;
    std::memcpy(out_sig_3309b, sig.data(), sig.size());
    return 0;
}

int32_t quantelope_mldsa65_verify_qc_vote(
    const uint8_t* pk_1952b,
    const uint8_t* savanna_qc_digest_32b,
    uint8_t        is_strong,
    const uint8_t* sig_3309b
) {
    if (!pk_1952b || !savanna_qc_digest_32b || !sig_3309b) return -1;
    quantelope::pqc::Bytes32 dig{};
    std::memcpy(dig.data(), savanna_qc_digest_32b, 32U);
    quantelope::pqc::Bytes32 vote_msg = dig;
    if (is_strong == 0U) {
        sp8de::pqc_detail::Sha256 sha;
        sha.update(dig.data(), 32U);
        sha.update_str("WEAK");
        sha.finalize(vote_msg.data());
    }
    const int32_t rc = sp8de_mldsa65_verify(
        pk_1952b,
        vote_msg.data(),
        32U,
        reinterpret_cast<const uint8_t*>(quantelope::pqc::QC_VOTE_CTX),
        sizeof(quantelope::pqc::QC_VOTE_CTX) - 1U,
        sig_3309b
    );
    return rc == 1 ? 0 : -2;
}

int32_t quantelope_mldsa65_prove_pop(
    uint64_t       finalizer_name_u64,
    const uint8_t* pk_1952b,
    const uint8_t* sk_4032b,
    uint8_t*       out_pop_sig_3309b
) {
    if (!pk_1952b || !sk_4032b || !out_pop_sig_3309b) return -1;
    quantelope::pqc::RawMldsa65Pk pk{};
    quantelope::pqc::RawMldsa65Sk sk{};
    quantelope::pqc::RawMldsa65Sig sig{};
    std::memcpy(pk.data(), pk_1952b, pk.size());
    std::memcpy(sk.data(), sk_4032b, sk.size());
    const bool ok = quantelope::pqc::prove_pq_finalizer_pop(finalizer_name_u64, pk, sk, sig);
    sp8de::enclave::secure_zero(sk.data(), sk.size());
    if (!ok) return -2;
    std::memcpy(out_pop_sig_3309b, sig.data(), sig.size());
    return 0;
}

int32_t quantelope_mldsa65_verify_pop(
    uint64_t       finalizer_name_u64,
    const uint8_t* pk_1952b,
    const uint8_t* pop_sig_3309b
) {
    if (!pk_1952b || !pop_sig_3309b) return -1;
    quantelope::pqc::RawMldsa65Pk pk{};
    quantelope::pqc::RawMldsa65Sig sig{};
    std::memcpy(pk.data(), pk_1952b, pk.size());
    std::memcpy(sig.data(), pop_sig_3309b, sig.size());
    return quantelope::pqc::verify_pq_finalizer_pop(finalizer_name_u64, pk, sig) ? 0 : -2;
}

int32_t quantelope_compute_pubkey_commitment(
    const uint8_t* pk_1952b,
    uint8_t*       out_commit_33b
) {
    if (!pk_1952b || !out_commit_33b) return -1;
    const auto com = quantelope::pqc::compute_pubkey_commitment(pk_1952b);
    std::memcpy(out_commit_33b, com.data(), com.size());
    return 0;
}

int32_t quantelope_format_pub_mldsa65(
    const uint8_t* commit_33b,
    char*          out_buf,
    size_t         out_buf_cap
) {
    if (!commit_33b || !out_buf || out_buf_cap < 80U) return -1;
    quantelope::pqc::PubKeyCommit33 com{};
    std::memcpy(com.data(), commit_33b, com.size());
    if (!quantelope::pqc::is_valid_pubkey_commitment(com)) return -2;
    const std::string s = quantelope::pqc::format_pub_mldsa65(com);
    if (s.size() + 1U > out_buf_cap) return -3;
    std::memcpy(out_buf, s.c_str(), s.size() + 1U);
    return static_cast<int32_t>(s.size());
}

int32_t quantelope_parse_pub_mldsa65(
    const char* text,
    uint8_t*    out_commit_33b
) {
    if (!text || !out_commit_33b) return -1;
    quantelope::pqc::PubKeyCommit33 com{};
    if (!quantelope::pqc::parse_pub_mldsa65(text, com)) return -2;
    std::memcpy(out_commit_33b, com.data(), com.size());
    return 0;
}

int32_t quantelope_format_sig_mldsa65(
    const uint8_t* witness_5262b,
    char*          out_buf,
    size_t         out_buf_cap
) {
    if (!witness_5262b || !out_buf || out_buf_cap < 7500U) return -1;
    quantelope::pqc::SigWitness5262 wit{};
    std::memcpy(wit.data(), witness_5262b, wit.size());
    if (wit[0] != quantelope::pqc::MLDSA65_WIRE_TAG) return -2;
    const std::string s = quantelope::pqc::format_sig_mldsa65(wit);
    if (s.size() + 1U > out_buf_cap) return -3;
    std::memcpy(out_buf, s.c_str(), s.size() + 1U);
    return static_cast<int32_t>(s.size());
}

int32_t quantelope_parse_sig_mldsa65(
    const char* text,
    uint8_t*    out_witness_5262b
) {
    if (!text || !out_witness_5262b) return -1;
    quantelope::pqc::SigWitness5262 wit{};
    if (!quantelope::pqc::parse_sig_mldsa65(text, wit)) return -2;
    std::memcpy(out_witness_5262b, wit.data(), wit.size());
    return 0;
}

int32_t quantelope_batch_recover_tx_parallel(
    const uint8_t* witnesses_flat_5262b,
    const uint8_t* digests_flat_32b,
    size_t         count,
    uint8_t*       out_flags_u8,
    uint8_t*       out_commits_flat_33b,
    uint32_t       worker_threads
) {
    if (count == 0U) return 0;
    if (!witnesses_flat_5262b || !digests_flat_32b || !out_flags_u8 || !out_commits_flat_33b) return -1;
    const auto* wits = reinterpret_cast<const quantelope::pqc::SigWitness5262*>(witnesses_flat_5262b);
    const auto* digs = reinterpret_cast<const quantelope::pqc::Bytes32*>(digests_flat_32b);
    std::vector<quantelope::pqc::PubKeyCommit33> coms;
    const auto flags = quantelope::pqc::batch_recover_pubkey_commitments_parallel(wits, digs, count, coms, worker_threads);
    for (size_t i = 0U; i < count; ++i) {
        out_flags_u8[i] = flags[i] ? 1U : 0U;
        std::memcpy(out_commits_flat_33b + i * 33U, coms[i].data(), 33U);
    }
    return 0;
}

int32_t quantelope_verify_pq_qc_packed(
    uint64_t        policy_generation,
    uint64_t        quorum_threshold,
    size_t          finalizer_count,
    const uint64_t* weights_arr,
    const uint8_t*  pubkeys_flat_1952b,
    const uint8_t*  pq_qc_packed,
    size_t          pq_qc_packed_len,
    const uint8_t*  expected_savanna_qc_digest_32b,
    uint32_t        expected_qc_block_num,
    uint8_t         expected_is_strong,
    uint32_t        worker_threads
) {
    if (!weights_arr || !pubkeys_flat_1952b || !pq_qc_packed || !expected_savanna_qc_digest_32b || finalizer_count == 0U) {
        return -1;
    }
    quantelope::pqc::PqFinalizerPolicy policy;
    policy.generation = policy_generation;
    policy.quorum_threshold = quorum_threshold;
    policy.finalizers.resize(finalizer_count);
    for (size_t i = 0U; i < finalizer_count; ++i) {
        policy.finalizers[i].finalizer_name_u64 = static_cast<uint64_t>(i + 1U);
        policy.finalizers[i].weight = weights_arr[i];
        std::memcpy(
            policy.finalizers[i].pubkey_1952b.data(),
            pubkeys_flat_1952b + i * quantelope::pqc::MLDSA65_RAW_PK_BYTES,
            quantelope::pqc::MLDSA65_RAW_PK_BYTES
        );
    }
    quantelope::pqc::PqQuorumCertExtensionV1 pq_qc;
    if (!quantelope::pqc::PqQuorumCertExtensionV1::unpack_fc_bytes(pq_qc_packed, pq_qc_packed_len, pq_qc)) {
        return -2;
    }
    quantelope::pqc::Bytes32 exp_dig{};
    std::memcpy(exp_dig.data(), expected_savanna_qc_digest_32b, 32U);
    const bool ok = quantelope::pqc::verify_pq_quorum_certificate(
        policy, pq_qc, exp_dig, expected_qc_block_num, expected_is_strong != 0U, worker_threads
    );
    return ok ? 0 : -3;
}

int32_t quantelope_verify_pq_qc_v2(
    uint64_t        active_generation,
    uint64_t        active_threshold,
    size_t          active_count,
    const uint64_t* active_weights_arr,
    const uint8_t*  active_pubkeys_flat_1952b,
    uint64_t        pending_generation,
    uint64_t        pending_threshold,
    size_t          pending_count,
    const uint64_t* pending_weights_arr,
    const uint8_t*  pending_pubkeys_flat_1952b,
    const uint8_t*  pq_qc_packed,
    size_t          pq_qc_packed_len,
    const uint8_t*  expected_savanna_qc_digest_32b,
    uint32_t        expected_qc_block_num,
    uint8_t         expected_is_strong,
    uint32_t        worker_threads
) {
    if (!active_weights_arr || !active_pubkeys_flat_1952b || !pq_qc_packed || !expected_savanna_qc_digest_32b || active_count == 0U) {
        return -1;
    }
    if (pending_count > 0U && (!pending_weights_arr || !pending_pubkeys_flat_1952b)) {
        return -1;
    }

    auto build_pol = [](uint64_t gen, uint64_t thresh, size_t cnt, const uint64_t* w, const uint8_t* pks) {
        quantelope::pqc::PqFinalizerPolicy pol;
        pol.generation = gen;
        pol.quorum_threshold = thresh;
        pol.finalizers.resize(cnt);
        for (size_t i = 0U; i < cnt; ++i) {
            pol.finalizers[i].finalizer_name_u64 = static_cast<uint64_t>(i + 1U);
            pol.finalizers[i].weight = w[i];
            std::memcpy(
                pol.finalizers[i].pubkey_1952b.data(),
                pks + i * quantelope::pqc::MLDSA65_RAW_PK_BYTES,
                quantelope::pqc::MLDSA65_RAW_PK_BYTES
            );
        }
        return pol;
    };

    const quantelope::pqc::PqFinalizerPolicy active_pol = build_pol(
        active_generation, active_threshold, active_count, active_weights_arr, active_pubkeys_flat_1952b
    );
    quantelope::pqc::PqFinalizerPolicy pending_pol;
    const quantelope::pqc::PqFinalizerPolicy* pending_ptr = nullptr;
    if (pending_count > 0U) {
        pending_pol = build_pol(
            pending_generation, pending_threshold, pending_count, pending_weights_arr, pending_pubkeys_flat_1952b
        );
        pending_ptr = &pending_pol;
    }

    quantelope::pqc::PqQuorumCertExtensionV2 pq_qc;
    if (!quantelope::pqc::PqQuorumCertExtensionV2::unpack_fc_bytes(pq_qc_packed, pq_qc_packed_len, pq_qc)) {
        return -2;
    }
    quantelope::pqc::Bytes32 exp_dig{};
    std::memcpy(exp_dig.data(), expected_savanna_qc_digest_32b, 32U);
    const bool ok = quantelope::pqc::verify_pq_quorum_certificate_v2(
        active_pol, pending_ptr, pq_qc, exp_dig, expected_qc_block_num, expected_is_strong != 0U, worker_threads
    );
    return ok ? 0 : -3;
}

} // extern "C"
