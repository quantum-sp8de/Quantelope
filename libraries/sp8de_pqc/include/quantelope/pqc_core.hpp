// SPDX-License-Identifier: Apache-2.0
// Quantelope v1.0 Single-Source Post-Quantum Core (`quantelope/pqc_core.hpp`).
// Shared 1:1 between:
//   1. `quanteloped` / `nodeos` (`libraries/libfc` Variant 3 `PUB_MLDSA65_` & `SIG_MLDSA65_`,
//      `libraries/chain` `0x5051` Dual-Locked Savanna QC extension, and WASM32 host intrinsics),
//   2. `quantelope-util` CLI (`pqc` keygen / sign / verify / dual-qc checks), and
//   3. Standalone cross-platform C++20 CI & Python FFI differential verifier (`libquantelope_core`).
//
// Zero floating-point instructions; zero heap allocations in `PublicKeyCommitment33`;
// 100% additive preservation of classical `K1`, `R1` (OpenSSL P-256 / QCicada OTP), and `WA`.

#pragma once

#include "sp8de_pqc.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#if defined(QUANTELOPE_STATIC_BUILD)
  #define QUANTELOPE_API
#elif defined(_WIN32)
  #if defined(QUANTELOPE_CORE_BUILDING_DLL)
    #define QUANTELOPE_API __declspec(dllexport)
  #else
    #define QUANTELOPE_API __declspec(dllimport)
  #endif
#else
  #define QUANTELOPE_API __attribute__((visibility("default")))
#endif

namespace quantelope::pqc {

static constexpr uint8_t  MLDSA65_WIRE_TAG         = 0x4DU; // 'M'
static constexpr size_t   PUBKEY_COMMITMENT_BYTES  = 33U;   // 1B tag (0x4D) + 32B SHA256("SP8DE_PK_MLDSA65_V1" || pk_1952b)
static constexpr size_t   MLDSA65_RAW_PK_BYTES     = SP8DE_MLDSA65_PK_BYTES;  // 1952U
static constexpr size_t   MLDSA65_RAW_SK_BYTES     = SP8DE_MLDSA65_SK_BYTES;  // 4032U
static constexpr size_t   MLDSA65_RAW_SIG_BYTES    = SP8DE_MLDSA65_SIG_BYTES; // 3309U
static constexpr size_t   SIGNATURE_WITNESS_BYTES  = 1U + MLDSA65_RAW_PK_BYTES + MLDSA65_RAW_SIG_BYTES; // 5262U

static constexpr uint16_t PQ_QC_BLOCK_EXTENSION_ID = 0x5051U; // 20561 (> 3 quorum_certificate_extension)
static constexpr uint32_t PROTO_FEAT_PQC_SIGS      = 500001U;
static constexpr uint32_t PROTO_FEAT_PQC_DUAL_QC   = 500002U;

static constexpr char SUITE_PREFIX[]       = "MLDSA65";
static constexpr char PUBKEY_DOMAIN_TAG[]  = "SP8DE_PK_MLDSA65_V1"; // 19 bytes
static constexpr char TX_SIGN_CTX[]        = "sp8de.tx:v1";         // 11 bytes
static constexpr char QC_VOTE_CTX[]        = "sp8de.qc:v1";         // 11 bytes
static constexpr char QC_POP_CTX[]         = "sp8de.qc.pop:v1";     // 15 bytes
static constexpr char QC_POP_PREIMAGE[]    = "QUANTELOPE_PQFIN_POP_V1"; // 23 bytes

using Bytes32          = std::array<uint8_t, 32>;
using PubKeyCommit33   = std::array<uint8_t, PUBKEY_COMMITMENT_BYTES>;
using RawMldsa65Pk     = std::array<uint8_t, MLDSA65_RAW_PK_BYTES>;
using RawMldsa65Sk     = std::array<uint8_t, MLDSA65_RAW_SK_BYTES>;
using RawMldsa65Sig    = std::array<uint8_t, MLDSA65_RAW_SIG_BYTES>;
using SigWitness5262   = std::array<uint8_t, SIGNATURE_WITNESS_BYTES>;

// Cryptographic hashes & Antelope-compatible Base58 + RIPEMD-160 checksums
QUANTELOPE_API Bytes32 sha256_digest(const uint8_t* data, size_t len) noexcept;
QUANTELOPE_API std::array<uint8_t, 20> ripemd160_digest(const uint8_t* data, size_t len) noexcept;
QUANTELOPE_API uint32_t antelope_ripemd160_checksum4(
    const uint8_t* payload,
    size_t         payload_len,
    std::string_view suite_suffix
) noexcept;

QUANTELOPE_API std::string base58_encode(const uint8_t* data, size_t len);
QUANTELOPE_API bool base58_decode(std::string_view b58, std::vector<uint8_t>& out);

// Variant 3 (`PUB_MLDSA65_` & `SIG_MLDSA65_`) witness-committed account keys
QUANTELOPE_API PubKeyCommit33 compute_pubkey_commitment(const uint8_t* pk_1952b) noexcept;
QUANTELOPE_API bool is_valid_pubkey_commitment(const PubKeyCommit33& commit) noexcept;

QUANTELOPE_API bool generate_keypair_from_seed(
    const Bytes32&  xi_seed_32b,
    RawMldsa65Pk&   out_pk_1952b,
    RawMldsa65Sk&   out_sk_4032b,
    PubKeyCommit33& out_commit_33b
) noexcept;

QUANTELOPE_API bool sign_transaction_digest(
    const RawMldsa65Sk& sk_4032b,
    const RawMldsa65Pk& pk_1952b,
    const Bytes32&      tx_digest_32b,
    SigWitness5262&     out_witness_5262b
) noexcept;

// Fail-closed witness recovery: checks tag == 0x4D, verifies FIPS 204 ML-DSA-65 under "sp8de.tx:v1",
// and returns the 33-byte commitment matching `permission_object` / `shared_authority`.
QUANTELOPE_API bool recover_pubkey_commitment(
    const SigWitness5262& witness_5262b,
    const Bytes32&        tx_digest_32b,
    PubKeyCommit33&       out_commit_33b
) noexcept;

QUANTELOPE_API std::size_t witness_fast_hash(const SigWitness5262& witness_5262b) noexcept;

// Antelope `PUB_MLDSA65_<base58>` & `SIG_MLDSA65_<base58>` string codecs (exact libfc parity)
QUANTELOPE_API std::string format_pub_mldsa65(const PubKeyCommit33& commit_33b);
QUANTELOPE_API bool parse_pub_mldsa65(std::string_view text, PubKeyCommit33& out_commit_33b);

QUANTELOPE_API std::string format_sig_mldsa65(const SigWitness5262& witness_5262b);
QUANTELOPE_API bool parse_sig_mldsa65(std::string_view text, SigWitness5262& out_witness_5262b);

// Multi-threaded pre-verification engine (prevents single-thread controller starvation under DoS)
QUANTELOPE_API std::vector<bool> batch_recover_pubkey_commitments_parallel(
    const SigWitness5262* witnesses,
    const Bytes32*        digests,
    size_t                count,
    std::vector<PubKeyCommit33>& out_commits,
    unsigned              worker_threads = 0U
);

// ============================================================================
// Dual-Locked 1.0 s Savanna Finality (`0x5051` `pq_quorum_certificate_extension`)
// ============================================================================
struct PqFinalizerAuthority {
    uint64_t     finalizer_name_u64 = 0ULL;
    uint64_t     weight             = 0ULL;
    RawMldsa65Pk pubkey_1952b{};
};

inline bool parse_pqpk_from_description(std::string_view desc, RawMldsa65Pk& out_pk) noexcept {
    constexpr std::string_view tag = "pqpk:";
    const size_t pos = desc.find(tag);
    if (pos == std::string_view::npos) return false;
    const size_t hex_start = pos + tag.size();
    constexpr size_t hex_len = MLDSA65_RAW_PK_BYTES * 2U;
    if (desc.size() < hex_start + hex_len) return false;
    auto hex_nibble = [](char c) noexcept -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    for (size_t i = 0U; i < MLDSA65_RAW_PK_BYTES; ++i) {
        const int hi = hex_nibble(desc[hex_start + 2U * i]);
        const int lo = hex_nibble(desc[hex_start + 2U * i + 1U]);
        if (hi < 0 || lo < 0) return false;
        out_pk[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    if (desc.size() > hex_start + hex_len) {
        const char tail = desc[hex_start + hex_len];
        if ((tail >= '0' && tail <= '9') || (tail >= 'a' && tail <= 'f') || (tail >= 'A' && tail <= 'F')) {
            return false; // trailing hex character means malformed length != 3904
        }
    }
    return true;
}

struct PqFinalizerPolicy {
    uint64_t                          generation       = 1ULL;
    uint64_t                          quorum_threshold = 0ULL; // >= (2 * sum(weight)) / 3 + 1
    std::vector<PqFinalizerAuthority> finalizers{};
};

struct PqQuorumCertExtensionV1 {
    uint8_t                    version            = 1U;
    uint64_t                   policy_generation  = 1ULL;
    uint32_t                   qc_block_num       = 0U;
    bool                       is_strong_qc       = true;
    Bytes32                    savanna_qc_digest{}; // Canonical 32B SHA256("EOSIO_SAVANNA_QC_V1" || ...)
    std::vector<uint16_t>      signer_indices{};    // Strictly ascending indices into policy.finalizers
    std::vector<RawMldsa65Sig> signatures{};        // 1:1 with signer_indices

    QUANTELOPE_API std::vector<uint8_t> pack_fc_bytes() const;
    QUANTELOPE_API static bool unpack_fc_bytes(const uint8_t* data, size_t len, PqQuorumCertExtensionV1& out);
};

// Version 2 canonical 0x5051 certificate: supports distributed strong & weak votes AND active + pending policy rotation.
struct PqPolicyQcSigsV2 {
    uint64_t                   policy_generation = 1ULL;
    std::vector<uint16_t>      strong_indices{}; // Strictly ascending indices into finalizers
    std::vector<RawMldsa65Sig> strong_sigs{};    // Signed with is_strong=true (strong_digest)
    std::vector<uint16_t>      weak_indices{};   // Strictly ascending, strictly disjoint from strong_indices
    std::vector<RawMldsa65Sig> weak_sigs{};      // Signed with is_strong=false (weak_digest)

    QUANTELOPE_API void append_fc_bytes(std::vector<uint8_t>& buf) const;
    QUANTELOPE_API static bool read_fc_bytes(const uint8_t* data, size_t len, size_t& pos, PqPolicyQcSigsV2& out);
    QUANTELOPE_API std::vector<uint8_t> pack_fc_bytes() const;
    QUANTELOPE_API static bool unpack_fc_bytes(const uint8_t* data, size_t len, PqPolicyQcSigsV2& out);
};

struct PqQuorumCertExtensionV2 {
    uint8_t                         version = 2U;
    uint32_t                        qc_block_num = 0U;
    Bytes32                         savanna_qc_digest{};
    PqPolicyQcSigsV2                active_policy_sigs{};
    std::optional<PqPolicyQcSigsV2> pending_policy_sigs{};

    QUANTELOPE_API std::vector<uint8_t> pack_fc_bytes() const;
    QUANTELOPE_API static bool unpack_fc_bytes(const uint8_t* data, size_t len, PqQuorumCertExtensionV2& out);
};

QUANTELOPE_API Bytes32 compute_pq_finalizer_pop_digest(
    uint64_t            finalizer_name_u64,
    const RawMldsa65Pk& pubkey_1952b
) noexcept;

QUANTELOPE_API bool prove_pq_finalizer_pop(
    uint64_t            finalizer_name_u64,
    const RawMldsa65Pk& pubkey_1952b,
    const RawMldsa65Sk& sk_4032b,
    RawMldsa65Sig&      out_pop_sig_3309b
) noexcept;

QUANTELOPE_API bool verify_pq_finalizer_pop(
    uint64_t            finalizer_name_u64,
    const RawMldsa65Pk& pubkey_1952b,
    const RawMldsa65Sig& pop_sig_3309b
) noexcept;

QUANTELOPE_API bool sign_pq_qc_vote(
    const RawMldsa65Sk& sk_4032b,
    const Bytes32&      savanna_qc_digest_32b,
    bool                is_strong,
    RawMldsa65Sig&      out_vote_sig_3309b
) noexcept;

QUANTELOPE_API bool verify_pq_qc_single_vote(
    const RawMldsa65Pk&  pk_1952b,
    const Bytes32&       savanna_qc_digest_32b,
    bool                 is_strong,
    const RawMldsa65Sig& vote_sig_3309b
) noexcept;

// Fail-closed consensus verification of `0x5051` PQ Quorum Certificate extension:
// Rejects missing/empty policy, non-ascending or out-of-range signer indices, any single
// invalid ML-DSA-65 signature, digest mismatch, or total verified weight < quorum_threshold.
QUANTELOPE_API bool verify_pq_quorum_certificate(
    const PqFinalizerPolicy&       policy,
    const PqQuorumCertExtensionV1& pq_qc,
    const Bytes32&                 expected_savanna_qc_digest_32b,
    uint32_t                       expected_qc_block_num,
    bool                           expected_is_strong,
    unsigned                       worker_threads = 0U
);

QUANTELOPE_API bool verify_pq_quorum_certificate_v2(
    const PqFinalizerPolicy&       active_policy,
    const PqFinalizerPolicy*       pending_policy,
    const PqQuorumCertExtensionV2& pq_qc,
    const Bytes32&                 expected_savanna_qc_digest_32b,
    uint32_t                       expected_qc_block_num,
    bool                           expected_is_strong,
    unsigned                       worker_threads = 0U
);

// Native WASM32 Host Intrinsic verifiers (`0.35 ms` native C++20 parity with `pqc_wasm_verify.hpp`)
QUANTELOPE_API bool wasm_assert_mldsa65(
    const uint8_t* pk,  size_t pk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len,
    const uint8_t* sig, size_t sig_len
) noexcept;

QUANTELOPE_API bool wasm_assert_mldsa87(
    const uint8_t* pk,  size_t pk_len,
    const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len,
    const uint8_t* sig, size_t sig_len
) noexcept;

QUANTELOPE_API bool wasm_assert_wots_sha256(
    const uint8_t* pub_seed,    size_t pub_seed_len,
    uint32_t       leaf_index,
    const uint8_t* msg_digest,  size_t msg_digest_len,
    const uint8_t* sig,         size_t sig_len,
    const uint8_t* expected_pk, size_t expected_pk_len
) noexcept;

} // namespace quantelope::pqc

#ifdef __cplusplus
extern "C" {
#endif

QUANTELOPE_API int32_t quantelope_mldsa65_keypair_from_seed(
    const uint8_t* xi_seed_32b,
    uint8_t*       out_pk_1952b,
    uint8_t*       out_sk_4032b,
    uint8_t*       out_commit_33b
);

QUANTELOPE_API int32_t quantelope_mldsa65_sign_tx(
    const uint8_t* sk_4032b,
    const uint8_t* pk_1952b,
    const uint8_t* tx_digest_32b,
    uint8_t*       out_witness_5262b
);

QUANTELOPE_API int32_t quantelope_mldsa65_recover_tx(
    const uint8_t* witness_5262b,
    const uint8_t* tx_digest_32b,
    uint8_t*       out_commit_33b
);

QUANTELOPE_API int32_t quantelope_mldsa65_sign_qc_vote(
    const uint8_t* sk_4032b,
    const uint8_t* savanna_qc_digest_32b,
    uint8_t        is_strong,
    uint8_t*       out_sig_3309b
);

QUANTELOPE_API int32_t quantelope_mldsa65_verify_qc_vote(
    const uint8_t* pk_1952b,
    const uint8_t* savanna_qc_digest_32b,
    uint8_t        is_strong,
    const uint8_t* sig_3309b
);

QUANTELOPE_API int32_t quantelope_mldsa65_prove_pop(
    uint64_t       finalizer_name_u64,
    const uint8_t* pk_1952b,
    const uint8_t* sk_4032b,
    uint8_t*       out_pop_sig_3309b
);

QUANTELOPE_API int32_t quantelope_mldsa65_verify_pop(
    uint64_t       finalizer_name_u64,
    const uint8_t* pk_1952b,
    const uint8_t* pop_sig_3309b
);

QUANTELOPE_API int32_t quantelope_compute_pubkey_commitment(
    const uint8_t* pk_1952b,
    uint8_t*       out_commit_33b
);

QUANTELOPE_API int32_t quantelope_format_pub_mldsa65(
    const uint8_t* commit_33b,
    char*          out_buf,
    size_t         out_buf_cap
);

QUANTELOPE_API int32_t quantelope_parse_pub_mldsa65(
    const char*    text,
    uint8_t*       out_commit_33b
);

QUANTELOPE_API int32_t quantelope_format_sig_mldsa65(
    const uint8_t* witness_5262b,
    char*          out_buf,
    size_t         out_buf_cap
);

QUANTELOPE_API int32_t quantelope_parse_sig_mldsa65(
    const char*    text,
    uint8_t*       out_witness_5262b
);

QUANTELOPE_API int32_t quantelope_batch_recover_tx_parallel(
    const uint8_t* witnesses_flat_5262b,
    const uint8_t* digests_flat_32b,
    size_t         count,
    uint8_t*       out_flags_u8,
    uint8_t*       out_commits_flat_33b,
    uint32_t       worker_threads
);

QUANTELOPE_API int32_t quantelope_verify_pq_qc_packed(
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
);

QUANTELOPE_API int32_t quantelope_verify_pq_qc_v2(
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
);

#ifdef __cplusplus
}
#endif
