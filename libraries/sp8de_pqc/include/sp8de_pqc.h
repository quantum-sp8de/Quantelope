// SPDX-License-Identifier: Apache-2.0
// SP8DE Native C-ABI Post-Quantum Cryptography & Quantum Ratchet SDK (`sp8de_pqc.h`).
// Zero external dependencies; freestanding C++20 suitable for server, desktop, mobile, and IoT:
//   - NIST FIPS 203: ML-KEM-768 (Level 3) & ML-KEM-1024 (CNSA 2.0 Level 5)
//   - Hybrid KEM:    X-Wing (RFC 7748 X25519 + FIPS 203 ML-KEM-768)
//   - NIST FIPS 204: ML-DSA-65 (Level 3) & ML-DSA-87 (CNSA 2.0 Level 5)
//   - Pure Hash PQ:  RFC 8391 WOTS+ (w=16, n=32, len=67, SHA-256) + Sorted-Pair Merkle Ring
//   - SP8DE Spin #4: SP8DE_QRATCHET_V1 Continuous QRNG-Seeded 2..5 Slot Key-Ring Ratchet

#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(SP8DE_STATIC_BUILD)
  #define SP8DE_PQC_API
#elif defined(_WIN32)
  #if defined(SP8DE_PQC_BUILDING_DLL)
    #define SP8DE_PQC_API __declspec(dllexport)
  #else
    #define SP8DE_PQC_API __declspec(dllimport)
  #endif
#else
  #define SP8DE_PQC_API __attribute__((visibility("default")))
#endif

// NIST FIPS 203 ML-KEM-768 (Level 3)
#define SP8DE_MLKEM768_EK_BYTES  1184U
#define SP8DE_MLKEM768_DK_BYTES  2400U
#define SP8DE_MLKEM768_CT_BYTES  1088U
#define SP8DE_MLKEM768_SS_BYTES  32U

// NIST FIPS 203 ML-KEM-1024 (CNSA 2.0 Level 5)
#define SP8DE_MLKEM1024_EK_BYTES 1568U
#define SP8DE_MLKEM1024_DK_BYTES 3168U
#define SP8DE_MLKEM1024_CT_BYTES 1568U
#define SP8DE_MLKEM1024_SS_BYTES 32U

// RFC 7748 X25519 & X-Wing Hybrid KEM (X25519 + ML-KEM-768)
#define SP8DE_X25519_KEY_BYTES   32U
#define SP8DE_XWING_PK_BYTES     1216U
#define SP8DE_XWING_SK_BYTES     32U
#define SP8DE_XWING_CT_BYTES     1120U
#define SP8DE_XWING_SS_BYTES     32U

// NIST FIPS 204 ML-DSA-65 (Level 3) & ML-DSA-87 (CNSA 2.0 Level 5)
#define SP8DE_MLDSA65_PK_BYTES   1952U
#define SP8DE_MLDSA65_SK_BYTES   4032U
#define SP8DE_MLDSA65_SIG_BYTES  3309U

#define SP8DE_MLDSA87_PK_BYTES   2592U
#define SP8DE_MLDSA87_SK_BYTES   4896U
#define SP8DE_MLDSA87_SIG_BYTES  4627U

// Pure-SHA-256 WOTS+ (w=16, n=32, len1=64, len2=3, len=67) & SP8DE_QRATCHET_V1
#define SP8DE_WOTS_LEN           67U
#define SP8DE_WOTS_PK_BYTES      32U
#define SP8DE_WOTS_SIG_BYTES     2144U
#define SP8DE_QRING_MIN_SLOTS    2U
#define SP8DE_QRING_MAX_SLOTS    5U
#define SP8DE_FAMILY_P256        1U
#define SP8DE_FAMILY_MLDSA       2U
#define SP8DE_FAMILY_WOTS_HASH   4U
#define SP8DE_FAMILY_XWING_KEM   8U

#ifdef __cplusplus
extern "C" {
#endif

// ---- FIPS 203 ML-KEM-768 ----
SP8DE_PQC_API int32_t sp8de_mlkem768_validate_ek(const uint8_t* ek_1184b, size_t ek_len);
SP8DE_PQC_API int32_t sp8de_mlkem768_keygen(
    const uint8_t* d_32b,
    const uint8_t* z_32b,
    uint8_t*       out_ek_1184b,
    uint8_t*       out_dk_2400b
);
SP8DE_PQC_API int32_t sp8de_mlkem768_encaps(
    const uint8_t* ek_1184b,
    const uint8_t* m_32b,
    uint8_t*       out_ct_1088b,
    uint8_t*       out_ss_32b
);
SP8DE_PQC_API int32_t sp8de_mlkem768_decaps(
    const uint8_t* dk_2400b,
    const uint8_t* ct_1088b,
    uint8_t*       out_ss_32b
);

// ---- FIPS 203 ML-KEM-1024 (CNSA 2.0 Level 5) ----
SP8DE_PQC_API int32_t sp8de_mlkem1024_validate_ek(const uint8_t* ek_1568b, size_t ek_len);
SP8DE_PQC_API int32_t sp8de_mlkem1024_keygen(
    const uint8_t* d_32b,
    const uint8_t* z_32b,
    uint8_t*       out_ek_1568b,
    uint8_t*       out_dk_3168b
);
SP8DE_PQC_API int32_t sp8de_mlkem1024_encaps(
    const uint8_t* ek_1568b,
    const uint8_t* m_32b,
    uint8_t*       out_ct_1568b,
    uint8_t*       out_ss_32b
);
SP8DE_PQC_API int32_t sp8de_mlkem1024_decaps(
    const uint8_t* dk_3168b,
    const uint8_t* ct_1568b,
    uint8_t*       out_ss_32b
);

// ---- RFC 7748 X25519 & X-Wing Hybrid KEM (X25519 + ML-KEM-768) ----
SP8DE_PQC_API int32_t sp8de_x25519_scalarmult(
    const uint8_t* scalar_32b,
    const uint8_t* u_point_32b,
    uint8_t*       out_32b
);
SP8DE_PQC_API int32_t sp8de_x25519_scalarmult_base(
    const uint8_t* scalar_32b,
    uint8_t*       out_pk_32b
);
SP8DE_PQC_API int32_t sp8de_xwing_keygen(
    const uint8_t* seed_32b,
    uint8_t*       out_pk_1216b,
    uint8_t*       out_sk_32b
);
SP8DE_PQC_API int32_t sp8de_xwing_encaps(
    const uint8_t* pk_1216b,
    const uint8_t* eseed_64b,
    uint8_t*       out_ct_1120b,
    uint8_t*       out_ss_32b
);
SP8DE_PQC_API int32_t sp8de_xwing_decaps(
    const uint8_t* sk_32b,
    const uint8_t* ct_1120b,
    uint8_t*       out_ss_32b
);

// ---- FIPS 204 ML-DSA-65 (Level 3) & ML-DSA-87 (CNSA 2.0 Level 5) ----
// Context `ctx` obeys FIPS 204 Alg 2 (`ctx_len <= 255`). `rnd_32b == NULL` selects deterministic signing.
SP8DE_PQC_API int32_t sp8de_mldsa65_keygen(
    const uint8_t* xi_32b,
    uint8_t*       out_pk_1952b,
    uint8_t*       out_sk_4032b
);
SP8DE_PQC_API int32_t sp8de_mldsa65_sign(
    const uint8_t* sk_4032b,
    const uint8_t* msg,
    size_t         msg_len,
    const uint8_t* ctx,
    size_t         ctx_len,
    const uint8_t* rnd_32b,
    uint8_t*       out_sig_3309b
);
SP8DE_PQC_API int32_t sp8de_mldsa65_verify(
    const uint8_t* pk_1952b,
    const uint8_t* msg,
    size_t         msg_len,
    const uint8_t* ctx,
    size_t         ctx_len,
    const uint8_t* sig_3309b
);

SP8DE_PQC_API int32_t sp8de_mldsa87_keygen(
    const uint8_t* xi_32b,
    uint8_t*       out_pk_2592b,
    uint8_t*       out_sk_4896b
);
SP8DE_PQC_API int32_t sp8de_mldsa87_sign(
    const uint8_t* sk_4896b,
    const uint8_t* msg,
    size_t         msg_len,
    const uint8_t* ctx,
    size_t         ctx_len,
    const uint8_t* rnd_32b,
    uint8_t*       out_sig_4627b
);
SP8DE_PQC_API int32_t sp8de_mldsa87_verify(
    const uint8_t* pk_2592b,
    const uint8_t* msg,
    size_t         msg_len,
    const uint8_t* ctx,
    size_t         ctx_len,
    const uint8_t* sig_4627b
);

// ---- Pure-Hash WOTS+ (w=16, SHA-256) & SP8DE_QRATCHET_V1 2..5 Slot Key Ring ----
SP8DE_PQC_API int32_t sp8de_wots_pk_from_seed(
    const uint8_t* sk_seed_32b,
    const uint8_t* pub_seed_32b,
    uint32_t       leaf_index,
    uint8_t*       out_leaf_pk_32b
);
SP8DE_PQC_API int32_t sp8de_wots_sign(
    const uint8_t* sk_seed_32b,
    const uint8_t* pub_seed_32b,
    uint32_t       leaf_index,
    const uint8_t* msg_digest_32b,
    uint8_t*       out_sig_2144b
);
SP8DE_PQC_API int32_t sp8de_wots_verify_leaf(
    const uint8_t* pub_seed_32b,
    uint32_t       leaf_index,
    const uint8_t* msg_digest_32b,
    const uint8_t* sig_2144b,
    const uint8_t* expected_leaf_pk_32b
);

// Computes domain-separated slot leaf digest matching `spade.cert` WASM32 bit-for-bit.
SP8DE_PQC_API int32_t sp8de_qring_slot_leaf(
    uint8_t        slot_index,
    uint8_t        family_id,
    uint8_t        security_tier,
    uint64_t       epoch,
    const uint8_t* pubkey_bytes,
    size_t         pubkey_len,
    uint8_t*       out_leaf_32b
);

// Computes sorted-pair SHA-256 Merkle root over `slot_count` (`2..5`) 32-byte slot leaves.
SP8DE_PQC_API int32_t sp8de_qring_merkle_root(
    const uint8_t* leaves_flat_32b,
    uint8_t        slot_count,
    uint8_t*       out_root_32b
);

// Derives next ratchet chain key (32B) and `slot_count` (`2..5`) fresh 32B slot seeds
// by mixing `prev_chain_key_32b` + `qrng_xor_mix_32b` (k>=2 QCicada XOR) + `chain_id_32b`
// + `account` + `epoch` through FIPS 202 SHAKE-256 (`SP8DE_QRATCHET_V1`).
SP8DE_PQC_API int32_t sp8de_qratchet_derive_epoch(
    const uint8_t* prev_chain_key_32b,
    const uint8_t* qrng_xor_mix_32b,
    const uint8_t* chain_id_32b,
    const uint8_t* account_bytes,
    size_t         account_len,
    uint64_t       epoch,
    uint8_t        slot_count,
    uint8_t*       out_next_chain_key_32b,
    uint8_t*       out_slot_seeds_flat_32b
);

#ifdef __cplusplus
}
#endif
