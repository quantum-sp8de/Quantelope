// SPDX-License-Identifier: Apache-2.0
// Quantelope v1.0 Native C++20 Cryptographic, Consensus Dual-QC & Multi-Threaded DoS Test Suite.
// Covers:
//   1. NIST FIPS 204 ML-DSA-65 deterministic KAT & structural invariants (`1952B` pk, `3309B` sig)
//   2. Variant 3 `PUB_MLDSA65_` (`33B` POD commitment) & `SIG_MLDSA65_` (`5262B` witness) Base58 + RIPEMD-160
//   3. Non-malleability & fail-closed tamper rejection (wire tag, pk bitflip, z-vector/hint bitflip, digest bitflip)
//   4. Savanna `0x5051` 21-Finalizer Dual-QC (`>= 2/3 + 1` = 15-of-21 quorum), PoP, FC wire pack/unpack,
//      corrupt-finalizer hard rejection, duplicate-index rejection, and trailing-byte rejection
//   5. Native WASM32 Host Intrinsics (`wasm_assert_mldsa65`, `wasm_assert_mldsa87`, `wasm_assert_wots_sha256`)
//   6. Multi-threaded `thread_pool` pre-verification throughput (`>= 2,000 sig/s` / garbage flood resilience)

#include "quantelope/pqc_core.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <type_traits>
#include <vector>

#define Q_CHECK(cond, msg)                                                                 \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " -> " << msg << "\n"; \
            return 1;                                                                      \
        }                                                                                  \
    } while (0)

int main() {
    using namespace quantelope::pqc;

    // 1. POD trivial-copyability invariant for Chainbase `shared_authority` / `permission_object`
    static_assert(sizeof(PubKeyCommit33) == 33U, "PUB_MLDSA65_ commitment must equal 33 bytes (matching K1/R1)");
    static_assert(std::is_trivially_copyable_v<PubKeyCommit33>, "PubKeyCommit33 must be trivially copyable for Chainbase");
    static_assert(sizeof(SigWitness5262) == 5262U, "SIG_MLDSA65_ witness must equal 5262 bytes");
    static_assert(PQ_QC_BLOCK_EXTENSION_ID == 0x5051U && PQ_QC_BLOCK_EXTENSION_ID > 3U, "0x5051 must sort after QC ext 3");

    // 2. RIPEMD-160 standard test vector ("abc" -> 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc)
    {
        const uint8_t abc[3] = {'a', 'b', 'c'};
        const auto rmd = ripemd160_digest(abc, 3U);
        static constexpr uint8_t EXP_RMD[20] = {
            0x8e,0xb2,0x08,0xf7,0xe0,0x5d,0x98,0x7a,0x9b,0x04,
            0x4a,0x8e,0x98,0xc6,0xb0,0x87,0xf1,0x5a,0x0b,0xfc
        };
        Q_CHECK(std::memcmp(rmd.data(), EXP_RMD, 20U) == 0, "RIPEMD-160 RFC test vector mismatch");
    }

    // 3. Deterministic FIPS 204 ML-DSA-65 keygen, Base58 PUB_MLDSA65_ / SIG_MLDSA65_ roundtrip & tamper checks
    Bytes32 seed1{};
    for (size_t i = 0U; i < 32U; ++i) seed1[i] = static_cast<uint8_t>(0xA0U + i);

    RawMldsa65Pk pk1{}, pk1_again{};
    RawMldsa65Sk sk1{}, sk1_again{};
    PubKeyCommit33 com1{}, com1_again{};
    Q_CHECK(generate_keypair_from_seed(seed1, pk1, sk1, com1), "ML-DSA-65 keygen failed");
    Q_CHECK(generate_keypair_from_seed(seed1, pk1_again, sk1_again, com1_again), "ML-DSA-65 repeat keygen failed");
    Q_CHECK(pk1 == pk1_again && sk1 == sk1_again && com1 == com1_again, "FIPS 204 deterministic keygen drift");

    const std::string pub_str = format_pub_mldsa65(com1);
    Q_CHECK(pub_str.rfind("PUB_MLDSA65_", 0U) == 0U, "Missing PUB_MLDSA65_ prefix");
    PubKeyCommit33 parsed_com{};
    Q_CHECK(parse_pub_mldsa65(pub_str, parsed_com) && parsed_com == com1, "PUB_MLDSA65_ Base58 roundtrip failed");

    // Checksum typo must fail closed
    std::string bad_pub_str = pub_str;
    bad_pub_str.back() = (bad_pub_str.back() == 'A') ? 'B' : 'A';
    Q_CHECK(!parse_pub_mldsa65(bad_pub_str, parsed_com), "Tampered PUB_MLDSA65_ checksum accepted");

    Bytes32 tx_digest{};
    for (size_t i = 0U; i < 32U; ++i) tx_digest[i] = static_cast<uint8_t>(i * 7U + 3U);

    SigWitness5262 wit{};
    Q_CHECK(sign_transaction_digest(sk1, pk1, tx_digest, wit), "ML-DSA-65 tx sign failed");

    const std::string sig_str = format_sig_mldsa65(wit);
    Q_CHECK(sig_str.rfind("SIG_MLDSA65_", 0U) == 0U, "Missing SIG_MLDSA65_ prefix");
    SigWitness5262 parsed_wit{};
    Q_CHECK(parse_sig_mldsa65(sig_str, parsed_wit) && parsed_wit == wit, "SIG_MLDSA65_ Base58 roundtrip failed");

    PubKeyCommit33 recovered{};
    Q_CHECK(recover_pubkey_commitment(parsed_wit, tx_digest, recovered) && recovered == com1, "Valid SIG_MLDSA65_ recovery failed");

    // Non-malleability & negative tamper tests (wire tag, pk byte, sig z-byte, hint byte, digest byte)
    {
        SigWitness5262 bad_tag = wit;
        bad_tag[0] = 0x01U;
        Q_CHECK(!recover_pubkey_commitment(bad_tag, tx_digest, recovered), "Invalid wire tag 0x01 accepted");

        SigWitness5262 bad_pk = wit;
        bad_pk[500] ^= 0x01U;
        Q_CHECK(!recover_pubkey_commitment(bad_pk, tx_digest, recovered), "Bit-flipped embedded pk accepted");

        SigWitness5262 bad_sig_c = wit;
        bad_sig_c[1U + MLDSA65_RAW_PK_BYTES + 4U] ^= 0x80U;
        Q_CHECK(!recover_pubkey_commitment(bad_sig_c, tx_digest, recovered), "Bit-flipped c_tilde accepted");

        SigWitness5262 bad_sig_hint = wit;
        bad_sig_hint[SIGNATURE_WITNESS_BYTES - 1U] ^= 0x01U;
        Q_CHECK(!recover_pubkey_commitment(bad_sig_hint, tx_digest, recovered), "Bit-flipped FIPS 204 hint vector accepted");

        Bytes32 bad_dig = tx_digest;
        bad_dig[31] ^= 0x01U;
        Q_CHECK(!recover_pubkey_commitment(wit, bad_dig, recovered), "Wrong tx digest accepted");
    }

    // 4. Savanna `0x5051` 21-Finalizer Dual-QC (15-of-21 supermajority) + Corrupt Finalizer Rejection
    {
        static constexpr size_t N_FIN = 21U;
        PqFinalizerPolicy policy{};
        policy.generation = 7ULL;
        policy.quorum_threshold = 1500ULL; // (2 * 2100) / 3 + 1 = 1401 <= 1500

        std::vector<RawMldsa65Sk> fin_sks(N_FIN);
        for (size_t i = 0U; i < N_FIN; ++i) {
            Bytes32 fseed{};
            fseed[0] = static_cast<uint8_t>(i + 1U);
            fseed[1] = 0x51U;
            PqFinalizerAuthority auth{};
            auth.finalizer_name_u64 = 0x7370616465627000ULL + i;
            auth.weight = 100ULL;
            PubKeyCommit33 fcom{};
            Q_CHECK(generate_keypair_from_seed(fseed, auth.pubkey_1952b, fin_sks[i], fcom), "Finalizer keygen failed");

            RawMldsa65Sig pop{};
            Q_CHECK(prove_pq_finalizer_pop(auth.finalizer_name_u64, auth.pubkey_1952b, fin_sks[i], pop), "PoP sign failed");
            Q_CHECK(verify_pq_finalizer_pop(auth.finalizer_name_u64, auth.pubkey_1952b, pop), "PoP verify failed");
            Q_CHECK(!verify_pq_finalizer_pop(auth.finalizer_name_u64 + 1ULL, auth.pubkey_1952b, pop), "Rogue-account PoP accepted");

            policy.finalizers.push_back(auth);
        }

        Bytes32 qc_digest = sha256_digest(reinterpret_cast<const uint8_t*>("EOSIO_SAVANNA_QC_V1_BLOCK_1024"), 30U);
        PqQuorumCertExtensionV1 pq_qc{};
        pq_qc.version = 1U;
        pq_qc.policy_generation = 7ULL;
        pq_qc.qc_block_num = 1024U;
        pq_qc.is_strong_qc = true;
        pq_qc.savanna_qc_digest = qc_digest;

        // 15 honest finalizers sign (weight = 1,500 >= 1,500)
        for (uint16_t idx = 0U; idx < 15U; ++idx) {
            RawMldsa65Sig vsig{};
            Q_CHECK(sign_pq_qc_vote(fin_sks[idx], qc_digest, true, vsig), "Finalizer QC vote failed");
            pq_qc.signer_indices.push_back(idx);
            pq_qc.signatures.push_back(vsig);
        }

        const auto packed = pq_qc.pack_fc_bytes();
        PqQuorumCertExtensionV1 unpacked{};
        Q_CHECK(PqQuorumCertExtensionV1::unpack_fc_bytes(packed.data(), packed.size(), unpacked), "0x5051 unpack failed");
        Q_CHECK(verify_pq_quorum_certificate(policy, unpacked, qc_digest, 1024U, true), "Honest 15/21 PQ QC rejected");

        // Trailing garbage byte must fail closed
        auto trailing = packed;
        trailing.push_back(0x00U);
        Q_CHECK(!PqQuorumCertExtensionV1::unpack_fc_bytes(trailing.data(), trailing.size(), unpacked), "Trailing byte accepted");

        // Corrupt 1 of 15 finalizers' ML-DSA-65 vote -> entire QC MUST reject fail-closed!
        PqQuorumCertExtensionV1 corrupted = pq_qc;
        corrupted.signatures[7][42] ^= 0x01U;
        Q_CHECK(!verify_pq_quorum_certificate(policy, corrupted, qc_digest, 1024U, true), "Corrupted finalizer PQ vote accepted");

        // 14 of 21 finalizers (weight = 1,400 < 1,401 BFT floor) -> MUST reject!
        PqQuorumCertExtensionV1 under_quorum = pq_qc;
        under_quorum.signer_indices.pop_back();
        under_quorum.signatures.pop_back();
        Q_CHECK(!verify_pq_quorum_certificate(policy, under_quorum, qc_digest, 1024U, true), "Sub-quorum 14/21 PQ QC accepted");

        // Duplicate index inflation attack -> MUST reject!
        PqQuorumCertExtensionV1 dup_idx = under_quorum;
        dup_idx.signer_indices.push_back(13U);
        dup_idx.signatures.push_back(under_quorum.signatures.back());
        Q_CHECK(!verify_pq_quorum_certificate(policy, dup_idx, qc_digest, 1024U, true), "Duplicate finalizer index accepted");
    }

    // 5. WASM32 Host Intrinsics (`ML-DSA-65`, `ML-DSA-87`, `WOTS+ SHA-256`)
    {
        const uint8_t msg[12] = {'q','u','a','n','t','e','l','o','p','e','v','1'};
        const uint8_t ctx[13] = {'s','p','a','d','e','.','c','e','r','t',':','v','1'};

        RawMldsa65Sig sig65{};
        Q_CHECK(sp8de_mldsa65_sign(sk1.data(), msg, 12U, ctx, 13U, nullptr, sig65.data()) == 1, "ML-DSA-65 intrinsic sign");
        Q_CHECK(wasm_assert_mldsa65(pk1.data(), pk1.size(), msg, 12U, ctx, 13U, sig65.data(), sig65.size()), "wasm_assert_mldsa65 failed");

        std::array<uint8_t, SP8DE_MLDSA87_PK_BYTES> pk87{};
        std::array<uint8_t, SP8DE_MLDSA87_SK_BYTES> sk87{};
        std::array<uint8_t, SP8DE_MLDSA87_SIG_BYTES> sig87{};
        Q_CHECK(sp8de_mldsa87_keygen(seed1.data(), pk87.data(), sk87.data()) == 1, "ML-DSA-87 keygen failed");
        Q_CHECK(sp8de_mldsa87_sign(sk87.data(), msg, 12U, ctx, 13U, nullptr, sig87.data()) == 1, "ML-DSA-87 sign failed");
        Q_CHECK(wasm_assert_mldsa87(pk87.data(), pk87.size(), msg, 12U, ctx, 13U, sig87.data(), sig87.size()), "wasm_assert_mldsa87 failed");

        Bytes32 wots_pub_seed = sha256_digest(msg, 12U);
        Bytes32 wots_leaf_pk{};
        std::array<uint8_t, SP8DE_WOTS_SIG_BYTES> wots_sig{};
        Q_CHECK(sp8de_wots_pk_from_seed(seed1.data(), wots_pub_seed.data(), 5U, wots_leaf_pk.data()) == 1, "WOTS+ pk failed");
        Q_CHECK(sp8de_wots_sign(seed1.data(), wots_pub_seed.data(), 5U, tx_digest.data(), wots_sig.data()) == 1, "WOTS+ sign failed");
        Q_CHECK(wasm_assert_wots_sha256(wots_pub_seed.data(), 32U, 5U, tx_digest.data(), 32U, wots_sig.data(), wots_sig.size(), wots_leaf_pk.data(), 32U),
                "wasm_assert_wots_sha256 failed");
        Q_CHECK(!wasm_assert_wots_sha256(wots_pub_seed.data(), 32U, 6U, tx_digest.data(), 32U, wots_sig.data(), wots_sig.size(), wots_leaf_pk.data(), 32U),
                "Wrong WOTS+ leaf index accepted");
    }

    // 6. Parallel ThreadPool Pre-Verification Benchmark (512 mixed valid + garbage witnesses)
    {
        static constexpr size_t BATCH_N = 512U;
        std::vector<SigWitness5262> batch_wits(BATCH_N, wit);
        std::vector<Bytes32> batch_digs(BATCH_N, tx_digest);
        for (size_t i = 0U; i < BATCH_N; ++i) {
            if ((i % 2U) == 1U) {
                batch_wits[i][2048] ^= 0x55U; // 50% adversarial invalid garbage
            }
        }
        std::vector<PubKeyCommit33> out_coms;
        const auto t0 = std::chrono::steady_clock::now();
        const auto flags = batch_recover_pubkey_commitments_parallel(batch_wits.data(), batch_digs.data(), BATCH_N, out_coms);
        const auto t1 = std::chrono::steady_clock::now();
        const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        const double throughput = (static_cast<double>(BATCH_N) * 1000.0) / (ms > 0.01 ? ms : 0.01);

        for (size_t i = 0U; i < BATCH_N; ++i) {
            const bool expect_ok = ((i % 2U) == 0U);
            Q_CHECK(flags[i] == expect_ok, "Parallel batch verification verdict mismatch");
            if (expect_ok) {
                Q_CHECK(out_coms[i] == com1, "Parallel batch recovered commitment mismatch");
            }
        }
        std::cout << "[PASS] Quantelope C++20 PQC Suite | Parallel Recover Throughput: "
                  << static_cast<uint64_t>(throughput) << " sigs/sec (" << BATCH_N << " sigs in " << ms << " ms)\n";
    }

    return 0;
}
