// SPDX-License-Identifier: Apache-2.0
// Quantelope V2 Consensus Tests: canonical LEB128 0x5051 V2 parsing, mixed strong+weak quorum,
// dual active+pending finalizer policy rotation, cross-policy equivocation rejection, and PoP checks.

#include "quantelope/pqc_core.hpp"
#include "sp8de_pqc.h"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define QNT_CHECK(cond) \
    do { \
        if (!(cond)) { \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::exit(1); \
        } \
    } while (0)

using namespace quantelope::pqc;

namespace {

struct KeySet {
    RawMldsa65Pk pk{};
    RawMldsa65Sk sk{};
    PubKeyCommit33 com{};
};

KeySet make_key(uint8_t tag) {
    Bytes32 seed{};
    for (size_t i = 0; i < 32U; ++i) {
        seed[i] = static_cast<uint8_t>(tag * 37U + i * 13U + 5U);
    }
    KeySet ks;
    const bool ok = generate_keypair_from_seed(seed, ks.pk, ks.sk, ks.com);
    QNT_CHECK(ok);
    return ks;
}

PqFinalizerPolicy make_policy(uint64_t gen, const std::vector<KeySet>& keys, const std::vector<uint64_t>& weights) {
    QNT_CHECK(keys.size() == weights.size());
    PqFinalizerPolicy pol;
    pol.generation = gen;
    uint64_t total = 0ULL;
    for (size_t i = 0; i < keys.size(); ++i) {
        PqFinalizerAuthority a;
        a.finalizer_name_u64 = i + 1U;
        a.weight = weights[i];
        a.pubkey_1952b = keys[i].pk;
        total += weights[i];
        pol.finalizers.push_back(a);
    }
    pol.quorum_threshold = (2ULL * total) / 3ULL + 1ULL;
    return pol;
}

} // namespace

int main() {
    std::printf("=== Quantelope V2 Consensus Tests ===\n");

    const KeySet k0 = make_key(1);
    const KeySet k1 = make_key(2);
    const KeySet k2 = make_key(3);
    const KeySet k3 = make_key(4);

    const std::vector<KeySet> active_keys = {k0, k1, k2};
    const std::vector<KeySet> pending_keys = {k1, k2, k3};
    const PqFinalizerPolicy active_pol = make_policy(1ULL, active_keys, {1ULL, 1ULL, 1ULL});
    const PqFinalizerPolicy pending_pol = make_policy(2ULL, pending_keys, {1ULL, 1ULL, 1ULL});

    Bytes32 digest{};
    for (size_t i = 0; i < 32U; ++i) digest[i] = static_cast<uint8_t>(0x90U ^ i);

    // 1. Single-vote strong vs weak domain separation
    {
        RawMldsa65Sig strong_sig{};
        QNT_CHECK(sign_pq_qc_vote(k0.sk, digest, true, strong_sig));
        QNT_CHECK(verify_pq_qc_single_vote(k0.pk, digest, true, strong_sig));
        QNT_CHECK(!verify_pq_qc_single_vote(k0.pk, digest, false, strong_sig));
        QNT_CHECK(!verify_pq_qc_single_vote(k1.pk, digest, true, strong_sig));
    }

    // 2. V2 single policy: mixed strong + weak quorum
    {
        RawMldsa65Sig s0{}, w1{}, w2{};
        QNT_CHECK(sign_pq_qc_vote(k0.sk, digest, true, s0));
        QNT_CHECK(sign_pq_qc_vote(k1.sk, digest, false, w1));
        QNT_CHECK(sign_pq_qc_vote(k2.sk, digest, false, w2));

        PqQuorumCertExtensionV2 qc;
        qc.version = 2U;
        qc.qc_block_num = 500U;
        qc.savanna_qc_digest = digest;
        qc.active_policy_sigs.policy_generation = 1ULL;
        qc.active_policy_sigs.strong_indices = {0U};
        qc.active_policy_sigs.strong_sigs = {s0};
        qc.active_policy_sigs.weak_indices = {1U, 2U};
        qc.active_policy_sigs.weak_sigs = {w1, w2};

        const auto packed = qc.pack_fc_bytes();
        PqQuorumCertExtensionV2 decoded;
        QNT_CHECK(PqQuorumCertExtensionV2::unpack_fc_bytes(packed.data(), packed.size(), decoded));
        QNT_CHECK(decoded.pack_fc_bytes() == packed);

        QNT_CHECK(verify_pq_quorum_certificate_v2(active_pol, nullptr, decoded, digest, 500U, false, 2U));
        QNT_CHECK(!verify_pq_quorum_certificate_v2(active_pol, nullptr, decoded, digest, 500U, true, 2U));
        QNT_CHECK(!verify_pq_quorum_certificate_v2(active_pol, &pending_pol, decoded, digest, 500U, false, 2U));

        // C-ABI parity
        std::vector<uint64_t> aw = {1ULL, 1ULL, 1ULL};
        std::vector<uint8_t> apks(3U * MLDSA65_RAW_PK_BYTES);
        for (size_t i = 0; i < 3U; ++i) {
            std::memcpy(apks.data() + i * MLDSA65_RAW_PK_BYTES, active_keys[i].pk.data(), MLDSA65_RAW_PK_BYTES);
        }
        QNT_CHECK(quantelope_verify_pq_qc_v2(
            1ULL, 3ULL, 3U, aw.data(), apks.data(),
            0ULL, 0ULL, 0U, nullptr, nullptr,
            packed.data(), packed.size(), digest.data(), 500U, 0U, 2U) == 0);
        QNT_CHECK(quantelope_verify_pq_qc_v2(
            1ULL, 3ULL, 3U, aw.data(), apks.data(),
            0ULL, 0ULL, 0U, nullptr, nullptr,
            packed.data(), packed.size(), digest.data(), 500U, 1U, 2U) != 0);

        // Trailing garbage rejected
        std::vector<uint8_t> trailing = packed;
        trailing.push_back(0x00U);
        PqQuorumCertExtensionV2 dummy;
        QNT_CHECK(!PqQuorumCertExtensionV2::unpack_fc_bytes(trailing.data(), trailing.size(), dummy));

        // Non-minimal LEB128 (encode weak count 2 as 0x82 0x00 instead of 0x02) rejected
        std::vector<uint8_t> bad_leb = packed;
        const size_t weak_cnt_off = 1U + 4U + 32U + 8U + 1U + 2U + 1U + MLDSA65_RAW_SIG_BYTES;
        QNT_CHECK(bad_leb[weak_cnt_off] == 0x02U);
        bad_leb[weak_cnt_off] = 0x82U;
        bad_leb.insert(bad_leb.begin() + static_cast<std::ptrdiff_t>(weak_cnt_off + 1U), 0x00U);
        QNT_CHECK(!PqQuorumCertExtensionV2::unpack_fc_bytes(bad_leb.data(), bad_leb.size(), dummy));
    }

    // 3. V2 active + pending dual policy rotation and cross-policy equivocation rejection
    {
        RawMldsa65Sig s0{}, s1{}, s2{}, s3{}, w1{};
        QNT_CHECK(sign_pq_qc_vote(k0.sk, digest, true, s0));
        QNT_CHECK(sign_pq_qc_vote(k1.sk, digest, true, s1));
        QNT_CHECK(sign_pq_qc_vote(k2.sk, digest, true, s2));
        QNT_CHECK(sign_pq_qc_vote(k3.sk, digest, true, s3));
        QNT_CHECK(sign_pq_qc_vote(k1.sk, digest, false, w1));

        PqQuorumCertExtensionV2 dual;
        dual.version = 2U;
        dual.qc_block_num = 777U;
        dual.savanna_qc_digest = digest;
        dual.active_policy_sigs.policy_generation = 1ULL;
        dual.active_policy_sigs.strong_indices = {0U, 1U, 2U};
        dual.active_policy_sigs.strong_sigs = {s0, s1, s2};

        PqPolicyQcSigsV2 pend;
        pend.policy_generation = 2ULL;
        pend.strong_indices = {0U, 1U, 2U};
        pend.strong_sigs = {s1, s2, s3};
        dual.pending_policy_sigs = pend;

        const auto packed_dual = dual.pack_fc_bytes();
        PqQuorumCertExtensionV2 decoded;
        QNT_CHECK(PqQuorumCertExtensionV2::unpack_fc_bytes(packed_dual.data(), packed_dual.size(), decoded));
        QNT_CHECK(verify_pq_quorum_certificate_v2(active_pol, &pending_pol, decoded, digest, 777U, true, 2U));

        std::vector<uint64_t> w = {1ULL, 1ULL, 1ULL};
        std::vector<uint8_t> apks(3U * MLDSA65_RAW_PK_BYTES), ppks(3U * MLDSA65_RAW_PK_BYTES);
        for (size_t i = 0; i < 3U; ++i) {
            std::memcpy(apks.data() + i * MLDSA65_RAW_PK_BYTES, active_keys[i].pk.data(), MLDSA65_RAW_PK_BYTES);
            std::memcpy(ppks.data() + i * MLDSA65_RAW_PK_BYTES, pending_keys[i].pk.data(), MLDSA65_RAW_PK_BYTES);
        }
        QNT_CHECK(quantelope_verify_pq_qc_v2(
            1ULL, 3ULL, 3U, w.data(), apks.data(),
            2ULL, 3ULL, 3U, w.data(), ppks.data(),
            packed_dual.data(), packed_dual.size(), digest.data(), 777U, 1U, 2U) == 0);

        // Dual finalizer k1 equivocates: strong on active, weak on pending -> MUST FAIL
        PqQuorumCertExtensionV2 equiv = dual;
        equiv.pending_policy_sigs->strong_indices = {1U, 2U};
        equiv.pending_policy_sigs->strong_sigs = {s2, s3};
        equiv.pending_policy_sigs->weak_indices = {0U};
        equiv.pending_policy_sigs->weak_sigs = {w1};
        QNT_CHECK(!verify_pq_quorum_certificate_v2(active_pol, &pending_pol, equiv, digest, 777U, false, 2U));
    }

    // 4. pqpk description parser edge cases
    {
        std::string hex;
        hex.reserve(MLDSA65_RAW_PK_BYTES * 2U);
        const char* hx = "0123456789abcdef";
        for (uint8_t b : k0.pk) {
            hex.push_back(hx[b >> 4U]);
            hex.push_back(hx[b & 0x0FU]);
        }
        RawMldsa65Pk parsed{};
        QNT_CHECK(parse_pqpk_from_description("spadebp11111|pqpk:" + hex, parsed));
        QNT_CHECK(parsed == k0.pk);
        QNT_CHECK(!parse_pqpk_from_description("spadebp11111|pqpk:" + hex + "aa", parsed));
        QNT_CHECK(!parse_pqpk_from_description("spadebp11111|pqpk:deadbeef", parsed));
    }

    // 5. 2-of-3 BFT ceil(2*W/3)=2 quorum (1-of-3 fault tolerant), 1-of-3 sub-quorum rejection, & C-ABI PoP
    {
        PqFinalizerPolicy pol_2of3 = active_pol;
        pol_2of3.quorum_threshold = 2ULL;

        RawMldsa65Sig s0{}, s1{};
        QNT_CHECK(sign_pq_qc_vote(k0.sk, digest, true, s0));
        QNT_CHECK(sign_pq_qc_vote(k1.sk, digest, true, s1));

        PqQuorumCertExtensionV2 qc_2of3;
        qc_2of3.version = 2U;
        qc_2of3.qc_block_num = 888U;
        qc_2of3.savanna_qc_digest = digest;
        qc_2of3.active_policy_sigs.policy_generation = 1ULL;
        qc_2of3.active_policy_sigs.strong_indices = {0U, 1U};
        qc_2of3.active_policy_sigs.strong_sigs = {s0, s1};
        QNT_CHECK(verify_pq_quorum_certificate_v2(pol_2of3, nullptr, qc_2of3, digest, 888U, true, 2U));

        // 1-of-3 MUST FAIL
        PqQuorumCertExtensionV2 qc_1of3 = qc_2of3;
        qc_1of3.active_policy_sigs.strong_indices = {0U};
        qc_1of3.active_policy_sigs.strong_sigs = {s0};
        QNT_CHECK(!verify_pq_quorum_certificate_v2(pol_2of3, nullptr, qc_1of3, digest, 888U, true, 2U));

        // Majority guard: threshold=1 on W=3 MUST FAIL even if signed
        PqFinalizerPolicy bad_thresh = active_pol;
        bad_thresh.quorum_threshold = 1ULL;
        QNT_CHECK(!verify_pq_quorum_certificate_v2(bad_thresh, nullptr, qc_2of3, digest, 888U, true, 2U));

        // C-ABI PoP round-trip
        RawMldsa65Sig pop_sig{};
        const uint64_t fin_name = 0xC5E1A51000000001ULL;
        QNT_CHECK(quantelope_mldsa65_prove_pop(fin_name, k0.pk.data(), k0.sk.data(), pop_sig.data()) == 0);
        QNT_CHECK(quantelope_mldsa65_verify_pop(fin_name, k0.pk.data(), pop_sig.data()) == 0);
        QNT_CHECK(quantelope_mldsa65_verify_pop(fin_name + 1ULL, k0.pk.data(), pop_sig.data()) != 0);
    }

    std::printf("[PASS] Quantelope V2 Consensus Tests (canonical LEB128, mixed strong+weak, dual-policy rotation, 2-of-3 BFT, PoP, pqpk parser)\n");
    return 0;
}
