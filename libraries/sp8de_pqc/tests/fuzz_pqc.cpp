// SPDX-License-Identifier: Apache-2.0
// libFuzzer targets for consensus-facing PQC parsers/verifiers (audit phase P1, flaw C2).
// Build with: clang++ -std=c++20 -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined
//             -DSP8DE_STATIC_BUILD -DQUANTELOPE_STATIC_BUILD -Iinclude -Isrc <sources> fuzz_pqc.cpp -DFUZZ_TARGET_QC=1   (or =2 for verify)
//
// Target 1 (FUZZ_TARGET_QC): attacker-controlled bytes of the `0x5051` block extension go through
//   unpack_fc_bytes -> canonical re-pack check -> verify_pq_quorum_certificate.
//   Findings: crashes/UB (ASan/UBSan), non-canonical encodings accepted (block-id malleability),
//   or ACCEPTING a certificate that is not the original valid one (forgery).
// Target 2 (FUZZ_TARGET_VERIFY): structured mutations of a valid (pk,msg,ctx,sig) fixture, plus raw
//   bytes, through sp8de_mldsa65_verify. Findings: crashes/UB or acceptance of a mutated input.
// Only random test keys are used (HR-01).

#include "quantelope/pqc_core.hpp"
#include "sp8de_pqc.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace quantelope::pqc;

namespace {

struct Fixture {
    PqFinalizerPolicy policy;
    PqFinalizerPolicy pending_policy;
    std::array<RawMldsa65Sk, 4> sks{};
    PqQuorumCertExtensionV1 valid_qc;
    std::vector<uint8_t> valid_qc_bytes;
    PqQuorumCertExtensionV2 valid_qc_v2;
    std::vector<uint8_t> valid_qc_v2_bytes;
    Bytes32 digest{};
    RawMldsa65Pk pk{};
    RawMldsa65Sk sk{};
    std::vector<uint8_t> msg;
    std::vector<uint8_t> ctx;
    RawMldsa65Sig sig{};

    Fixture() {
        policy.generation = 7ULL;
        pending_policy.generation = 8ULL;
        std::array<RawMldsa65Pk, 4> pks{};
        for (size_t i = 0; i < 4; ++i) {
            Bytes32 seed{};
            for (size_t b = 0; b < 32; ++b) seed[b] = static_cast<uint8_t>(0x30 + i * 17 + b);
            PubKeyCommit33 com{};
            if (!generate_keypair_from_seed(seed, pks[i], sks[i], com)) std::abort();
            if (i < 3) {
                PqFinalizerAuthority fa{i + 1, 1ULL, pks[i]};
                policy.finalizers.push_back(fa);
            }
            if (i >= 1) {
                PqFinalizerAuthority fp{i + 1, 1ULL, pks[i]};
                pending_policy.finalizers.push_back(fp);
            }
        }
        policy.quorum_threshold = 3ULL;
        pending_policy.quorum_threshold = 3ULL;
        for (size_t b = 0; b < 32; ++b) digest[b] = static_cast<uint8_t>(0xA0 + b);
        valid_qc.version = 1U;
        valid_qc.policy_generation = policy.generation;
        valid_qc.qc_block_num = 1234U;
        valid_qc.is_strong_qc = true;
        valid_qc.savanna_qc_digest = digest;
        for (uint16_t i = 0; i < 3; ++i) {
            RawMldsa65Sig s{};
            if (!sign_pq_qc_vote(sks[i], digest, true, s)) std::abort();
            valid_qc.signer_indices.push_back(i);
            valid_qc.signatures.push_back(s);
        }
        valid_qc_bytes = valid_qc.pack_fc_bytes();
        if (!verify_pq_quorum_certificate(policy, valid_qc, digest, 1234U, true, 1U)) std::abort();

        valid_qc_v2.version = 2U;
        valid_qc_v2.qc_block_num = 1234U;
        valid_qc_v2.savanna_qc_digest = digest;
        valid_qc_v2.active_policy_sigs.policy_generation = policy.generation;
        valid_qc_v2.active_policy_sigs.strong_indices = {0U, 1U, 2U};
        valid_qc_v2.active_policy_sigs.strong_sigs = valid_qc.signatures;
        PqPolicyQcSigsV2 pend;
        pend.policy_generation = pending_policy.generation;
        pend.strong_indices = {0U, 1U, 2U};
        RawMldsa65Sig s3{};
        if (!sign_pq_qc_vote(sks[3], digest, true, s3)) std::abort();
        pend.strong_sigs = {valid_qc.signatures[1], valid_qc.signatures[2], s3};
        valid_qc_v2.pending_policy_sigs = std::move(pend);
        valid_qc_v2_bytes = valid_qc_v2.pack_fc_bytes();
        if (!verify_pq_quorum_certificate_v2(policy, &pending_policy, valid_qc_v2, digest, 1234U, true, 1U)) std::abort();

        Bytes32 s2{};
        for (size_t b = 0; b < 32; ++b) s2[b] = static_cast<uint8_t>(0x77 ^ b);
        PubKeyCommit33 com2{};
        if (!generate_keypair_from_seed(s2, pk, sk, com2)) std::abort();
        msg.assign(64, 0x42);
        ctx.assign({'f', 'u', 'z', 'z'});
        if (sp8de_mldsa65_sign(sk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), nullptr, sig.data()) != 1) std::abort();
    }
};

Fixture& fx() {
    static Fixture f;
    return f;
}

}  // namespace

#if defined(FUZZ_TARGET_QC)

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    if (const char* out = std::getenv("QC_SEED_OUT")) {
        FILE* f = std::fopen(out, "wb");
        if (f) {
            std::fwrite(fx().valid_qc_bytes.data(), 1, fx().valid_qc_bytes.size(), f);
            std::fclose(f);
        }
        std::exit(0);
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    Fixture& F = fx();
    PqQuorumCertExtensionV1 qc;
    if (!PqQuorumCertExtensionV1::unpack_fc_bytes(data, size, qc)) return 0;

    // Canonical encoding: whatever the parser accepts must re-encode to the identical bytes,
    // otherwise two different byte strings describe the same certificate (block-id malleability).
    const std::vector<uint8_t> re = qc.pack_fc_bytes();
    if (re.size() != size || (size && std::memcmp(re.data(), data, size) != 0)) {
        std::fprintf(stderr, "FINDING: non-canonical 0x5051 encoding accepted (len in=%zu re-packed=%zu)\n", size, re.size());
        __builtin_trap();
    }

    PqFinalizerPolicy p = F.policy;
    p.generation = qc.policy_generation;
    const bool ok = verify_pq_quorum_certificate(p, qc, qc.savanna_qc_digest, qc.qc_block_num, qc.is_strong_qc, 1U);
    if (ok) {
        // The only certificate that may verify is one made of genuine finalizer signatures over *this* digest/strength.
        // Re-verify independently against the bytes of the fixture signatures: every accepted signature must be a real one.
        for (size_t i = 0; i < qc.signer_indices.size(); ++i) {
            const uint16_t idx = qc.signer_indices[i];
            Bytes32 dg = qc.savanna_qc_digest;
            RawMldsa65Sig expect{};
            if (!sign_pq_qc_vote(F.sks[idx], dg, qc.is_strong_qc, expect) || expect != qc.signatures[i]) {
                std::fprintf(stderr, "FINDING: certificate verified with a signature that differs from the canonical one (malleable signature)\n");
                __builtin_trap();
            }
        }
    }
    return 0;
}

#elif defined(FUZZ_TARGET_VERIFY)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    Fixture& F = fx();
    if (size == 0) return 0;
    const uint8_t mode = data[0];
    if (mode & 1U) {
        // raw mode: arbitrary pk/sig/msg/ctx carved out of the input (all must be handled without UB)
        if (size < 1 + 1952 + 3309 + 1) return 0;
        const uint8_t* pk = data + 1;
        const uint8_t* sig = pk + 1952;
        const uint8_t clen = sig[3309];
        const uint8_t* rest = sig + 3309 + 1;
        const size_t rem = size - (1 + 1952 + 3309 + 1);
        const size_t cl = std::min<size_t>(clen, rem);
        (void)sp8de_mldsa65_verify(pk, rest + cl, rem - cl, rest, cl, sig);
        return 0;
    }
    // mutation mode: list of 4-byte records {target, pos_lo, pos_hi, xor}
    RawMldsa65Pk pk = F.pk;
    RawMldsa65Sig sig = F.sig;
    std::vector<uint8_t> msg = F.msg, ctx = F.ctx;
    bool mutated = false;
    for (size_t i = 1; i + 4 <= size; i += 4) {
        const uint8_t target = data[i] & 3U;
        const size_t pos = static_cast<size_t>(data[i + 1]) | (static_cast<size_t>(data[i + 2]) << 8);
        const uint8_t x = data[i + 3];
        if (x == 0) continue;
        switch (target) {
            case 0: sig[pos % sig.size()] ^= x; mutated = true; break;
            case 1: pk[pos % pk.size()] ^= x; mutated = true; break;
            case 2: msg[pos % msg.size()] ^= x; mutated = true; break;
            default: ctx[pos % ctx.size()] ^= x; mutated = true; break;
        }
    }
    const int rc = sp8de_mldsa65_verify(pk.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sig.data());
    const bool same = (pk == F.pk) && (sig == F.sig) && msg == F.msg && ctx == F.ctx;
    if (rc == 1 && !same) {
        std::fprintf(stderr, "FINDING: mutated (pk,msg,ctx,sig) accepted by sp8de_mldsa65_verify\n");
        __builtin_trap();
    }
    if (!mutated && rc != 1) __builtin_trap();
    return 0;
}

#elif defined(FUZZ_TARGET_QC_V2)

extern "C" int LLVMFuzzerInitialize(int*, char***) {
    if (const char* out = std::getenv("QC_V2_SEED_OUT")) {
        FILE* f = std::fopen(out, "wb");
        if (f) {
            std::fwrite(fx().valid_qc_v2_bytes.data(), 1, fx().valid_qc_v2_bytes.size(), f);
            std::fclose(f);
        }
        std::exit(0);
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    Fixture& F = fx();
    PqQuorumCertExtensionV2 qc;
    if (!PqQuorumCertExtensionV2::unpack_fc_bytes(data, size, qc)) return 0;

    const std::vector<uint8_t> re = qc.pack_fc_bytes();
    if (re.size() != size || (size && std::memcmp(re.data(), data, size) != 0)) {
        std::fprintf(stderr, "FINDING: non-canonical V2 0x5051 encoding accepted (len in=%zu re-packed=%zu)\n", size, re.size());
        __builtin_trap();
    }

    PqFinalizerPolicy ap = F.policy;
    ap.generation = qc.active_policy_sigs.policy_generation;
    PqFinalizerPolicy pp = F.pending_policy;
    const PqFinalizerPolicy* pp_ptr = nullptr;
    if (qc.pending_policy_sigs) {
        pp.generation = qc.pending_policy_sigs->policy_generation;
        pp_ptr = &pp;
    }
    const bool expected_strong = qc.active_policy_sigs.weak_indices.empty() &&
                                 (!qc.pending_policy_sigs || qc.pending_policy_sigs->weak_indices.empty());
    const bool ok = verify_pq_quorum_certificate_v2(ap, pp_ptr, qc, qc.savanna_qc_digest, qc.qc_block_num, expected_strong, 1U);
    if (ok) {
        auto check_sigs = [&](const PqPolicyQcSigsV2& ps, size_t sk_offset) {
            for (size_t i = 0; i < ps.strong_indices.size(); ++i) {
                RawMldsa65Sig expect{};
                if (!sign_pq_qc_vote(F.sks[sk_offset + ps.strong_indices[i]], qc.savanna_qc_digest, true, expect) || expect != ps.strong_sigs[i]) {
                    std::fprintf(stderr, "FINDING: forged/malleable V2 strong signature accepted\n");
                    __builtin_trap();
                }
            }
            for (size_t i = 0; i < ps.weak_indices.size(); ++i) {
                RawMldsa65Sig expect{};
                if (!sign_pq_qc_vote(F.sks[sk_offset + ps.weak_indices[i]], qc.savanna_qc_digest, false, expect) || expect != ps.weak_sigs[i]) {
                    std::fprintf(stderr, "FINDING: forged/malleable V2 weak signature accepted\n");
                    __builtin_trap();
                }
            }
        };
        check_sigs(qc.active_policy_sigs, 0U);
        if (qc.pending_policy_sigs) {
            check_sigs(*qc.pending_policy_sigs, 1U);
        }
    }
    return 0;
}

#else
#error "define FUZZ_TARGET_QC, FUZZ_TARGET_QC_V2, or FUZZ_TARGET_VERIFY"
#endif
