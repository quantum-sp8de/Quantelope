// SPDX-License-Identifier: Apache-2.0
// Differential conformance test: libquantelope_core (consensus ML-DSA) vs liboqs (independent
// pq-crystals-derived ML-DSA, FIPS 204 final).  Audit Phase P1 / flaw C2.
//
// For every iteration the SAME randomness is injected into both implementations
// (liboqs via OQS_randombytes_custom_algorithm), so outputs must be BYTE-IDENTICAL:
//   * keygen(xi)                      -> pk, sk equal
//   * sign(sk, msg, ctx, rnd)         -> signature equal (rnd = 0^32 for deterministic mode)
//   * cross-verify                    -> each impl accepts the other's signature
//   * mutated sig / msg / ctx / pk    -> both impls reject, and always agree with each other
//
// Build (inside the Linux build container, see docs in the audit plan):
//   g++ -std=c++20 -O2 -pthread -I<spring>/libraries/sp8de_pqc/include -I<liboqs>/build/include \
//       differential_vs_liboqs.cpp -L<dir with libquantelope_core.so> -lquantelope_core \
//       <liboqs>/build/lib/liboqs.a -o diff_oqs
// Usage: diff_oqs <iterations> <threads> <keygen_every> [seed_hex_32]
// Only random test keys are used (HR-01: no production key material is ever read).

#include <oqs/oqs.h>
#include "sp8de_pqc.h"

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

struct Xoshiro {
    uint64_t s[4];
    static uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }
    static uint64_t splitmix(uint64_t& x) {
        uint64_t z = (x += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    explicit Xoshiro(uint64_t seed) {
        for (auto& v : s) v = splitmix(seed);
    }
    uint64_t next() {
        const uint64_t r = rotl(s[1] * 5, 7) * 9;
        const uint64_t t = s[1] << 17;
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
        s[2] ^= t; s[3] = rotl(s[3], 45);
        return r;
    }
    void fill(uint8_t* p, size_t n) {
        size_t i = 0;
        while (i < n) {
            uint64_t v = next();
            for (int b = 0; b < 8 && i < n; ++b, ++i) p[i] = static_cast<uint8_t>(v >> (8 * b));
        }
    }
    uint64_t below(uint64_t n) { return next() % n; }
};

thread_local const uint8_t* tl_feed = nullptr;
thread_local size_t tl_left = 0;

void feed_rng(uint8_t* out, size_t n) {
    if (n > tl_left) {
        std::fprintf(stderr, "FATAL: liboqs requested %zu random bytes, only %zu fed\n", n, tl_left);
        std::abort();
    }
    std::memcpy(out, tl_feed, n);
    tl_feed += n;
    tl_left -= n;
}

struct Alg {
    const char* oqs_name;
    size_t pk, sk, sig;
    int32_t (*keygen)(const uint8_t*, uint8_t*, uint8_t*);
    int32_t (*sign)(const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*, uint8_t*);
    int32_t (*verify)(const uint8_t*, const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);
};

struct Stats {
    std::atomic<uint64_t> keygen_ok{0}, keygen_bad{0};
    std::atomic<uint64_t> sign_equal{0}, sign_diff{0};
    std::atomic<uint64_t> xverify_ok{0}, xverify_bad{0};
    std::atomic<uint64_t> neg_agree_reject{0}, neg_disagree{0}, neg_both_accept{0};
    std::atomic<uint64_t> rng_misuse{0};
};

void log_case(const char* kind, uint64_t seed, uint64_t iter) {
    static std::atomic<int> printed{0};
    if (printed.fetch_add(1) < 12) {
        std::fprintf(stderr, "MISMATCH kind=%s base_seed=%016llx iter=%llu\n", kind,
                     static_cast<unsigned long long>(seed), static_cast<unsigned long long>(iter));
    }
}

void worker(const Alg& alg, uint64_t base_seed, unsigned tid, uint64_t begin, uint64_t end, uint64_t keygen_every,
            Stats& st) {
    Xoshiro rng(base_seed ^ (0xA5A5A5A5ULL * (tid + 1)));
    OQS_SIG* oqs = OQS_SIG_new(alg.oqs_name);
    if (!oqs) { std::fprintf(stderr, "FATAL: OQS_SIG_new(%s) failed\n", alg.oqs_name); std::abort(); }

    std::vector<uint8_t> pk(alg.pk), sk(alg.sk), pk2(alg.pk), sk2(alg.sk);
    std::vector<uint8_t> sigA(alg.sig), sigB(alg.sig), tmp(alg.sig);
    std::vector<uint8_t> msg, ctx(255), mut_pk(alg.pk);
    uint8_t xi[32], rnd[32];

    for (uint64_t it = begin; it < end; ++it) {
        if (((it - begin) % keygen_every) == 0) {
            rng.fill(xi, 32);
            if (alg.keygen(xi, pk.data(), sk.data()) != 1) { st.keygen_bad++; log_case("ours_keygen_rc", base_seed, it); continue; }
            tl_feed = xi; tl_left = 32;
            if (OQS_SIG_keypair(oqs, pk2.data(), sk2.data()) != OQS_SUCCESS || tl_left != 0) { st.rng_misuse++; }
            if (pk == pk2 && sk == sk2) st.keygen_ok++; else { st.keygen_bad++; log_case("keygen", base_seed, it); continue; }
        }

        const uint64_t cls = rng.below(100);
        size_t mlen = cls < 25 ? rng.below(33) : cls < 75 ? 33 + rng.below(992) : cls < 95 ? 1025 + rng.below(3072) : 4097 + rng.below(12288);
        msg.resize(mlen);
        if (mlen) rng.fill(msg.data(), mlen);
        const size_t clen = (rng.below(4) == 0) ? 0 : rng.below(256);
        if (clen) rng.fill(ctx.data(), clen);
        const bool deterministic = rng.below(2) == 0;
        if (deterministic) std::memset(rnd, 0, 32); else rng.fill(rnd, 32);

        if (alg.sign(sk.data(), msg.data(), mlen, ctx.data(), clen, deterministic ? nullptr : rnd, sigA.data()) != 1) {
            st.sign_diff++; log_case("ours_sign_rc", base_seed, it); continue;
        }
        size_t sig2_len = 0;
        tl_feed = rnd; tl_left = 32;
        if (OQS_SIG_sign_with_ctx_str(oqs, sigB.data(), &sig2_len, msg.data(), mlen, ctx.data(), clen, sk.data()) != OQS_SUCCESS ||
            sig2_len != alg.sig) {
            st.sign_diff++; log_case("oqs_sign_rc", base_seed, it); continue;
        }
        if (tl_left != 0) st.rng_misuse++;
        if (sigA == sigB) st.sign_equal++; else { st.sign_diff++; log_case("sign_bytes", base_seed, it); }

        const bool o1 = alg.verify(pk.data(), msg.data(), mlen, ctx.data(), clen, sigB.data()) == 1;
        const bool o2 = OQS_SIG_verify_with_ctx_str(oqs, msg.data(), mlen, sigA.data(), alg.sig, ctx.data(), clen, pk.data()) == OQS_SUCCESS;
        if (o1 && o2) st.xverify_ok++; else { st.xverify_bad++; log_case("cross_verify", base_seed, it); }

        // negative / mutation case
        std::vector<uint8_t> m2 = msg, c2(ctx.begin(), ctx.begin() + clen);
        std::vector<uint8_t> s2 = sigA;
        const uint8_t* pk_use = pk.data();
        switch (rng.below(5)) {
            case 0: { size_t b = rng.below(alg.sig * 8); s2[b / 8] ^= static_cast<uint8_t>(1U << (b % 8)); break; }
            case 1: { if (m2.empty()) m2.push_back(0x5a); else { size_t b = rng.below(m2.size() * 8); m2[b / 8] ^= static_cast<uint8_t>(1U << (b % 8)); } break; }
            case 2: { if (c2.empty()) c2.push_back(0x01); else if (rng.below(2)) c2.pop_back(); else c2[rng.below(c2.size())] ^= 0x80; break; }
            case 3: { mut_pk = pk; size_t b = rng.below(alg.pk * 8); mut_pk[b / 8] ^= static_cast<uint8_t>(1U << (b % 8)); pk_use = mut_pk.data(); break; }
            default: { rng.fill(tmp.data(), alg.sig); s2 = tmp; break; }
        }
        const bool a = alg.verify(pk_use, m2.data(), m2.size(), c2.data(), c2.size(), s2.data()) == 1;
        const bool b = OQS_SIG_verify_with_ctx_str(oqs, m2.data(), m2.size(), s2.data(), alg.sig, c2.data(), c2.size(), pk_use) == OQS_SUCCESS;
        if (a != b) { st.neg_disagree++; log_case("negative_disagree", base_seed, it); }
        else if (a && b) { st.neg_both_accept++; log_case("negative_both_accept(malleable?)", base_seed, it); }
        else st.neg_agree_reject++;
    }
    OQS_SIG_free(oqs);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 4) { std::fprintf(stderr, "usage: %s <iterations> <threads> <keygen_every> [seed_hex_16]\n", argv[0]); return 2; }
    const uint64_t iters = std::strtoull(argv[1], nullptr, 10);
    const unsigned threads = static_cast<unsigned>(std::strtoul(argv[2], nullptr, 10));
    const uint64_t kg_every = std::strtoull(argv[3], nullptr, 10);
    uint64_t seed;
    if (argc >= 5) seed = std::strtoull(argv[4], nullptr, 16);
    else { std::ifstream ur("/dev/urandom", std::ios::binary); ur.read(reinterpret_cast<char*>(&seed), sizeof(seed)); }

    OQS_randombytes_custom_algorithm(feed_rng);
    std::printf("liboqs version %s | base_seed=%016llx | iterations/alg=%llu threads=%u keygen_every=%llu\n",
                OQS_version(), static_cast<unsigned long long>(seed), static_cast<unsigned long long>(iters), threads,
                static_cast<unsigned long long>(kg_every));

    const Alg algs[2] = {
        {"ML-DSA-65", SP8DE_MLDSA65_PK_BYTES, SP8DE_MLDSA65_SK_BYTES, SP8DE_MLDSA65_SIG_BYTES, sp8de_mldsa65_keygen, sp8de_mldsa65_sign, sp8de_mldsa65_verify},
        {"ML-DSA-87", SP8DE_MLDSA87_PK_BYTES, SP8DE_MLDSA87_SK_BYTES, SP8DE_MLDSA87_SIG_BYTES, sp8de_mldsa87_keygen, sp8de_mldsa87_sign, sp8de_mldsa87_verify},
    };
    int rc = 0;
    for (const Alg& alg : algs) {
        Stats st;
        std::vector<std::thread> pool;
        const uint64_t per = (iters + threads - 1) / threads;
        for (unsigned t = 0; t < threads; ++t) {
            const uint64_t b = t * per, e = std::min<uint64_t>(iters, b + per);
            if (b < e) pool.emplace_back(worker, std::cref(alg), seed, t, b, e, kg_every, std::ref(st));
        }
        for (auto& th : pool) th.join();
        std::printf("[%s] keygen ok=%llu bad=%llu | sign byte-equal=%llu diff=%llu | cross-verify ok=%llu bad=%llu | "
                    "mutations: both-reject=%llu disagree=%llu both-accept=%llu | rng_misuse=%llu\n",
                    alg.oqs_name,
                    (unsigned long long)st.keygen_ok, (unsigned long long)st.keygen_bad,
                    (unsigned long long)st.sign_equal, (unsigned long long)st.sign_diff,
                    (unsigned long long)st.xverify_ok, (unsigned long long)st.xverify_bad,
                    (unsigned long long)st.neg_agree_reject, (unsigned long long)st.neg_disagree,
                    (unsigned long long)st.neg_both_accept, (unsigned long long)st.rng_misuse);
        if (st.keygen_bad || st.sign_diff || st.xverify_bad || st.neg_disagree || st.neg_both_accept || st.rng_misuse) rc = 1;
    }
    std::printf(rc == 0 ? "DIFFERENTIAL RESULT: PASS\n" : "DIFFERENTIAL RESULT: FAIL\n");
    return rc;
}
