// SPDX-License-Identifier: Apache-2.0
// SP8DE Native C++20 NIST FIPS 204 ML-DSA-65 (Level 3) & ML-DSA-87 (CNSA 2.0 Level 5)
// Cleanroom implementation over Z_q (q = 8380417, zeta = 1753, d = 13, n = 256).

#include "sp8de_pqc.h"
#include "pqc_keccak_internal.hpp"
#include "sp8de/secure_buffer.hpp"

#ifdef QUANTELOPE_CTGRIND_DECLASSIFY
#include <valgrind/memcheck.h>
#define QNT_CT_DECLASSIFY(ptr, len) VALGRIND_MAKE_MEM_DEFINED((ptr), (len))
#else
#define QNT_CT_DECLASSIFY(ptr, len) ((void)0)
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace {

using sp8de::pqc_detail::KeccakSponge;
using sp8de::pqc_detail::shake256;

static constexpr int32_t MLDSA_Q      = 8380417;
static constexpr int32_t MLDSA_D      = 13;
static constexpr size_t  MLDSA_N      = 256U;
static constexpr int32_t MLDSA_ZETA   = 1753;
static constexpr int32_t MLDSA_INV256 = 8347681; // 256^-1 mod 8380417
static constexpr int32_t MLDSA_GAMMA1 = 1 << 19; // 524288 (both ML-DSA-65 & ML-DSA-87)
static constexpr int32_t MLDSA_GAMMA2 = (MLDSA_Q - 1) / 32; // 261888 (both 65 & 87)

using Poly = std::array<int32_t, MLDSA_N>;

constexpr uint8_t bitrev8(uint8_t x) noexcept {
    uint8_t r = 0U;
    for (int i = 0; i < 8; ++i) {
        r = static_cast<uint8_t>((r << 1U) | ((x >> i) & 1U));
    }
    return r;
}

constexpr int32_t pow_mod_q(int64_t base, uint32_t exp) noexcept {
    int64_t res = 1;
    int64_t b = base % MLDSA_Q;
    while (exp > 0U) {
        if (exp & 1U) res = (res * b) % MLDSA_Q;
        b = (b * b) % MLDSA_Q;
        exp >>= 1U;
    }
    return static_cast<int32_t>(res);
}

constexpr std::array<int32_t, 256> make_mldsa_zetas() noexcept {
    std::array<int32_t, 256> z{};
    for (size_t i = 0; i < 256U; ++i) {
        z[i] = pow_mod_q(MLDSA_ZETA, bitrev8(static_cast<uint8_t>(i)));
    }
    return z;
}

static constexpr std::array<int32_t, 256> MLDSA_ZETAS = make_mldsa_zetas();

inline int32_t cmod_q(int64_t a) noexcept {
    int64_t r = a % MLDSA_Q;
    r += static_cast<int64_t>(MLDSA_Q) & (r >> 63);
    return static_cast<int32_t>(r);
}

inline int32_t add_q(int32_t a, int32_t b) noexcept {
    int32_t s = a + b;
    s -= MLDSA_Q & ((MLDSA_Q - 1 - s) >> 31);
    return s;
}

inline int32_t sub_q(int32_t a, int32_t b) noexcept {
    int32_t d = a - b;
    d += MLDSA_Q & (d >> 31);
    return d;
}

inline int32_t mul_q(int32_t a, int32_t b) noexcept {
    return static_cast<int32_t>((static_cast<int64_t>(a) * static_cast<int64_t>(b)) % MLDSA_Q);
}

inline int32_t centered_mod_q(int32_t a) noexcept {
    int32_t r = cmod_q(a);
    r -= MLDSA_Q & (((MLDSA_Q - 1) / 2 - r) >> 31);
    return r;
}

void mldsa_ntt(Poly& w) noexcept {
    size_t m = 0U;
    for (size_t len = 128U; len >= 1U; len >>= 1U) {
        for (size_t start = 0U; start < 256U; start += 2U * len) {
            const int32_t zeta = MLDSA_ZETAS[++m];
            for (size_t j = start; j < start + len; ++j) {
                const int32_t t = mul_q(zeta, w[j + len]);
                w[j + len] = sub_q(w[j], t);
                w[j]       = add_q(w[j], t);
            }
        }
    }
}

void mldsa_inv_ntt(Poly& w) noexcept {
    size_t m = 256U;
    for (size_t len = 1U; len < 256U; len <<= 1U) {
        for (size_t start = 0U; start < 256U; start += 2U * len) {
            const int32_t zeta = (MLDSA_Q - MLDSA_ZETAS[--m]) % MLDSA_Q;
            for (size_t j = start; j < start + len; ++j) {
                const int32_t t = w[j];
                w[j]       = add_q(t, w[j + len]);
                w[j + len] = mul_q(zeta, sub_q(t, w[j + len]));
            }
        }
    }
    for (auto& c : w) c = mul_q(c, MLDSA_INV256);
}

inline void poly_pointwise_acc(const Poly& a, const Poly& b, Poly& acc) noexcept {
    for (size_t i = 0; i < MLDSA_N; ++i) {
        acc[i] = add_q(acc[i], mul_q(a[i], b[i]));
    }
}

[[maybe_unused]] inline void poly_add_mod(const Poly& a, const Poly& b, Poly& out) noexcept {
    for (size_t i = 0; i < MLDSA_N; ++i) out[i] = add_q(a[i], b[i]);
}

[[maybe_unused]] inline void poly_sub_mod(const Poly& a, const Poly& b, Poly& out) noexcept {
    for (size_t i = 0; i < MLDSA_N; ++i) out[i] = sub_q(a[i], b[i]);
}

inline void power2round(int32_t r_in, int32_t& r1, int32_t& r0) noexcept {
    const int32_t r = cmod_q(r_in);
    int32_t rem = r & ((1 << MLDSA_D) - 1);
    // Branch-free (secret t): subtract 2^D iff rem > 2^(D-1)
    rem -= (1 << MLDSA_D) & ((((1 << (MLDSA_D - 1)) - rem)) >> 31);
    r0 = rem;
    r1 = (r - r0) >> MLDSA_D;
}

inline void decompose(int32_t r_in, int32_t& r1, int32_t& r0) noexcept {
    const int32_t r = cmod_q(r_in);
    const int32_t two_g2 = 2 * MLDSA_GAMMA2;
    const uint32_t r_u = static_cast<uint32_t>(r);  // r is canonical, in [0, q)
    int32_t rem = static_cast<int32_t>(r_u % static_cast<uint32_t>(two_g2));  // constant divisor -> multiply/shift
    // Branch-free: subtract two_g2 iff rem > GAMMA2 (mask is all-ones when GAMMA2 - rem < 0)
    rem -= two_g2 & ((MLDSA_GAMMA2 - rem) >> 31);
    // Branch-free edge case: m = -1 iff (r - rem) == Q-1, else 0
    const uint32_t d = static_cast<uint32_t>((r - rem) ^ (MLDSA_Q - 1));
    const int32_t m = static_cast<int32_t>((d - 1U) & ~d) >> 31;
    // (r - rem) >= 0 always (rem <= r), so use unsigned division: no signed-division fix-up code paths
    r1 = static_cast<int32_t>(static_cast<uint32_t>(r - rem) / static_cast<uint32_t>(two_g2)) & ~m;
    r0 = rem + m;
}

inline int32_t high_bits(int32_t r) noexcept {
    int32_t r1 = 0, r0 = 0;
    decompose(r, r1, r0);
    return r1;
}

inline int32_t low_bits(int32_t r) noexcept {
    int32_t r1 = 0, r0 = 0;
    decompose(r, r1, r0);
    return r0;
}

inline uint8_t make_hint(int32_t z, int32_t r) noexcept {
    const int32_t r1_a = high_bits(r);
    const int32_t r1_b = high_bits(add_q(cmod_q(r), cmod_q(z)));
    const uint32_t d = static_cast<uint32_t>(r1_a ^ r1_b);
    return static_cast<uint8_t>((d | (0U - d)) >> 31U);
}

inline int32_t use_hint(uint8_t h, int32_t r) noexcept {
    int32_t r1 = 0, r0 = 0;
    decompose(r, r1, r0);
    if (h == 1U) {
        constexpr int32_t M = 16; // (q - 1) / (2 * gamma2) = 16 for ML-DSA-65 & ML-DSA-87
        if (r0 > 0) return (r1 + 1) % M;
        return (r1 - 1 + M) % M;
    }
    return r1;
}

inline int32_t poly_inf_norm_centered(const Poly& p) noexcept {
    int32_t mx = 0;
    for (size_t i = 0; i < MLDSA_N; ++i) {
        const int32_t v = centered_mod_q(p[i]);
        const uint32_t m = static_cast<uint32_t>(v >> 31);
        const int32_t av = static_cast<int32_t>((static_cast<uint32_t>(v) ^ m) - m);
        const int32_t diff = mx - av;
        mx -= diff & (diff >> 31);
    }
    return mx;
}

inline int32_t poly_inf_norm_signed(const Poly& p) noexcept {
    int32_t mx = 0;
    for (size_t i = 0; i < MLDSA_N; ++i) {
        const int32_t v = p[i];
        const uint32_t m = static_cast<uint32_t>(v >> 31);
        const int32_t av = static_cast<int32_t>((static_cast<uint32_t>(v) ^ m) - m);
        const int32_t diff = mx - av;
        mx -= diff & (diff >> 31);
    }
    return mx;
}

// Generic little-endian bit packer / unpacker
void pack_bits(const int32_t* vals, size_t count, unsigned bits, uint8_t* out) noexcept {
    const size_t total_bytes = (count * bits) / 8U;
    std::memset(out, 0, total_bytes);
    size_t bp = 0U;
    for (size_t i = 0; i < count; ++i) {
        const uint32_t v = static_cast<uint32_t>(vals[i]);
        for (unsigned b = 0; b < bits; ++b) {
            // Branch-free: values may be secret (s1, s2, t0 when encoding the secret key)
            out[bp >> 3U] |= static_cast<uint8_t>(((v >> b) & 1U) << (bp & 7U));
            ++bp;
        }
    }
}

void unpack_bits(const uint8_t* in, size_t count, unsigned bits, int32_t* out) noexcept {
    size_t bp = 0U;
    for (size_t i = 0; i < count; ++i) {
        uint32_t v = 0U;
        for (unsigned b = 0; b < bits; ++b) {
            const uint32_t bit = static_cast<uint32_t>((in[bp >> 3U] >> (bp & 7U)) & 1U);
            v |= (bit << b);
            ++bp;
        }
        out[i] = static_cast<int32_t>(v);
    }
}

void pack_t1(const Poly& t1, uint8_t out[320]) noexcept { pack_bits(t1.data(), 256U, 10U, out); }
void unpack_t1(const uint8_t in[320], Poly& t1) noexcept { unpack_bits(in, 256U, 10U, t1.data()); }

void pack_t0(const Poly& t0, uint8_t out[416]) noexcept {
    int32_t tmp[256];
    sp8de::pqc_detail::SecretWipeGuard z_tmp(tmp, sizeof(tmp));
    for (size_t i = 0; i < 256U; ++i) tmp[i] = (1 << (MLDSA_D - 1)) - t0[i];
    pack_bits(tmp, 256U, 13U, out);
}

void unpack_t0(const uint8_t in[416], Poly& t0) noexcept {
    int32_t tmp[256];
    sp8de::pqc_detail::SecretWipeGuard z_tmp(tmp, sizeof(tmp));
    unpack_bits(in, 256U, 13U, tmp);
    for (size_t i = 0; i < 256U; ++i) t0[i] = (1 << (MLDSA_D - 1)) - tmp[i];
}

template <int32_t ETA>
void pack_eta(const Poly& s, uint8_t* out) noexcept {
    constexpr unsigned BITS = (ETA == 2) ? 3U : 4U;
    int32_t tmp[256];
    sp8de::pqc_detail::SecretWipeGuard z_tmp(tmp, sizeof(tmp));
    for (size_t i = 0; i < 256U; ++i) tmp[i] = ETA - s[i];
    pack_bits(tmp, 256U, BITS, out);
}

template <int32_t ETA>
bool unpack_eta(const uint8_t* in, Poly& s) noexcept {
    constexpr unsigned BITS = (ETA == 2) ? 3U : 4U;
    int32_t tmp[256];
    sp8de::pqc_detail::SecretWipeGuard z_tmp(tmp, sizeof(tmp));
    unpack_bits(in, 256U, BITS, tmp);
    uint32_t bad = 0U;
    for (size_t i = 0; i < 256U; ++i) {
        bad |= static_cast<uint32_t>(2 * ETA - tmp[i]) >> 31U;
        s[i] = ETA - tmp[i];
    }
    QNT_CT_DECLASSIFY(&bad, sizeof(bad));
    if (bad != 0U) {
        sp8de::enclave::secure_zero(&s, sizeof(s));
        return false;
    }
    return true;
}

void pack_z(const Poly& z, uint8_t out[640]) noexcept {
    int32_t tmp[256];
    sp8de::pqc_detail::SecretWipeGuard z_tmp(tmp, sizeof(tmp));
    for (size_t i = 0; i < 256U; ++i) tmp[i] = MLDSA_GAMMA1 - centered_mod_q(z[i]);
    pack_bits(tmp, 256U, 20U, out);
}

void unpack_z(const uint8_t in[640], Poly& z) noexcept {
    int32_t tmp[256];
    unpack_bits(in, 256U, 20U, tmp);
    for (size_t i = 0; i < 256U; ++i) z[i] = MLDSA_GAMMA1 - tmp[i];
}

void pack_w1(const Poly& w1, uint8_t out[128]) noexcept {
    pack_bits(w1.data(), 256U, 4U, out);
}

void rej_ntt_poly(const uint8_t rho[32], uint8_t s_byte, uint8_t r_byte, Poly& out) noexcept {
    KeccakSponge sp(168U);
    sp.absorb(rho, 32U);
    sp.absorb_u8(s_byte);
    sp.absorb_u8(r_byte);
    sp.finalize(0x1FU);

    size_t j = 0U;
    uint8_t b[3];
    while (j < MLDSA_N) {
        sp.squeeze(b, 3U);
        const int32_t v = static_cast<int32_t>(b[0]) |
                          (static_cast<int32_t>(b[1]) << 8) |
                          (static_cast<int32_t>(b[2] & 0x7FU) << 16);
        if (v < MLDSA_Q) out[j++] = v;
    }
}

template <int32_t ETA>
void rej_bounded_poly(const uint8_t rho_prime[64], uint16_t nonce, Poly& out) noexcept {
    KeccakSponge sp(136U);
    sp.absorb(rho_prime, 64U);
    sp.absorb_u8(static_cast<uint8_t>(nonce & 0xFFU));
    sp.absorb_u8(static_cast<uint8_t>((nonce >> 8U) & 0xFFU));
    sp.finalize(0x1FU);

    size_t j = 0U;
    uint8_t byte = 0U;
    sp8de::pqc_detail::SecretWipeGuard z_byte(&byte, sizeof(byte));
    while (j < MLDSA_N) {
        sp.squeeze(&byte, 1U);
        const uint8_t z0 = byte & 0x0FU;
        const uint8_t z1 = byte >> 4U;
        if constexpr (ETA == 2) {
            if (z0 < 15U) out[j++] = 2 - static_cast<int32_t>(z0 % 5U);
            if (z1 < 15U && j < MLDSA_N) out[j++] = 2 - static_cast<int32_t>(z1 % 5U);
        } else {
            if (z0 < 9U) out[j++] = 4 - static_cast<int32_t>(z0);
            if (z1 < 9U && j < MLDSA_N) out[j++] = 4 - static_cast<int32_t>(z1);
        }
    }
}

void sample_in_ball(const uint8_t* c_tilde, size_t c_tilde_len, size_t tau, Poly& c) noexcept {
    c.fill(0);
    KeccakSponge sp(136U);
    sp.absorb(c_tilde, c_tilde_len);
    sp.finalize(0x1FU);

    uint8_t sign_bytes[8];
    sp.squeeze(sign_bytes, 8U);
    uint64_t signs = 0ULL;
    for (size_t i = 0; i < 8U; ++i) signs |= (static_cast<uint64_t>(sign_bytes[i]) << (8U * i));

    for (size_t i = MLDSA_N - tau; i < MLDSA_N; ++i) {
        uint8_t j = 0U;
        do {
            sp.squeeze(&j, 1U);
        } while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1ULL) ? (MLDSA_Q - 1) : 1;
        signs >>= 1U;
    }
}

void compute_mu(
    const uint8_t  tr[64],
    const uint8_t* msg,
    size_t         msg_len,
    const uint8_t* ctx,
    size_t         ctx_len,
    uint8_t        out_mu[64]
) noexcept {
    KeccakSponge sp(136U);
    sp.absorb(tr, 64U);
    sp.absorb_u8(0x00U); // Pure ML-DSA domain separator (FIPS 204 Alg 2)
    sp.absorb_u8(static_cast<uint8_t>(ctx_len));
    if (ctx_len > 0U && ctx != nullptr) sp.absorb(ctx, ctx_len);
    if (msg_len > 0U && msg != nullptr) sp.absorb(msg, msg_len);
    sp.finalize(0x1FU);
    sp.squeeze(out_mu, 64U);
}

template <size_t K, size_t L, int32_t ETA, size_t TAU, size_t OMEGA, size_t C_TILDE_BYTES>
struct MlDsaImpl {
    static constexpr int32_t BETA        = static_cast<int32_t>(TAU) * ETA;
    static constexpr size_t  ETA_PACK    = (ETA == 2) ? 96U : 128U;
    static constexpr size_t  PK_BYTES    = 32U + K * 320U;
    static constexpr size_t  SK_BYTES    = 128U + (L + K) * ETA_PACK + K * 416U;
    static constexpr size_t  SIG_BYTES   = C_TILDE_BYTES + L * 640U + OMEGA + K;

    static int32_t keygen(const uint8_t* xi_32b, uint8_t* out_pk, uint8_t* out_sk) {
        if (xi_32b == nullptr || out_pk == nullptr || out_sk == nullptr) return -1;

        uint8_t seed_in[34];
        sp8de::pqc_detail::SecretWipeGuard z_seed_in(seed_in, sizeof(seed_in));
        std::memcpy(seed_in, xi_32b, 32U);
        seed_in[32] = static_cast<uint8_t>(K);
        seed_in[33] = static_cast<uint8_t>(L);
        sp8de::enclave::SecureBuffer<128> expanded;
        shake256(seed_in, 34U, expanded.data(), 128U);
        sp8de::enclave::secure_zero(seed_in, sizeof(seed_in));

        const uint8_t* rho       = expanded.data();
        QNT_CT_DECLASSIFY(rho, 32U); // rho is public seed in pk
        const uint8_t* rho_prime = expanded.data() + 32U;
        const uint8_t* key_k     = expanded.data() + 96U;

        Poly A[K][L];
        for (size_t r = 0; r < K; ++r) {
            for (size_t s = 0; s < L; ++s) {
                rej_ntt_poly(rho, static_cast<uint8_t>(s), static_cast<uint8_t>(r), A[r][s]);
            }
        }

        Poly s1[L], s1_hat[L], s2[K], t1[K], t0[K];
        sp8de::pqc_detail::ScopeZero z_s1(s1, sizeof(s1));
        sp8de::pqc_detail::ScopeZero z_s1_hat(s1_hat, sizeof(s1_hat));
        sp8de::pqc_detail::ScopeZero z_s2(s2, sizeof(s2));
        sp8de::pqc_detail::ScopeZero z_t0(t0, sizeof(t0));
        for (size_t r = 0; r < L; ++r) {
            rej_bounded_poly<ETA>(rho_prime, static_cast<uint16_t>(r), s1[r]);
            for (size_t i = 0; i < MLDSA_N; ++i) s1_hat[r][i] = cmod_q(s1[r][i]);
            mldsa_ntt(s1_hat[r]);
        }
        for (size_t r = 0; r < K; ++r) {
            rej_bounded_poly<ETA>(rho_prime, static_cast<uint16_t>(L + r), s2[r]);
        }

        for (size_t r = 0; r < K; ++r) {
            Poly acc{};
            sp8de::pqc_detail::ScopeZero z_acc(&acc, sizeof(acc));
            for (size_t s = 0; s < L; ++s) poly_pointwise_acc(A[r][s], s1_hat[s], acc);
            mldsa_inv_ntt(acc);
            for (size_t i = 0; i < MLDSA_N; ++i) {
                const int32_t ti = add_q(acc[i], cmod_q(s2[r][i]));
                power2round(ti, t1[r][i], t0[r][i]);
            }
        }

        // Pack pk = rho || t1
        std::memcpy(out_pk, rho, 32U);
        for (size_t r = 0; r < K; ++r) pack_t1(t1[r], out_pk + 32U + r * 320U);

        uint8_t tr[64];
        shake256(out_pk, PK_BYTES, tr, 64U);

        // Pack sk = rho || K || tr || s1 || s2 || t0
        size_t off = 0U;
        std::memcpy(out_sk + off, rho, 32U);   off += 32U;
        std::memcpy(out_sk + off, key_k, 32U); off += 32U;
        std::memcpy(out_sk + off, tr, 64U);    off += 64U;
        for (size_t r = 0; r < L; ++r) { pack_eta<ETA>(s1[r], out_sk + off); off += ETA_PACK; }
        for (size_t r = 0; r < K; ++r) { pack_eta<ETA>(s2[r], out_sk + off); off += ETA_PACK; }
        for (size_t r = 0; r < K; ++r) { pack_t0(t0[r], out_sk + off);       off += 416U; }

        sp8de::enclave::secure_zero(s1, sizeof(s1));
        sp8de::enclave::secure_zero(s1_hat, sizeof(s1_hat));
        sp8de::enclave::secure_zero(s2, sizeof(s2));
        sp8de::enclave::secure_zero(t0, sizeof(t0));
        return 1;
    }

    static int32_t sign(
        const uint8_t* sk,
        const uint8_t* msg,
        size_t         msg_len,
        const uint8_t* ctx,
        size_t         ctx_len,
        const uint8_t* rnd_32b,
        uint8_t*       out_sig
    ) {
        if (sk == nullptr || out_sig == nullptr || ctx_len > 255U) return -1;
        if ((msg_len > 0U && msg == nullptr) || (ctx_len > 0U && ctx == nullptr)) return -1;

        const uint8_t* rho   = sk;
        const uint8_t* key_k = sk + 32U;
        const uint8_t* tr    = sk + 64U;
        QNT_CT_DECLASSIFY(rho, 32U); // public A seed stored in sk
        QNT_CT_DECLASSIFY(tr, 64U);  // public H(pk) stored in sk

        Poly s1_hat[L]{}, s2_hat[K]{}, t0_hat[K]{};
        sp8de::pqc_detail::ScopeZero z_s1_hat(s1_hat, sizeof(s1_hat));
        sp8de::pqc_detail::ScopeZero z_s2_hat(s2_hat, sizeof(s2_hat));
        sp8de::pqc_detail::ScopeZero z_t0_hat(t0_hat, sizeof(t0_hat));
        size_t off = 128U;
        for (size_t r = 0; r < L; ++r) {
            Poly tmp{};
            sp8de::pqc_detail::ScopeZero z_tmp(&tmp, sizeof(tmp));
            if (!unpack_eta<ETA>(sk + off, tmp)) return 0;
            off += ETA_PACK;
            for (size_t i = 0; i < MLDSA_N; ++i) s1_hat[r][i] = cmod_q(tmp[i]);
            mldsa_ntt(s1_hat[r]);
        }
        for (size_t r = 0; r < K; ++r) {
            Poly tmp{};
            sp8de::pqc_detail::ScopeZero z_tmp(&tmp, sizeof(tmp));
            if (!unpack_eta<ETA>(sk + off, tmp)) return 0;
            off += ETA_PACK;
            for (size_t i = 0; i < MLDSA_N; ++i) s2_hat[r][i] = cmod_q(tmp[i]);
            mldsa_ntt(s2_hat[r]);
        }
        for (size_t r = 0; r < K; ++r) {
            Poly tmp{};
            sp8de::pqc_detail::ScopeZero z_tmp(&tmp, sizeof(tmp));
            unpack_t0(sk + off, tmp);
            off += 416U;
            for (size_t i = 0; i < MLDSA_N; ++i) t0_hat[r][i] = cmod_q(tmp[i]);
            mldsa_ntt(t0_hat[r]);
        }

        Poly A[K][L];
        for (size_t r = 0; r < K; ++r) {
            for (size_t s = 0; s < L; ++s) {
                rej_ntt_poly(rho, static_cast<uint8_t>(s), static_cast<uint8_t>(r), A[r][s]);
            }
        }

        uint8_t mu[64]{};
        sp8de::pqc_detail::ScopeZero z_mu(mu, sizeof(mu));
        compute_mu(tr, msg, msg_len, ctx, ctx_len, mu);

        uint8_t rnd[32] = {0};
        sp8de::pqc_detail::ScopeZero z_rnd(rnd, sizeof(rnd));
        if (rnd_32b != nullptr) std::memcpy(rnd, rnd_32b, 32U);

        sp8de::enclave::SecureBuffer<128> krm;
        std::memcpy(krm.data(),       key_k, 32U);
        std::memcpy(krm.data() + 32U, rnd,   32U);
        std::memcpy(krm.data() + 64U, mu,    64U);
        sp8de::enclave::SecureBuffer<64> rho_pp;
        shake256(krm.data(), 128U, rho_pp.data(), 64U);

        uint32_t kappa = 0U;
        for (uint32_t attempt = 0; attempt < 2048U; ++attempt) {
            Poly y[L]{}, y_hat[L]{};
            sp8de::pqc_detail::ScopeZero z_y(y, sizeof(y));
            sp8de::pqc_detail::ScopeZero z_y_hat(y_hat, sizeof(y_hat));
            for (size_t r = 0; r < L; ++r) {
                uint8_t mask_in[66];
                uint8_t mask_bytes[640];
                sp8de::pqc_detail::SecretWipeGuard z_min(mask_in, sizeof(mask_in));
                sp8de::pqc_detail::SecretWipeGuard z_mbytes(mask_bytes, sizeof(mask_bytes));
                std::memcpy(mask_in, rho_pp.data(), 64U);
                const uint16_t ctr = static_cast<uint16_t>(kappa + r);
                mask_in[64] = static_cast<uint8_t>(ctr & 0xFFU);
                mask_in[65] = static_cast<uint8_t>((ctr >> 8U) & 0xFFU);
                shake256(mask_in, 66U, mask_bytes, 640U);
                unpack_z(mask_bytes, y[r]);
                for (size_t i = 0; i < MLDSA_N; ++i) y_hat[r][i] = cmod_q(y[r][i]);
                mldsa_ntt(y_hat[r]);
            }
            kappa += static_cast<uint32_t>(L);

            Poly w[K]{}, w1[K]{};
            uint8_t w1_packed[K * 128U]{};
            sp8de::pqc_detail::SecretWipeGuard z_w(w, sizeof(w));
            sp8de::pqc_detail::SecretWipeGuard z_w1(w1, sizeof(w1));
            sp8de::pqc_detail::SecretWipeGuard z_w1p(w1_packed, sizeof(w1_packed));
            for (size_t r = 0; r < K; ++r) {
                w[r].fill(0);
                for (size_t s = 0; s < L; ++s) poly_pointwise_acc(A[r][s], y_hat[s], w[r]);
                mldsa_inv_ntt(w[r]);
                for (size_t i = 0; i < MLDSA_N; ++i) w1[r][i] = high_bits(w[r][i]);
                pack_w1(w1[r], w1_packed + r * 128U);
            }

            KeccakSponge c_sp(136U);
            c_sp.absorb(mu, 64U);
            c_sp.absorb(w1_packed, sizeof(w1_packed));
            c_sp.finalize(0x1FU);
            uint8_t c_tilde[C_TILDE_BYTES];
            c_sp.squeeze(c_tilde, C_TILDE_BYTES);
            QNT_CT_DECLASSIFY(c_tilde, C_TILDE_BYTES); // public commitment hash

            Poly c_hat{};
            sample_in_ball(c_tilde, C_TILDE_BYTES, TAU, c_hat);
            mldsa_ntt(c_hat);

            // z = y + c * s1
            Poly z[L]{};
            sp8de::pqc_detail::ScopeZero z_z(z, sizeof(z));
            bool reject = false;
            for (size_t r = 0; r < L; ++r) {
                Poly cs1{};
                sp8de::pqc_detail::ScopeZero z_cs1(&cs1, sizeof(cs1));
                poly_pointwise_acc(c_hat, s1_hat[r], cs1);
                mldsa_inv_ntt(cs1);
                for (size_t i = 0; i < MLDSA_N; ++i) {
                    z[r][i] = add_q(cmod_q(y[r][i]), cs1[i]);
                }
                const int32_t z_inf = poly_inf_norm_centered(z[r]);
                bool r_bad = (z_inf >= MLDSA_GAMMA1 - BETA);
                QNT_CT_DECLASSIFY(&r_bad, sizeof(r_bad));
                if (r_bad) {
                    reject = true;
                    break;
                }
            }
            QNT_CT_DECLASSIFY(&reject, sizeof(reject));
            if (reject) continue;

            // r0 = LowBits(w - c * s2)
            Poly cs2[K]{}, w_minus_cs2[K]{};
            sp8de::pqc_detail::ScopeZero z_cs2(cs2, sizeof(cs2));
            sp8de::pqc_detail::ScopeZero z_wmcs2(w_minus_cs2, sizeof(w_minus_cs2));
            for (size_t r = 0; r < K; ++r) {
                cs2[r].fill(0);
                poly_pointwise_acc(c_hat, s2_hat[r], cs2[r]);
                mldsa_inv_ntt(cs2[r]);
                poly_sub_mod(w[r], cs2[r], w_minus_cs2[r]);
                Poly r0_p{};
                sp8de::pqc_detail::ScopeZero z_r0(&r0_p, sizeof(r0_p));
                for (size_t i = 0; i < MLDSA_N; ++i) r0_p[i] = low_bits(w_minus_cs2[r][i]);
                bool r0_bad = (poly_inf_norm_signed(r0_p) >= MLDSA_GAMMA2 - BETA);
                QNT_CT_DECLASSIFY(&r0_bad, sizeof(r0_bad));
                if (r0_bad) {
                    reject = true;
                    break;
                }
            }
            QNT_CT_DECLASSIFY(&reject, sizeof(reject));
            if (reject) continue;

            // Hints h = MakeHint(-c*t0, w - c*s2 + c*t0)
            uint8_t hint_buf[OMEGA + K];
            std::memset(hint_buf, 0, sizeof(hint_buf));
            size_t hint_idx = 0U;
            for (size_t r = 0; r < K; ++r) {
                Poly ct0{};
                sp8de::pqc_detail::ScopeZero z_ct0(&ct0, sizeof(ct0));
                poly_pointwise_acc(c_hat, t0_hat[r], ct0);
                mldsa_inv_ntt(ct0);
                bool ct0_bad = (poly_inf_norm_centered(ct0) >= MLDSA_GAMMA2);
                QNT_CT_DECLASSIFY(&ct0_bad, sizeof(ct0_bad));
                if (ct0_bad) {
                    reject = true;
                    break;
                }
                for (size_t i = 0; i < MLDSA_N; ++i) {
                    const int32_t neg_ct0 = sub_q(0, ct0[i]);
                    const int32_t base_r  = add_q(w_minus_cs2[r][i], ct0[i]);
                    uint8_t hbit = make_hint(neg_ct0, base_r);
                    QNT_CT_DECLASSIFY(&hbit, sizeof(hbit));
                    if (hbit == 1U) {
                        if (hint_idx >= OMEGA) {
                            reject = true;
                            break;
                        }
                        hint_buf[hint_idx++] = static_cast<uint8_t>(i);
                    }
                }
                if (reject) break;
                hint_buf[OMEGA + r] = static_cast<uint8_t>(hint_idx);
            }
            QNT_CT_DECLASSIFY(&reject, sizeof(reject));
            if (reject) continue;

            // Encode signature = c_tilde || z || h
            std::memcpy(out_sig, c_tilde, C_TILDE_BYTES);
            for (size_t r = 0; r < L; ++r) {
                pack_z(z[r], out_sig + C_TILDE_BYTES + r * 640U);
            }
            std::memcpy(out_sig + C_TILDE_BYTES + L * 640U, hint_buf, sizeof(hint_buf));

            sp8de::enclave::secure_zero(s1_hat, sizeof(s1_hat));
            sp8de::enclave::secure_zero(s2_hat, sizeof(s2_hat));
            sp8de::enclave::secure_zero(t0_hat, sizeof(t0_hat));
            return 1;
        }
        return 0;
    }

    static int32_t verify(
        const uint8_t* pk,
        const uint8_t* msg,
        size_t         msg_len,
        const uint8_t* ctx,
        size_t         ctx_len,
        const uint8_t* sig
    ) {
        if (pk == nullptr || sig == nullptr || ctx_len > 255U) return -1;
        if ((msg_len > 0U && msg == nullptr) || (ctx_len > 0U && ctx == nullptr)) return -1;

        const uint8_t* rho = pk;
        Poly t1_scaled_hat[K];
        for (size_t r = 0; r < K; ++r) {
            Poly t1{};
            unpack_t1(pk + 32U + r * 320U, t1);
            for (size_t i = 0; i < MLDSA_N; ++i) {
                t1_scaled_hat[r][i] = cmod_q(static_cast<int64_t>(t1[i]) << MLDSA_D);
            }
            mldsa_ntt(t1_scaled_hat[r]);
        }

        const uint8_t* c_tilde = sig;
        Poly z_hat[L];
        for (size_t r = 0; r < L; ++r) {
            Poly z_r{};
            unpack_z(sig + C_TILDE_BYTES + r * 640U, z_r);
            if (poly_inf_norm_signed(z_r) >= MLDSA_GAMMA1 - BETA) return 0;
            for (size_t i = 0; i < MLDSA_N; ++i) z_hat[r][i] = cmod_q(z_r[i]);
            mldsa_ntt(z_hat[r]);
        }

        // Strict FIPS 204 Algorithm 21 HintBitUnpack
        const uint8_t* h_in = sig + C_TILDE_BYTES + L * 640U;
        uint8_t hints[K][MLDSA_N];
        std::memset(hints, 0, sizeof(hints));
        size_t idx = 0U;
        for (size_t r = 0; r < K; ++r) {
            const size_t end = h_in[OMEGA + r];
            if (end < idx || end > OMEGA) return 0;
            const size_t first = idx;
            while (idx < end) {
                if (idx > first && h_in[idx] <= h_in[idx - 1U]) return 0;
                hints[r][h_in[idx]] = 1U;
                ++idx;
            }
        }
        for (size_t rem = idx; rem < OMEGA; ++rem) {
            if (h_in[rem] != 0U) return 0;
        }

        uint8_t tr[64], mu[64];
        shake256(pk, PK_BYTES, tr, 64U);
        compute_mu(tr, msg, msg_len, ctx, ctx_len, mu);

        Poly c_hat{};
        sample_in_ball(c_tilde, C_TILDE_BYTES, TAU, c_hat);
        mldsa_ntt(c_hat);

        uint8_t w1_prime_packed[K * 128U];
        for (size_t r = 0; r < K; ++r) {
            Poly az{};
            for (size_t s = 0; s < L; ++s) {
                Poly a_rs{};
                rej_ntt_poly(rho, static_cast<uint8_t>(s), static_cast<uint8_t>(r), a_rs);
                poly_pointwise_acc(a_rs, z_hat[s], az);
            }
            Poly ct1{};
            poly_pointwise_acc(c_hat, t1_scaled_hat[r], ct1);
            Poly w_approx{};
            poly_sub_mod(az, ct1, w_approx);
            mldsa_inv_ntt(w_approx);

            Poly w1_p{};
            for (size_t i = 0; i < MLDSA_N; ++i) {
                w1_p[i] = use_hint(hints[r][i], w_approx[i]);
            }
            pack_w1(w1_p, w1_prime_packed + r * 128U);
        }

        KeccakSponge v_sp(136U);
        v_sp.absorb(mu, 64U);
        v_sp.absorb(w1_prime_packed, sizeof(w1_prime_packed));
        v_sp.finalize(0x1FU);
        uint8_t c_tilde_prime[C_TILDE_BYTES];
        v_sp.squeeze(c_tilde_prime, C_TILDE_BYTES);

        return sp8de::enclave::ct_equal(c_tilde, c_tilde_prime, C_TILDE_BYTES) ? 1 : 0;
    }
};

using MlDsa65 = MlDsaImpl<6U, 5U, 4, 49U, 55U, 48U>;
using MlDsa87 = MlDsaImpl<8U, 7U, 2, 60U, 75U, 64U>;

static_assert(MlDsa65::PK_BYTES == SP8DE_MLDSA65_PK_BYTES);
static_assert(MlDsa65::SK_BYTES == SP8DE_MLDSA65_SK_BYTES);
static_assert(MlDsa65::SIG_BYTES == SP8DE_MLDSA65_SIG_BYTES);
static_assert(MlDsa87::PK_BYTES == SP8DE_MLDSA87_PK_BYTES);
static_assert(MlDsa87::SK_BYTES == SP8DE_MLDSA87_SK_BYTES);
static_assert(MlDsa87::SIG_BYTES == SP8DE_MLDSA87_SIG_BYTES);

} // namespace

extern "C" {

SP8DE_PQC_API int32_t sp8de_mldsa65_keygen(const uint8_t* xi_32b, uint8_t* out_pk_1952b, uint8_t* out_sk_4032b) {
    return MlDsa65::keygen(xi_32b, out_pk_1952b, out_sk_4032b);
}
SP8DE_PQC_API int32_t sp8de_mldsa65_sign(
    const uint8_t* sk_4032b, const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len, const uint8_t* rnd_32b, uint8_t* out_sig_3309b
) {
    return MlDsa65::sign(sk_4032b, msg, msg_len, ctx, ctx_len, rnd_32b, out_sig_3309b);
}
SP8DE_PQC_API int32_t sp8de_mldsa65_verify(
    const uint8_t* pk_1952b, const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len, const uint8_t* sig_3309b
) {
    return MlDsa65::verify(pk_1952b, msg, msg_len, ctx, ctx_len, sig_3309b);
}

SP8DE_PQC_API int32_t sp8de_mldsa87_keygen(const uint8_t* xi_32b, uint8_t* out_pk_2592b, uint8_t* out_sk_4896b) {
    return MlDsa87::keygen(xi_32b, out_pk_2592b, out_sk_4896b);
}
SP8DE_PQC_API int32_t sp8de_mldsa87_sign(
    const uint8_t* sk_4896b, const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len, const uint8_t* rnd_32b, uint8_t* out_sig_4627b
) {
    return MlDsa87::sign(sk_4896b, msg, msg_len, ctx, ctx_len, rnd_32b, out_sig_4627b);
}
SP8DE_PQC_API int32_t sp8de_mldsa87_verify(
    const uint8_t* pk_2592b, const uint8_t* msg, size_t msg_len,
    const uint8_t* ctx, size_t ctx_len, const uint8_t* sig_4627b
) {
    return MlDsa87::verify(pk_2592b, msg, msg_len, ctx, ctx_len, sig_4627b);
}

} // extern "C"
