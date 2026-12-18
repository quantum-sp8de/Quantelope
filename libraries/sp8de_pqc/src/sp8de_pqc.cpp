// SPDX-License-Identifier: Apache-2.0
// SP8DE Native C++20 NIST FIPS 203 ML-KEM-768, ML-KEM-1024 (CNSA 2.0), RFC 7748 X25519,
// and X-Wing Hybrid KEM Implementation (`sp8de_pqc.cpp`).

#include "sp8de_pqc.h"
#include "pqc_keccak_internal.hpp"
#include "sp8de/secure_buffer.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

using sp8de::pqc_detail::sha3_256;
using sp8de::pqc_detail::sha3_512;
using sp8de::pqc_detail::shake128;
using sp8de::pqc_detail::shake256;

static constexpr int32_t MLKEM_N = 256;
static constexpr int32_t MLKEM_Q = 3329;
static constexpr int32_t MLKEM_INV128 = 3303;

using Poly = std::array<uint16_t, 256>;

// ============================================================================
// FIPS 203 Modular Arithmetic & Precomputed NTT Roots (zeta = 17 mod 3329)
// ============================================================================
constexpr uint8_t bitrev7(uint8_t x) noexcept {
    return static_cast<uint8_t>(
        ((x & 0x01U) << 6U) | ((x & 0x02U) << 4U) | ((x & 0x04U) << 2U) | (x & 0x08U) |
        ((x & 0x10U) >> 2U) | ((x & 0x20U) >> 4U) | ((x & 0x40U) >> 6U)
    );
}

constexpr uint16_t pow_mod_q(uint32_t base, uint32_t exp) noexcept {
    uint32_t res = 1U;
    uint32_t b = base % MLKEM_Q;
    while (exp > 0U) {
        if (exp & 1U) res = (res * b) % MLKEM_Q;
        b = (b * b) % MLKEM_Q;
        exp >>= 1U;
    }
    return static_cast<uint16_t>(res);
}

constexpr std::array<uint16_t, 128> make_zetas() noexcept {
    std::array<uint16_t, 128> z{};
    for (uint8_t i = 0; i < 128U; ++i) z[i] = pow_mod_q(17U, bitrev7(i));
    return z;
}

constexpr std::array<uint16_t, 128> make_zetas_basemul() noexcept {
    std::array<uint16_t, 128> z{};
    for (uint8_t i = 0; i < 128U; ++i) z[i] = pow_mod_q(17U, 2U * bitrev7(i) + 1U);
    return z;
}

static constexpr std::array<uint16_t, 128> ZETAS = make_zetas();
static constexpr std::array<uint16_t, 128> ZETAS_BASEMUL = make_zetas_basemul();

inline uint16_t mod_add(uint16_t a, uint16_t b) noexcept {
    const uint32_t s = static_cast<uint32_t>(a) + static_cast<uint32_t>(b);
    return static_cast<uint16_t>(s >= MLKEM_Q ? (s - MLKEM_Q) : s);
}

inline uint16_t mod_sub(uint16_t a, uint16_t b) noexcept {
    const int32_t d = static_cast<int32_t>(a) - static_cast<int32_t>(b);
    return static_cast<uint16_t>(d < 0 ? (d + MLKEM_Q) : d);
}

inline uint16_t mod_mul(uint16_t a, uint16_t b) noexcept {
    return static_cast<uint16_t>((static_cast<uint32_t>(a) * static_cast<uint32_t>(b)) % MLKEM_Q);
}

inline uint16_t compress_d(uint16_t x, unsigned d) noexcept {
    const uint32_t num = (static_cast<uint32_t>(x) << d) + (MLKEM_Q / 2U);
    return static_cast<uint16_t>((num / MLKEM_Q) & ((1U << d) - 1U));
}

inline uint16_t decompress_d(uint16_t y, unsigned d) noexcept {
    return static_cast<uint16_t>(((static_cast<uint32_t>(y) * MLKEM_Q) + (1U << (d - 1U))) >> d);
}

void byte_encode(const Poly& f, unsigned d, uint8_t* out) noexcept {
    const size_t out_len = 32U * d;
    std::memset(out, 0, out_len);
    size_t bit_pos = 0U;
    for (int i = 0; i < MLKEM_N; ++i) {
        const uint32_t v = f[static_cast<size_t>(i)];
        for (unsigned b = 0; b < d; ++b) {
            if ((v >> b) & 1U) {
                out[bit_pos >> 3U] |= static_cast<uint8_t>(1U << (bit_pos & 7U));
            }
            ++bit_pos;
        }
    }
}

bool byte_decode(const uint8_t* in, unsigned d, Poly& out, bool check_modulus) noexcept {
    size_t bit_pos = 0U;
    for (int i = 0; i < MLKEM_N; ++i) {
        uint16_t v = 0U;
        for (unsigned b = 0; b < d; ++b) {
            const uint16_t bit = static_cast<uint16_t>((in[bit_pos >> 3U] >> (bit_pos & 7U)) & 1U);
            v = static_cast<uint16_t>(v | static_cast<uint16_t>(bit << b));
            ++bit_pos;
        }
        if (d == 12U) {
            if (check_modulus && v >= MLKEM_Q) return false;
            out[static_cast<size_t>(i)] = static_cast<uint16_t>(v % MLKEM_Q);
        } else {
            out[static_cast<size_t>(i)] = v;
        }
    }
    return true;
}

void sample_ntt(const uint8_t rho[32], uint8_t j_byte, uint8_t i_byte, Poly& out) {
    uint8_t seed[34];
    std::memcpy(seed, rho, 32U);
    seed[32] = j_byte;
    seed[33] = i_byte;
    sp8de::pqc_detail::KeccakSponge sp(168U);
    sp.absorb(seed, 34U);
    sp.finalize(0x1FU);
    size_t count = 0U;
    uint8_t blk[3];
    while (count < 256U) {
        sp.squeeze(blk, 3U);
        const uint16_t d1 = static_cast<uint16_t>(blk[0]) +
                            static_cast<uint16_t>((blk[1] & 0x0FU) << 8U);
        const uint16_t d2 = static_cast<uint16_t>(blk[1] >> 4U) +
                            static_cast<uint16_t>(blk[2] << 4U);
        if (d1 < MLKEM_Q) out[count++] = d1;
        if (d2 < MLKEM_Q && count < 256U) out[count++] = d2;
    }
}

void sample_poly_cbd2(const uint8_t buf[128], Poly& out) noexcept {
    for (int i = 0; i < 128; ++i) {
        const uint8_t byte = buf[i];
        const uint8_t n0 = byte & 0x0FU;
        const uint8_t n1 = byte >> 4U;
        const int x0 = (n0 & 1U) + ((n0 >> 1U) & 1U);
        const int y0 = ((n0 >> 2U) & 1U) + ((n0 >> 3U) & 1U);
        const int x1 = (n1 & 1U) + ((n1 >> 1U) & 1U);
        const int y1 = ((n1 >> 2U) & 1U) + ((n1 >> 3U) & 1U);
        out[static_cast<size_t>(2 * i)] = static_cast<uint16_t>((x0 - y0 + MLKEM_Q) % MLKEM_Q);
        out[static_cast<size_t>(2 * i + 1)] = static_cast<uint16_t>((x1 - y1 + MLKEM_Q) % MLKEM_Q);
    }
}

void ntt(Poly& f) noexcept {
    size_t idx = 1U;
    for (size_t len = 128U; len >= 2U; len >>= 1U) {
        for (size_t start = 0U; start < 256U; start += 2U * len) {
            const uint16_t zeta = ZETAS[idx++];
            for (size_t j = start; j < start + len; ++j) {
                const uint16_t t = mod_mul(zeta, f[j + len]);
                f[j + len] = mod_sub(f[j], t);
                f[j] = mod_add(f[j], t);
            }
        }
    }
}

void inv_ntt(Poly& f) noexcept {
    size_t idx = 127U;
    for (size_t len = 2U; len <= 128U; len <<= 1U) {
        for (size_t start = 0U; start < 256U; start += 2U * len) {
            const uint16_t zeta = ZETAS[idx--];
            for (size_t j = start; j < start + len; ++j) {
                const uint16_t t = f[j];
                f[j] = mod_add(t, f[j + len]);
                f[j + len] = mod_mul(zeta, mod_sub(f[j + len], t));
            }
        }
    }
    for (auto& c : f) c = mod_mul(c, MLKEM_INV128);
}

void multiply_ntts_acc(const Poly& a, const Poly& b, Poly& acc) noexcept {
    for (size_t i = 0; i < 128U; ++i) {
        const size_t k = 2U * i;
        const uint16_t a0 = a[k], a1 = a[k + 1U];
        const uint16_t b0 = b[k], b1 = b[k + 1U];
        const uint16_t gamma = ZETAS_BASEMUL[i];
        const uint16_t h0 = mod_add(mod_mul(a0, b0), mod_mul(mod_mul(a1, b1), gamma));
        const uint16_t h1 = mod_add(mod_mul(a0, b1), mod_mul(a1, b0));
        acc[k] = mod_add(acc[k], h0);
        acc[k + 1U] = mod_add(acc[k + 1U], h1);
    }
}

void prf_eta2(const uint8_t s[32], uint8_t b_byte, uint8_t out[128]) noexcept {
    uint8_t in[33];
    sp8de::pqc_detail::SecretWipeGuard z_in(in, sizeof(in));
    std::memcpy(in, s, 32U);
    in[32] = b_byte;
    shake256(in, 33U, out, 128U);
    sp8de::enclave::secure_zero(in, sizeof(in));
}

template <size_t K, unsigned DU, unsigned DV>
struct MlKemParams {
    static constexpr size_t EK_PKE_BYTES = 384U * K + 32U;
    static constexpr size_t DK_PKE_BYTES = 384U * K;
    static constexpr size_t DK_BYTES     = DK_PKE_BYTES + EK_PKE_BYTES + 64U;
    static constexpr size_t C1_BYTES     = 32U * DU * K;
    static constexpr size_t C2_BYTES     = 32U * DV;
    static constexpr size_t CT_BYTES     = C1_BYTES + C2_BYTES;
};

template <size_t K, unsigned DU, unsigned DV>
int32_t mlkem_validate_ek_impl(const uint8_t* ek, size_t ek_len) noexcept {
    using P = MlKemParams<K, DU, DV>;
    if (ek == nullptr || ek_len != P::EK_PKE_BYTES) return 0;
    Poly tmp{};
    for (size_t i = 0; i < K; ++i) {
        if (!byte_decode(ek + 384U * i, 12U, tmp, true)) return 0;
    }
    return 1;
}

template <size_t K, unsigned DU, unsigned DV>
void kpke_keygen_impl(const uint8_t d[32], uint8_t* ek_pke, uint8_t* dk_pke) {
    uint8_t d_k[33];
    sp8de::pqc_detail::SecretWipeGuard z_dk(d_k, sizeof(d_k));
    std::memcpy(d_k, d, 32U);
    d_k[32] = static_cast<uint8_t>(K);
    sp8de::enclave::SecureBuffer<64> g_out;
    sha3_512(d_k, 33U, g_out.data());
    sp8de::enclave::secure_zero(d_k, sizeof(d_k));

    const uint8_t* rho = g_out.data();
    const uint8_t* sigma = g_out.data() + 32U;

    Poly a_hat[K][K];
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < K; ++j) {
            sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i), a_hat[i][j]);
        }
    }

    Poly s_hat[K]{};
    Poly e_hat[K]{};
    uint8_t n_ctr = 0U;
    uint8_t noise[128]{};
    sp8de::pqc_detail::SecretWipeGuard z_shat(s_hat, sizeof(s_hat));
    sp8de::pqc_detail::SecretWipeGuard z_ehat(e_hat, sizeof(e_hat));
    sp8de::pqc_detail::SecretWipeGuard z_noise(noise, sizeof(noise));
    for (size_t i = 0; i < K; ++i) {
        prf_eta2(sigma, n_ctr++, noise);
        sample_poly_cbd2(noise, s_hat[i]);
        ntt(s_hat[i]);
    }
    for (size_t i = 0; i < K; ++i) {
        prf_eta2(sigma, n_ctr++, noise);
        sample_poly_cbd2(noise, e_hat[i]);
        ntt(e_hat[i]);
    }
    sp8de::enclave::secure_zero(noise, sizeof(noise));

    for (size_t i = 0; i < K; ++i) {
        Poly t_i = e_hat[i];
        for (size_t j = 0; j < K; ++j) {
            multiply_ntts_acc(a_hat[i][j], s_hat[j], t_i);
        }
        byte_encode(t_i, 12U, ek_pke + 384U * i);
        byte_encode(s_hat[i], 12U, dk_pke + 384U * i);
    }
    std::memcpy(ek_pke + 384U * K, rho, 32U);
    sp8de::enclave::secure_zero(s_hat, sizeof(s_hat));
    sp8de::enclave::secure_zero(e_hat, sizeof(e_hat));
}

template <size_t K, unsigned DU, unsigned DV>
bool kpke_encrypt_impl(const uint8_t* ek_pke, const uint8_t m[32], const uint8_t r[32], uint8_t* ct) {
    using P = MlKemParams<K, DU, DV>;
    Poly t_hat[K];
    for (size_t i = 0; i < K; ++i) {
        if (!byte_decode(ek_pke + 384U * i, 12U, t_hat[i], true)) return false;
    }
    const uint8_t* rho = ek_pke + 384U * K;
    Poly a_hat[K][K];
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < K; ++j) {
            sample_ntt(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i), a_hat[i][j]);
        }
    }

    Poly y_hat[K]{};
    Poly e1[K]{};
    Poly e2{};
    sp8de::pqc_detail::ScopeZero z_yhat(y_hat, sizeof(y_hat));
    sp8de::pqc_detail::ScopeZero z_e1(e1, sizeof(e1));
    sp8de::pqc_detail::ScopeZero z_e2(&e2, sizeof(e2));
    uint8_t n_ctr = 0U;
    uint8_t noise[128]{};
    sp8de::pqc_detail::ScopeZero z_noise(noise, sizeof(noise));
    for (size_t i = 0; i < K; ++i) {
        prf_eta2(r, n_ctr++, noise);
        sample_poly_cbd2(noise, y_hat[i]);
        ntt(y_hat[i]);
    }
    for (size_t i = 0; i < K; ++i) {
        prf_eta2(r, n_ctr++, noise);
        sample_poly_cbd2(noise, e1[i]);
    }
    prf_eta2(r, n_ctr++, noise);
    sample_poly_cbd2(noise, e2);
    sp8de::enclave::secure_zero(noise, sizeof(noise));

    for (size_t i = 0; i < K; ++i) {
        Poly u_i{};
        for (size_t j = 0; j < K; ++j) {
            multiply_ntts_acc(a_hat[j][i], y_hat[j], u_i);
        }
        inv_ntt(u_i);
        for (size_t c = 0; c < 256U; ++c) {
            u_i[c] = compress_d(mod_add(u_i[c], e1[i][c]), DU);
        }
        byte_encode(u_i, DU, ct + (32U * DU) * i);
    }

    Poly mu{};
    sp8de::pqc_detail::ScopeZero z_mu(&mu, sizeof(mu));
    byte_decode(m, 1U, mu, false);
    for (auto& c : mu) c = decompress_d(c, 1U);

    Poly v{};
    for (size_t i = 0; i < K; ++i) {
        multiply_ntts_acc(t_hat[i], y_hat[i], v);
    }
    inv_ntt(v);
    for (size_t c = 0; c < 256U; ++c) {
        v[c] = compress_d(mod_add(mod_add(v[c], e2[c]), mu[c]), DV);
    }
    byte_encode(v, DV, ct + P::C1_BYTES);

    sp8de::enclave::secure_zero(y_hat, sizeof(y_hat));
    sp8de::enclave::secure_zero(e1, sizeof(e1));
    sp8de::enclave::secure_zero(&e2, sizeof(e2));
    return true;
}

template <size_t K, unsigned DU, unsigned DV>
void kpke_decrypt_impl(const uint8_t* dk_pke, const uint8_t* ct, uint8_t out_m[32]) {
    using P = MlKemParams<K, DU, DV>;
    Poly u_hat[K]{};
    Poly s_hat[K]{};
    sp8de::pqc_detail::ScopeZero z_shat(s_hat, sizeof(s_hat));
    for (size_t i = 0; i < K; ++i) {
        byte_decode(ct + (32U * DU) * i, DU, u_hat[i], false);
        for (auto& c : u_hat[i]) c = decompress_d(c, DU);
        ntt(u_hat[i]);
        byte_decode(dk_pke + 384U * i, 12U, s_hat[i], false);
    }
    Poly v{};
    byte_decode(ct + P::C1_BYTES, DV, v, false);
    for (auto& c : v) c = decompress_d(c, DV);

    Poly s_dot_u{};
    sp8de::pqc_detail::ScopeZero z_sdu(&s_dot_u, sizeof(s_dot_u));
    for (size_t i = 0; i < K; ++i) {
        multiply_ntts_acc(s_hat[i], u_hat[i], s_dot_u);
    }
    inv_ntt(s_dot_u);

    Poly w{};
    sp8de::pqc_detail::ScopeZero z_w(&w, sizeof(w));
    for (size_t c = 0; c < 256U; ++c) {
        w[c] = compress_d(mod_sub(v[c], s_dot_u[c]), 1U);
    }
    byte_encode(w, 1U, out_m);
    sp8de::enclave::secure_zero(s_hat, sizeof(s_hat));
}

template <size_t K, unsigned DU, unsigned DV>
int32_t mlkem_keygen_impl(const uint8_t* d, const uint8_t* z, uint8_t* out_ek, uint8_t* out_dk) {
    using P = MlKemParams<K, DU, DV>;
    if (d == nullptr || z == nullptr || out_ek == nullptr || out_dk == nullptr) return -1;
    kpke_keygen_impl<K, DU, DV>(d, out_ek, out_dk);
    std::memcpy(out_dk + P::DK_PKE_BYTES, out_ek, P::EK_PKE_BYTES);
    sha3_256(out_ek, P::EK_PKE_BYTES, out_dk + P::DK_PKE_BYTES + P::EK_PKE_BYTES);
    std::memcpy(out_dk + P::DK_PKE_BYTES + P::EK_PKE_BYTES + 32U, z, 32U);
    return 1;
}

template <size_t K, unsigned DU, unsigned DV>
int32_t mlkem_encaps_impl(const uint8_t* ek, const uint8_t* m, uint8_t* out_ct, uint8_t* out_ss) {
    using P = MlKemParams<K, DU, DV>;
    if (ek == nullptr || m == nullptr || out_ct == nullptr || out_ss == nullptr) return -1;
    if (mlkem_validate_ek_impl<K, DU, DV>(ek, P::EK_PKE_BYTES) != 1) return 0;

    sp8de::enclave::SecureBuffer<64> m_hek;
    std::memcpy(m_hek.data(), m, 32U);
    sha3_256(ek, P::EK_PKE_BYTES, m_hek.data() + 32U);

    sp8de::enclave::SecureBuffer<64> kr;
    sha3_512(m_hek.data(), 64U, kr.data());
    if (!kpke_encrypt_impl<K, DU, DV>(ek, m, kr.data() + 32U, out_ct)) return 0;
    std::memcpy(out_ss, kr.data(), 32U);
    return 1;
}

template <size_t K, unsigned DU, unsigned DV>
int32_t mlkem_decaps_impl(const uint8_t* dk, const uint8_t* ct, uint8_t* out_ss) {
    using P = MlKemParams<K, DU, DV>;
    if (dk == nullptr || ct == nullptr || out_ss == nullptr) return -1;
    const uint8_t* dk_pke = dk;
    const uint8_t* ek_pke = dk + P::DK_PKE_BYTES;
    const uint8_t* h_ek   = dk + P::DK_PKE_BYTES + P::EK_PKE_BYTES;
    const uint8_t* z_rej  = dk + P::DK_PKE_BYTES + P::EK_PKE_BYTES + 32U;

    uint8_t computed_h[32];
    sha3_256(ek_pke, P::EK_PKE_BYTES, computed_h);
    if (!sp8de::enclave::ct_equal(computed_h, h_ek, 32U)) return 0;

    sp8de::enclave::SecureBuffer<64> m_hek;
    kpke_decrypt_impl<K, DU, DV>(dk_pke, ct, m_hek.data());
    std::memcpy(m_hek.data() + 32U, h_ek, 32U);

    sp8de::enclave::SecureBuffer<64> kr;
    sha3_512(m_hek.data(), 64U, kr.data());

    sp8de::enclave::SecureBuffer<32U + P::CT_BYTES> z_ct;
    std::memcpy(z_ct.data(), z_rej, 32U);
    std::memcpy(z_ct.data() + 32U, ct, P::CT_BYTES);
    sp8de::enclave::SecureBuffer<32> k_bar;
    shake256(z_ct.data(), z_ct.size(), k_bar.data(), 32U);

    sp8de::enclave::SecureBuffer<P::CT_BYTES> ct_prime;
    if (!kpke_encrypt_impl<K, DU, DV>(ek_pke, m_hek.data(), kr.data() + 32U, ct_prime.data())) return 0;

    const bool eq = sp8de::enclave::ct_equal(ct, ct_prime.data(), P::CT_BYTES);
    const uint8_t mask = static_cast<uint8_t>(0U - static_cast<uint8_t>(eq ? 1U : 0U));
    const uint8_t nmask = static_cast<uint8_t>(~mask);
    for (size_t i = 0; i < 32U; ++i) {
        out_ss[i] = static_cast<uint8_t>((kr.data()[i] & mask) | (k_bar.data()[i] & nmask));
    }
    return 1;
}

// ============================================================================
// Constant-Time RFC 7748 X25519 (GF(2^255 - 19) Montgomery Ladder, 16x16-bit limbs)
// ============================================================================
using fe25519 = int64_t[16];

inline void fe_zero(fe25519 o) noexcept { for (int i = 0; i < 16; ++i) o[i] = 0; }
inline void fe_one(fe25519 o) noexcept { fe_zero(o); o[0] = 1; }
inline void fe_copy(fe25519 o, const fe25519 a) noexcept { for (int i = 0; i < 16; ++i) o[i] = a[i]; }

inline void fe_car25519(fe25519 o) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        const int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

inline void fe_sel25519(fe25519 p, fe25519 q, int64_t b) noexcept {
    const int64_t c = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        const int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

inline void fe_unpack25519(fe25519 o, const uint8_t n[32]) noexcept {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7FFF;
}

inline void fe_pack25519(uint8_t o[32], const fe25519 n) noexcept {
    fe25519 t, m;
    fe_copy(t, n);
    fe_car25519(t);
    fe_car25519(t);
    fe_car25519(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xFFED;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
        const int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xFFFF;
        fe_sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xFF);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xFF);
    }
}

inline void fe_add(fe25519 o, const fe25519 a, const fe25519 b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}
inline void fe_sub(fe25519 o, const fe25519 a, const fe25519 b) noexcept {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}
inline void fe_mul(fe25519 o, const fe25519 a, const fe25519 b) noexcept {
    int64_t t[31] = {0};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) t[i + j] += a[i] * b[j];
    }
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    fe_car25519(o);
    fe_car25519(o);
}
inline void fe_sq(fe25519 o, const fe25519 a) noexcept { fe_mul(o, a, a); }

inline void fe_inv25519(fe25519 o, const fe25519 i_in) noexcept {
    fe25519 c;
    sp8de::pqc_detail::SecretWipeGuard z_c(c, sizeof(c));
    fe_copy(c, i_in);
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i_in);
    }
    fe_copy(o, c);
}

void x25519_scalarmult_impl(const uint8_t n[32], const uint8_t p[32], uint8_t q[32]) noexcept {
    uint8_t z[32];
    sp8de::pqc_detail::SecretWipeGuard z_sc(z, sizeof(z));
    std::memcpy(z, n, 32U);
    z[0] &= 248U;
    z[31] = static_cast<uint8_t>((z[31] & 127U) | 64U);

    static constexpr fe25519 _121665 = {0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    fe25519 x1, x2, z2, x3, z3, t0, t1, A, AA, B, BB, E, C, D, DA, CB;
    sp8de::pqc_detail::SecretWipeGuard z_x1(x1, sizeof(x1));
    sp8de::pqc_detail::SecretWipeGuard z_x2(x2, sizeof(x2));
    sp8de::pqc_detail::SecretWipeGuard z_z2(z2, sizeof(z2));
    sp8de::pqc_detail::SecretWipeGuard z_x3(x3, sizeof(x3));
    sp8de::pqc_detail::SecretWipeGuard z_z3(z3, sizeof(z3));
    sp8de::pqc_detail::SecretWipeGuard z_t0(t0, sizeof(t0));
    sp8de::pqc_detail::SecretWipeGuard z_t1(t1, sizeof(t1));
    sp8de::pqc_detail::SecretWipeGuard z_A(A, sizeof(A));
    sp8de::pqc_detail::SecretWipeGuard z_AA(AA, sizeof(AA));
    sp8de::pqc_detail::SecretWipeGuard z_B(B, sizeof(B));
    sp8de::pqc_detail::SecretWipeGuard z_BB(BB, sizeof(BB));
    sp8de::pqc_detail::SecretWipeGuard z_E(E, sizeof(E));
    sp8de::pqc_detail::SecretWipeGuard z_C(C, sizeof(C));
    sp8de::pqc_detail::SecretWipeGuard z_D(D, sizeof(D));
    sp8de::pqc_detail::SecretWipeGuard z_DA(DA, sizeof(DA));
    sp8de::pqc_detail::SecretWipeGuard z_CB(CB, sizeof(CB));
    fe_unpack25519(x1, p);
    fe_one(x2);
    fe_zero(z2);
    fe_copy(x3, x1);
    fe_one(z3);

    int64_t swap = 0;
    for (int t = 254; t >= 0; --t) {
        const int64_t kt = (z[t >> 3] >> (t & 7)) & 1;
        swap ^= kt;
        fe_sel25519(x2, x3, swap);
        fe_sel25519(z2, z3, swap);
        swap = kt;

        fe_add(A, x2, z2);
        fe_sq(AA, A);
        fe_sub(B, x2, z2);
        fe_sq(BB, B);
        fe_sub(E, AA, BB);
        fe_add(C, x3, z3);
        fe_sub(D, x3, z3);
        fe_mul(DA, D, A);
        fe_mul(CB, C, B);
        fe_add(t0, DA, CB);
        fe_sq(x3, t0);
        fe_sub(t1, DA, CB);
        fe_sq(t1, t1);
        fe_mul(z3, x1, t1);
        fe_mul(x2, AA, BB);
        fe_mul(t0, _121665, E);
        fe_add(t0, AA, t0);
        fe_mul(z2, E, t0);
    }
    fe_sel25519(x2, x3, swap);
    fe_sel25519(z2, z3, swap);

    fe_inv25519(t0, z2);
    fe_mul(t1, x2, t0);
    fe_pack25519(q, t1);
    sp8de::enclave::secure_zero(z, sizeof(z));
    sp8de::enclave::secure_zero(x2, sizeof(x2));
    sp8de::enclave::secure_zero(z2, sizeof(z2));
    sp8de::enclave::secure_zero(x3, sizeof(x3));
    sp8de::enclave::secure_zero(z3, sizeof(z3));
    sp8de::enclave::secure_zero(t0, sizeof(t0));
    sp8de::enclave::secure_zero(t1, sizeof(t1));
}

// X-Wing Combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")
static constexpr uint8_t XWING_LABEL[6] = { 0x5CU, 0x2EU, 0x2FU, 0x2FU, 0x5EU, 0x5CU };

void xwing_combiner(
    const uint8_t ss_m[32],
    const uint8_t ss_x[32],
    const uint8_t ct_x[32],
    const uint8_t pk_x[32],
    uint8_t       out_ss[32]
) noexcept {
    uint8_t buf[32U + 32U + 32U + 32U + 6U];
    sp8de::pqc_detail::SecretWipeGuard z_buf(buf, sizeof(buf));
    std::memcpy(buf + 0U,   ss_m, 32U);
    std::memcpy(buf + 32U,  ss_x, 32U);
    std::memcpy(buf + 64U,  ct_x, 32U);
    std::memcpy(buf + 96U,  pk_x, 32U);
    std::memcpy(buf + 128U, XWING_LABEL, 6U);
    sha3_256(buf, sizeof(buf), out_ss);
    sp8de::enclave::secure_zero(buf, sizeof(buf));
}

} // namespace

extern "C" {

// ---- ML-KEM-768 ----
SP8DE_PQC_API int32_t sp8de_mlkem768_validate_ek(const uint8_t* ek_1184b, size_t ek_len) {
    return mlkem_validate_ek_impl<3U, 10U, 4U>(ek_1184b, ek_len);
}
SP8DE_PQC_API int32_t sp8de_mlkem768_keygen(
    const uint8_t* d_32b, const uint8_t* z_32b, uint8_t* out_ek_1184b, uint8_t* out_dk_2400b
) {
    return mlkem_keygen_impl<3U, 10U, 4U>(d_32b, z_32b, out_ek_1184b, out_dk_2400b);
}
SP8DE_PQC_API int32_t sp8de_mlkem768_encaps(
    const uint8_t* ek_1184b, const uint8_t* m_32b, uint8_t* out_ct_1088b, uint8_t* out_ss_32b
) {
    return mlkem_encaps_impl<3U, 10U, 4U>(ek_1184b, m_32b, out_ct_1088b, out_ss_32b);
}
SP8DE_PQC_API int32_t sp8de_mlkem768_decaps(
    const uint8_t* dk_2400b, const uint8_t* ct_1088b, uint8_t* out_ss_32b
) {
    return mlkem_decaps_impl<3U, 10U, 4U>(dk_2400b, ct_1088b, out_ss_32b);
}

// ---- ML-KEM-1024 (CNSA 2.0 Level 5) ----
SP8DE_PQC_API int32_t sp8de_mlkem1024_validate_ek(const uint8_t* ek_1568b, size_t ek_len) {
    return mlkem_validate_ek_impl<4U, 11U, 5U>(ek_1568b, ek_len);
}
SP8DE_PQC_API int32_t sp8de_mlkem1024_keygen(
    const uint8_t* d_32b, const uint8_t* z_32b, uint8_t* out_ek_1568b, uint8_t* out_dk_3168b
) {
    return mlkem_keygen_impl<4U, 11U, 5U>(d_32b, z_32b, out_ek_1568b, out_dk_3168b);
}
SP8DE_PQC_API int32_t sp8de_mlkem1024_encaps(
    const uint8_t* ek_1568b, const uint8_t* m_32b, uint8_t* out_ct_1568b, uint8_t* out_ss_32b
) {
    return mlkem_encaps_impl<4U, 11U, 5U>(ek_1568b, m_32b, out_ct_1568b, out_ss_32b);
}
SP8DE_PQC_API int32_t sp8de_mlkem1024_decaps(
    const uint8_t* dk_3168b, const uint8_t* ct_1568b, uint8_t* out_ss_32b
) {
    return mlkem_decaps_impl<4U, 11U, 5U>(dk_3168b, ct_1568b, out_ss_32b);
}

// ---- X25519 & X-Wing Hybrid KEM ----
SP8DE_PQC_API int32_t sp8de_x25519_scalarmult(
    const uint8_t* scalar_32b, const uint8_t* u_point_32b, uint8_t* out_32b
) {
    if (scalar_32b == nullptr || u_point_32b == nullptr || out_32b == nullptr) return -1;
    x25519_scalarmult_impl(scalar_32b, u_point_32b, out_32b);
    return 1;
}

SP8DE_PQC_API int32_t sp8de_x25519_scalarmult_base(const uint8_t* scalar_32b, uint8_t* out_pk_32b) {
    if (scalar_32b == nullptr || out_pk_32b == nullptr) return -1;
    uint8_t base9[32] = {9U};
    x25519_scalarmult_impl(scalar_32b, base9, out_pk_32b);
    return 1;
}

SP8DE_PQC_API int32_t sp8de_xwing_keygen(
    const uint8_t* seed_32b, uint8_t* out_pk_1216b, uint8_t* out_sk_32b
) {
    if (seed_32b == nullptr || out_pk_1216b == nullptr || out_sk_32b == nullptr) return -1;
    sp8de::enclave::SecureBuffer<96> expanded;
    shake256(seed_32b, 32U, expanded.data(), 96U);

    sp8de::enclave::SecureBuffer<SP8DE_MLKEM768_DK_BYTES> dk_m;
    if (sp8de_mlkem768_keygen(expanded.data(), expanded.data() + 32U, out_pk_1216b, dk_m.data()) != 1) {
        return 0;
    }
    sp8de_x25519_scalarmult_base(expanded.data() + 64U, out_pk_1216b + SP8DE_MLKEM768_EK_BYTES);
    std::memcpy(out_sk_32b, seed_32b, 32U);
    return 1;
}

SP8DE_PQC_API int32_t sp8de_xwing_encaps(
    const uint8_t* pk_1216b, const uint8_t* eseed_64b, uint8_t* out_ct_1120b, uint8_t* out_ss_32b
) {
    if (pk_1216b == nullptr || eseed_64b == nullptr || out_ct_1120b == nullptr || out_ss_32b == nullptr) return -1;
    const uint8_t* pk_m = pk_1216b;
    const uint8_t* pk_x = pk_1216b + SP8DE_MLKEM768_EK_BYTES;

    sp8de::enclave::SecureBuffer<32> ss_m, ss_x;
    if (sp8de_mlkem768_encaps(pk_m, eseed_64b, out_ct_1120b, ss_m.data()) != 1) return 0;

    uint8_t* ct_x = out_ct_1120b + SP8DE_MLKEM768_CT_BYTES;
    sp8de_x25519_scalarmult_base(eseed_64b + 32U, ct_x);
    sp8de_x25519_scalarmult(eseed_64b + 32U, pk_x, ss_x.data());
    xwing_combiner(ss_m.data(), ss_x.data(), ct_x, pk_x, out_ss_32b);
    return 1;
}

SP8DE_PQC_API int32_t sp8de_xwing_decaps(
    const uint8_t* sk_32b, const uint8_t* ct_1120b, uint8_t* out_ss_32b
) {
    if (sk_32b == nullptr || ct_1120b == nullptr || out_ss_32b == nullptr) return -1;
    sp8de::enclave::SecureBuffer<96> expanded;
    shake256(sk_32b, 32U, expanded.data(), 96U);

    uint8_t ek_m[SP8DE_MLKEM768_EK_BYTES];
    sp8de::enclave::SecureBuffer<SP8DE_MLKEM768_DK_BYTES> dk_m;
    if (sp8de_mlkem768_keygen(expanded.data(), expanded.data() + 32U, ek_m, dk_m.data()) != 1) return 0;

    uint8_t pk_x[32];
    sp8de_x25519_scalarmult_base(expanded.data() + 64U, pk_x);

    sp8de::enclave::SecureBuffer<32> ss_m, ss_x;
    if (sp8de_mlkem768_decaps(dk_m.data(), ct_1120b, ss_m.data()) != 1) return 0;

    const uint8_t* ct_x = ct_1120b + SP8DE_MLKEM768_CT_BYTES;
    sp8de_x25519_scalarmult(expanded.data() + 64U, ct_x, ss_x.data());
    xwing_combiner(ss_m.data(), ss_x.data(), ct_x, pk_x, out_ss_32b);
    return 1;
}

} // extern "C"
