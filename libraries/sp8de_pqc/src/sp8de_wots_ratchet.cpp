// SPDX-License-Identifier: Apache-2.0
// SP8DE Pure-SHA-256 WOTS+ (w=16, n=32, len=67) One-Time Signatures, Sorted-Pair Merkle Ring,
// and SP8DE_QRATCHET_V1 Continuous QRNG-Seeded 2..5 Slot Key-Ring Ratchet (`sp8de_wots_ratchet.cpp`).
// Wire-format bit-exact parity with `spade.cert` (`pqc_wasm_verify.hpp`) and `infra/cyber_sdk/pqc_ratchet_ring.py`.

#include "sp8de_pqc.h"
#include "pqc_keccak_internal.hpp"
#include "sp8de/secure_buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

using sp8de::pqc_detail::KeccakSponge;
using sp8de::pqc_detail::Sha256;
using sp8de::pqc_detail::sha256_32b;

static constexpr uint8_t WOTS_MAX_STEP = 15U;

void wots_chain_step(
    const uint8_t pub_seed_32b[32],
    uint32_t      leaf_index,
    uint8_t       chain_index,
    uint8_t       step_index,
    const uint8_t in_32b[32],
    uint8_t       out_32b[32]
) noexcept {
    Sha256 ctx;
    ctx.update_str("SP8DE_WOTS_F1");
    ctx.update(pub_seed_32b, 32U);
    ctx.update_le32(leaf_index);
    ctx.update_u8(chain_index);
    ctx.update_u8(step_index);
    ctx.update(in_32b, 32U);
    ctx.finalize(out_32b);
}

void wots_chain(
    const uint8_t pub_seed_32b[32],
    uint32_t      leaf_index,
    uint8_t       chain_index,
    uint8_t       start_step,
    uint8_t       steps,
    const uint8_t in_32b[32],
    uint8_t       out_32b[32]
) noexcept {
    uint8_t cur[32];
    uint8_t next[32]{};
    sp8de::pqc_detail::SecretWipeGuard z_cur(cur, sizeof(cur));
    sp8de::pqc_detail::SecretWipeGuard z_next(next, sizeof(next));
    std::memcpy(cur, in_32b, 32U);
    for (uint8_t s = 0U; s < steps; ++s) {
        wots_chain_step(pub_seed_32b, leaf_index, chain_index, static_cast<uint8_t>(start_step + s), cur, next);
        std::memcpy(cur, next, 32U);
    }
    std::memcpy(out_32b, cur, 32U);
}

void wots_derive_sk_elem(
    const uint8_t sk_seed_32b[32],
    const uint8_t pub_seed_32b[32],
    uint32_t      leaf_index,
    uint8_t       chain_index,
    uint8_t       out_32b[32]
) noexcept {
    Sha256 ctx;
    ctx.update_str("SP8DE_WOTS_SK1");
    ctx.update(sk_seed_32b, 32U);
    ctx.update(pub_seed_32b, 32U);
    ctx.update_le32(leaf_index);
    ctx.update_u8(chain_index);
    ctx.finalize(out_32b);
}

void wots_msg_to_digits(const uint8_t msg_digest_32b[32], uint8_t digits[SP8DE_WOTS_LEN]) noexcept {
    uint32_t csum = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        const uint8_t hi = static_cast<uint8_t>((msg_digest_32b[i] >> 4U) & 0x0FU);
        const uint8_t lo = static_cast<uint8_t>(msg_digest_32b[i] & 0x0FU);
        digits[2U * i]      = hi;
        digits[2U * i + 1U] = lo;
        csum += static_cast<uint32_t>(WOTS_MAX_STEP - hi) + static_cast<uint32_t>(WOTS_MAX_STEP - lo);
    }
    digits[64] = static_cast<uint8_t>((csum >> 8U) & 0x0FU);
    digits[65] = static_cast<uint8_t>((csum >> 4U) & 0x0FU);
    digits[66] = static_cast<uint8_t>(csum & 0x0FU);
}

void wots_compress_pk(
    const uint8_t pub_seed_32b[32],
    uint32_t      leaf_index,
    const uint8_t ends[SP8DE_WOTS_LEN][32],
    uint8_t       out_pk_32b[32]
) noexcept {
    Sha256 ctx;
    ctx.update_str("SP8DE_WOTS_PK_V1");
    ctx.update(pub_seed_32b, 32U);
    ctx.update_le32(leaf_index);
    for (size_t i = 0U; i < SP8DE_WOTS_LEN; ++i) {
        ctx.update(ends[i], 32U);
    }
    ctx.finalize(out_pk_32b);
}

void merkle_hash_pair_sorted(const uint8_t a[32], const uint8_t b[32], uint8_t out[32]) noexcept {
    const bool a_le_b = (std::memcmp(a, b, 32U) <= 0);
    Sha256 ctx;
    ctx.update_str("SP8DE_QRING_NODE_V1");
    ctx.update(a_le_b ? a : b, 32U);
    ctx.update(a_le_b ? b : a, 32U);
    ctx.finalize(out);
}

} // namespace

extern "C" {

SP8DE_PQC_API int32_t sp8de_wots_pk_from_seed(
    const uint8_t* sk_seed_32b,
    const uint8_t* pub_seed_32b,
    uint32_t       leaf_index,
    uint8_t*       out_leaf_pk_32b
) {
    if (sk_seed_32b == nullptr || pub_seed_32b == nullptr || out_leaf_pk_32b == nullptr) return -1;
    uint8_t ends[SP8DE_WOTS_LEN][32];
    sp8de::enclave::SecureBuffer<32> sk_i;
    for (uint8_t c = 0U; c < SP8DE_WOTS_LEN; ++c) {
        wots_derive_sk_elem(sk_seed_32b, pub_seed_32b, leaf_index, c, sk_i.data());
        wots_chain(pub_seed_32b, leaf_index, c, 0U, WOTS_MAX_STEP, sk_i.data(), ends[c]);
    }
    wots_compress_pk(pub_seed_32b, leaf_index, ends, out_leaf_pk_32b);
    return 1;
}

SP8DE_PQC_API int32_t sp8de_wots_sign(
    const uint8_t* sk_seed_32b,
    const uint8_t* pub_seed_32b,
    uint32_t       leaf_index,
    const uint8_t* msg_digest_32b,
    uint8_t*       out_sig_2144b
) {
    if (sk_seed_32b == nullptr || pub_seed_32b == nullptr || msg_digest_32b == nullptr || out_sig_2144b == nullptr) {
        return -1;
    }
    uint8_t digits[SP8DE_WOTS_LEN];
    wots_msg_to_digits(msg_digest_32b, digits);

    sp8de::enclave::SecureBuffer<32> sk_i;
    for (uint8_t c = 0U; c < SP8DE_WOTS_LEN; ++c) {
        wots_derive_sk_elem(sk_seed_32b, pub_seed_32b, leaf_index, c, sk_i.data());
        wots_chain(pub_seed_32b, leaf_index, c, 0U, digits[c], sk_i.data(), out_sig_2144b + static_cast<size_t>(c) * 32U);
    }
    return 1;
}

SP8DE_PQC_API int32_t sp8de_wots_verify_leaf(
    const uint8_t* pub_seed_32b,
    uint32_t       leaf_index,
    const uint8_t* msg_digest_32b,
    const uint8_t* sig_2144b,
    const uint8_t* expected_leaf_pk_32b
) {
    if (pub_seed_32b == nullptr || msg_digest_32b == nullptr || sig_2144b == nullptr || expected_leaf_pk_32b == nullptr) {
        return -1;
    }
    uint8_t digits[SP8DE_WOTS_LEN];
    wots_msg_to_digits(msg_digest_32b, digits);

    uint8_t ends[SP8DE_WOTS_LEN][32];
    for (uint8_t c = 0U; c < SP8DE_WOTS_LEN; ++c) {
        const uint8_t rem = static_cast<uint8_t>(WOTS_MAX_STEP - digits[c]);
        wots_chain(pub_seed_32b, leaf_index, c, digits[c], rem, sig_2144b + static_cast<size_t>(c) * 32U, ends[c]);
    }
    uint8_t computed_pk[32];
    wots_compress_pk(pub_seed_32b, leaf_index, ends, computed_pk);
    return sp8de::enclave::ct_equal(computed_pk, expected_leaf_pk_32b, 32U) ? 1 : 0;
}

SP8DE_PQC_API int32_t sp8de_qring_slot_leaf(
    uint8_t        slot_index,
    uint8_t        family_id,
    uint8_t        security_tier,
    uint64_t       epoch,
    const uint8_t* pubkey_bytes,
    size_t         pubkey_len,
    uint8_t*       out_leaf_32b
) {
    if (pubkey_bytes == nullptr || pubkey_len == 0U || out_leaf_32b == nullptr) return -1;
    uint8_t pk_hash[32];
    sha256_32b(pubkey_bytes, pubkey_len, pk_hash);

    Sha256 ctx;
    ctx.update_str("SP8DE_QRING_SLOT_V1");
    ctx.update_u8(slot_index);
    ctx.update_u8(family_id);
    ctx.update_u8(security_tier);
    ctx.update_le64(epoch);
    ctx.update(pk_hash, 32U);
    ctx.finalize(out_leaf_32b);
    return 1;
}

SP8DE_PQC_API int32_t sp8de_qring_merkle_root(
    const uint8_t* leaves_flat_32b,
    uint8_t        slot_count,
    uint8_t*       out_root_32b
) {
    if (leaves_flat_32b == nullptr || out_root_32b == nullptr) return -1;
    if (slot_count < SP8DE_QRING_MIN_SLOTS || slot_count > SP8DE_QRING_MAX_SLOTS) return 0;

    std::vector<std::array<uint8_t, 32>> level(slot_count);
    for (size_t i = 0U; i < slot_count; ++i) {
        std::memcpy(level[i].data(), leaves_flat_32b + i * 32U, 32U);
    }

    while (level.size() > 1U) {
        std::vector<std::array<uint8_t, 32>> next;
        next.reserve((level.size() + 1U) / 2U);
        for (size_t i = 0U; i < level.size(); i += 2U) {
            const auto& left = level[i];
            const auto& right = (i + 1U < level.size()) ? level[i + 1U] : level[i];
            std::array<uint8_t, 32> parent{};
            merkle_hash_pair_sorted(left.data(), right.data(), parent.data());
            next.push_back(parent);
        }
        level = std::move(next);
    }
    std::memcpy(out_root_32b, level[0].data(), 32U);
    return 1;
}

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
) {
    if (prev_chain_key_32b == nullptr || qrng_xor_mix_32b == nullptr || chain_id_32b == nullptr ||
        account_bytes == nullptr || account_len == 0U || account_len > 64U ||
        out_next_chain_key_32b == nullptr || out_slot_seeds_flat_32b == nullptr) {
        return -1;
    }
    if (slot_count < SP8DE_QRING_MIN_SLOTS || slot_count > SP8DE_QRING_MAX_SLOTS) return 0;

    // PQC-LOW-01: Copy secret inputs into an isolated enclave buffer before squeezing
    // so in-place rotation (`out_next_chain_key_32b == prev_chain_key_32b`) or active
    // signing buffers can never be clobbered or zeroized before signing completes.
    sp8de::enclave::SecureBuffer<32> prev_ck_copy(prev_chain_key_32b);
    sp8de::enclave::SecureBuffer<32> qrng_mix_copy(qrng_xor_mix_32b);
    KeccakSponge sp(136U);
    static constexpr char TAG[] = "SP8DE_QRATCHET_V1";
    sp.absorb(reinterpret_cast<const uint8_t*>(TAG), sizeof(TAG) - 1U);
    sp.absorb(prev_ck_copy.data(), 32U);
    sp.absorb(qrng_mix_copy.data(), 32U);
    sp.absorb(chain_id_32b, 32U);
    uint8_t ep_le[8];
    for (size_t i = 0U; i < 8U; ++i) ep_le[i] = static_cast<uint8_t>((epoch >> (8U * i)) & 0xFFULL);
    sp.absorb(ep_le, 8U);
    sp.absorb_u8(slot_count);
    sp.absorb_u8(static_cast<uint8_t>(account_len));
    sp.absorb(account_bytes, account_len);
    sp.finalize(0x1FU);

    sp8de::enclave::SecureBuffer<32> next_ck_tmp;
    sp8de::enclave::SecureBuffer<SP8DE_QRING_MAX_SLOTS * 32U> seeds_tmp;
    sp.squeeze(next_ck_tmp.data(), 32U);
    sp.squeeze(seeds_tmp.data(), static_cast<size_t>(slot_count) * 32U);
    std::memcpy(out_next_chain_key_32b, next_ck_tmp.data(), 32U);
    std::memcpy(out_slot_seeds_flat_32b, seeds_tmp.data(), static_cast<size_t>(slot_count) * 32U);
    return 1;
}

} // extern "C"
