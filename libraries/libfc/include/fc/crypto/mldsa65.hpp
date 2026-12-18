#pragma once
// SPDX-License-Identifier: Apache-2.0
// Quantelope Variant 3 (`PUB_MLDSA65_` / `SIG_MLDSA65_`) `libfc` shims.
// Preserves Variants 0 (`K1`), 1 (`R1` OpenSSL P-256 / QCicada OTP), and 2 (`WA` WebAuthn) 100% untouched.

#include <fc/array.hpp>
#include <fc/crypto/common.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/crypto/sha512.hpp>
#include <fc/exception/exception.hpp>
#include <quantelope/pqc_core.hpp>
#include <sp8de/secure_buffer.hpp>
#include <cstring>

namespace fc::crypto::mldsa65 {

using public_key_data    = fc::array<char, 33>;
using private_key_secret = fc::sha256;
using compact_signature  = fc::array<unsigned char, quantelope::pqc::SIGNATURE_WITNESS_BYTES>;

struct public_key_shim : public crypto::shim<public_key_data> {
    using crypto::shim<public_key_data>::shim;

    bool valid() const {
        quantelope::pqc::PubKeyCommit33 com{};
        std::memcpy(com.data(), _data.data, com.size());
        return quantelope::pqc::is_valid_pubkey_commitment(com);
    }
};

struct signature_shim : public crypto::shim<compact_signature> {
    using public_key_type = public_key_shim;
    using crypto::shim<compact_signature>::shim;

    public_key_type recover(const sha256& digest, bool /*check_canonical*/ = true) const {
        quantelope::pqc::SigWitness5262 wit{};
        quantelope::pqc::Bytes32 dig{};
        quantelope::pqc::PubKeyCommit33 com{};
        std::memcpy(wit.data(), _data.data, wit.size());
        std::memcpy(dig.data(), digest.data(), dig.size());
        FC_ASSERT(
            quantelope::pqc::recover_pubkey_commitment(wit, dig, com),
            "Quantelope ML-DSA-65 signature verification failed"
        );
        public_key_data out{};
        std::memcpy(out.data, com.data(), com.size());
        return public_key_type(out);
    }

    size_t get_hash() const noexcept {
        quantelope::pqc::SigWitness5262 wit{};
        std::memcpy(wit.data(), _data.data, wit.size());
        return quantelope::pqc::witness_fast_hash(wit);
    }

    size_t variable_size() const noexcept {
        return quantelope::pqc::SIGNATURE_WITNESS_BYTES - 65U;
    }
};

struct private_key_shim : public crypto::shim<private_key_secret> {
    using crypto::shim<private_key_secret>::shim;
    using signature_type  = signature_shim;
    using public_key_type = public_key_shim;

    public_key_type get_public_key() const {
        quantelope::pqc::Bytes32 xi{};
        quantelope::pqc::RawMldsa65Pk pk{};
        quantelope::pqc::RawMldsa65Sk sk{};
        quantelope::pqc::PubKeyCommit33 com{};
        std::memcpy(xi.data(), _data.data(), 32U);
        FC_ASSERT(quantelope::pqc::generate_keypair_from_seed(xi, pk, sk, com), "ML-DSA-65 keygen failed");
        sp8de::enclave::secure_zero(xi.data(), xi.size());
        sp8de::enclave::secure_zero(sk.data(), sk.size());
        public_key_data out{};
        std::memcpy(out.data, com.data(), com.size());
        return public_key_type(out);
    }

    signature_type sign(const sha256& digest, bool /*require_canonical*/ = true) const {
        quantelope::pqc::Bytes32 xi{};
        quantelope::pqc::RawMldsa65Pk pk{};
        quantelope::pqc::RawMldsa65Sk sk{};
        quantelope::pqc::PubKeyCommit33 com{};
        quantelope::pqc::Bytes32 dig{};
        quantelope::pqc::SigWitness5262 wit{};
        std::memcpy(xi.data(), _data.data(), 32U);
        std::memcpy(dig.data(), digest.data(), 32U);
        FC_ASSERT(quantelope::pqc::generate_keypair_from_seed(xi, pk, sk, com), "ML-DSA-65 keygen failed");
        sp8de::enclave::secure_zero(xi.data(), xi.size());
        const bool ok = quantelope::pqc::sign_transaction_digest(sk, pk, dig, wit);
        sp8de::enclave::secure_zero(sk.data(), sk.size());
        FC_ASSERT(ok, "ML-DSA-65 signing failed");
        compact_signature out{};
        std::memcpy(out.data, wit.data(), wit.size());
        return signature_type(out);
    }

    sha512 generate_shared_secret(const public_key_type&) const {
        FC_ASSERT(false, "ML-DSA-65 is a digital signature key; use ML-KEM-768/1024 for key encapsulation");
    }

    static private_key_shim generate();
};

} // namespace fc::crypto::mldsa65

FC_REFLECT_DERIVED(fc::crypto::mldsa65::public_key_shim, (fc::crypto::shim<fc::crypto::mldsa65::public_key_data>), BOOST_PP_SEQ_NIL)
FC_REFLECT_DERIVED(fc::crypto::mldsa65::signature_shim, (fc::crypto::shim<fc::crypto::mldsa65::compact_signature>), BOOST_PP_SEQ_NIL)
FC_REFLECT_DERIVED(fc::crypto::mldsa65::private_key_shim, (fc::crypto::shim<fc::crypto::mldsa65::private_key_secret>), BOOST_PP_SEQ_NIL)
