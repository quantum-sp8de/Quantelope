// SPDX-License-Identifier: Apache-2.0
#include <fc/crypto/mldsa65.hpp>
#include <fc/crypto/rand.hpp>

namespace fc::crypto::mldsa65 {

private_key_shim private_key_shim::generate() {
    private_key_secret seed;
    rand_bytes(seed.data(), static_cast<int>(seed.data_size()));
    return private_key_shim(seed);
}

} // namespace fc::crypto::mldsa65
