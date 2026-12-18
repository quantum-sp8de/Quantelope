// SPDX-License-Identifier: Apache-2.0
// Secret-taint (ctgrind-style) check for ML-DSA-65 keygen/sign (audit phase P1, flaw C2).
// Secret inputs are marked UNDEFINED for valgrind/memcheck; any "conditional jump/index depends on
// uninitialised value" report points at secret-dependent control flow or memory access.
// Public outputs (pk, sig) are declassified. Known/accepted rejection-sampling sites are classified in the report.
// Only random test keys are used (HR-01).
#include <valgrind/memcheck.h>

#include "sp8de_pqc.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

int main() {
    uint8_t xi[32];
    for (int i = 0; i < 32; ++i) xi[i] = static_cast<uint8_t>(0x11 * (i + 3));
    std::vector<uint8_t> pk(SP8DE_MLDSA65_PK_BYTES), sk(SP8DE_MLDSA65_SK_BYTES), sig(SP8DE_MLDSA65_SIG_BYTES);

    std::puts("[phase] keygen with secret seed xi");
    VALGRIND_MAKE_MEM_UNDEFINED(xi, sizeof(xi));
    int rc = sp8de_mldsa65_keygen(xi, pk.data(), sk.data());
    VALGRIND_MAKE_MEM_DEFINED(pk.data(), pk.size());  // public key is public
    std::printf("keygen rc=%d\n", rc);

    // Fresh, defined keypair for the sign phase, then taint only the secret key.
    uint8_t xi2[32];
    for (int i = 0; i < 32; ++i) xi2[i] = static_cast<uint8_t>(0x23 + i);
    std::vector<uint8_t> pk2(SP8DE_MLDSA65_PK_BYTES), sk2(SP8DE_MLDSA65_SK_BYTES);
    rc = sp8de_mldsa65_keygen(xi2, pk2.data(), sk2.data());
    std::printf("keygen2 rc=%d\n", rc);

    uint8_t msg[64];
    std::memset(msg, 0x5a, sizeof(msg));
    std::puts("[phase] sign with secret key sk (message public, deterministic)");
    VALGRIND_MAKE_MEM_UNDEFINED(sk2.data(), sk2.size());
    rc = sp8de_mldsa65_sign(sk2.data(), msg, sizeof(msg), reinterpret_cast<const uint8_t*>("ctx"), 3, nullptr, sig.data());
    VALGRIND_MAKE_MEM_DEFINED(sig.data(), sig.size());  // signature is public
    std::printf("sign rc=%d\n", rc);
    std::puts("[phase] done");
    return 0;
}
