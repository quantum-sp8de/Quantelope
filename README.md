# Quantelope

**Post-quantum Layer-1 blockchain core — Savanna finality with NIST FIPS 204 ML-DSA signatures.**

Quantelope is a fork of [AntelopeIO/spring](https://github.com/AntelopeIO/spring) `v1.0.3`
(Savanna consensus, 1-second BLS12-381 finality) extended with post-quantum cryptography
at the consensus layer itself — not bolted on at the wallet, but wired into block production,
voting, and finality.

## What is post-quantum here

| Component | Upstream Spring | Quantelope |
|---|---|---|
| Block/transaction signatures | ECDSA (K1/R1) — quantum-vulnerable | **ML-DSA-65 / ML-DSA-87 hybrid** (FIPS 204) |
| Consensus votes | BLS12-381 aggregate | **0x5051 PQ voting** — distributed post-quantum vote path |
| Blocks | single-signature | **2-of-2 hybrid blocks** |
| Finality policy | BFT quorum | **dual finality** with enforced canonical BFT supermajority floor `ceil((2W+2)/3)` — no weakening of quorum below BFT majority |

Implementation properties:

- **Byte-exact ML-DSA-65/87** differentially tested against `liboqs 0.12.0` reference vectors
- **Branch-free secret-key bit packing and rounding** — constant-time behavior on secret
  material, with fuzz harnesses and a **secret-taint harness** guarding against
  branch-on-secret regressions
- Namespace `quantelope::pqc`, binaries `quanteloped` (node daemon) and
  `quantelope-util v1.0.3-quantelope-pqc`

## Live public testnet

Quantelope consensus is running today on the SP8DE public testnet:

```
Chain ID : 225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296
         (reborn Dec 2025 — ML-DSA hybrid consensus from genesis)
RPC      : https://rpc-testnet.sp8de.com/v1/chain/get_info
```

```bash
curl -s https://rpc-testnet.sp8de.com/v1/chain/get_info | head -c 400
```

Joiner materials, contracts, SDK and agent skills: [quantum-sp8de/sp8de-testnet](https://github.com/quantum-sp8de/sp8de-testnet)

## Building

Same toolchain and build system as upstream Spring (`cmake`, pinned C++20 toolchain,
submodules). See `docs/` for build instructions — the build produces `quanteloped`
instead of `nodeos`; CLI client (`cleos`) and key store (`keosd`) are unchanged.

## Lineage

Quantelope is a fork of [AntelopeIO/spring](https://github.com/AntelopeIO/spring).
All upstream copyright and license terms apply — see `LICENSE` and `licenses/`.
The Savanna consensus design and the overwhelming majority of this codebase are the
work of the AntelopeIO authors and the EOSIO lineage before them; Quantelope adds the
post-quantum consensus layer on top and does not relicense upstream work.

## Status

Public testnet phase. Consensus-level post-quantum cryptography is experimental —
**not yet externally audited**. Do not use for value you cannot afford to lose.
