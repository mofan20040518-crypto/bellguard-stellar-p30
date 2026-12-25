# BellGuard — Quick Verification & Run Guide

## Prerequisites
- Rust toolchain with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Stellar CLI `v30.0.1+` (Protocol 30 "Bell", tested with `v30.1.0`)

## 1. Run Full Adversarial & Post-Quantum Unit Test Suite (Offline, ~5s)
```bash
cargo test --workspace
```
Verifies:
- CAP-0084 `MuxedAddress` multi-agent isolated sub-vault accounting
- Prompt-injection defenses (non-whitelisted recipient block, per-tx cap, rate-limit interval, rolling 24h cap & reset)
- Budget-reserved streaming micropayment open / settle / early close refund
- CAP-0087 native FIPS 204 `ML-DSA-44` emergency freeze, replay nonce rejection, unfreeze, and forged-signature panic

## 2. Build Protocol 30 Soroban WASM & Offline ML-DSA-44 Signer
```bash
stellar contract build
cargo build --release -p pq-helper
```

## 3. Inspect Live Stellar Testnet Deployment (Read-Only, Zero Keys Needed)
Live Contract ID: `CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK`

```bash
stellar contract invoke \
  --id CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK \
  --network testnet --send=no -- get_metrics

stellar contract invoke \
  --id CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK \
  --network testnet --send=no -- get_agent --sub_id 1001
```
