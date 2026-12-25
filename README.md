# BellGuard — Protocol 30 Post-Quantum AI Agent Treasury Vault & Streaming Settlement

**BellGuard** is a live, verifiable Stellar Soroban **Protocol 30 ("Bell")** smart contract system that solves a concrete 2026 security gap: **how to let autonomous AI agents pay APIs and stream inference fees on-chain without giving them an unconstrained private key that prompt injection can drain in one second.**

Built from scratch during **Stellar Hacks: Full Orbit** using **Protocol 30 native host primitives** (`soroban-sdk 30.1.0` & `stellar-cli 30.1.0`):

- **CAP-0087 Native Post-Quantum Emergency Circuit Breaker (`ML-DSA-44`, FIPS 204)**: The vault binds a 1,312-byte NIST FIPS 204 `ML-DSA-44` public key. If an AI agent or classical Ed25519 key is compromised, *any* permissionless relayer can submit an offline ML-DSA-44 signature (`2,420` bytes) with domain separation (`BellGuard-P30-MLDSA44-v1`) and replay-protected `nonce` to freeze a specific agent or the entire vault via `env.crypto().ml_dsa_44_verify(...)`.
- **CAP-0084 Muxed Contract Sub-Vaults (`W...` Addresses)**: A single deployed BellGuard contract isolates arbitrary numbers of AI agent treasuries at **zero additional contract deployment cost**. Deposits sent through `deposit_muxed` parse `MuxedAddress::id()` (`u64`) and credit only that agent's sub-ledger.
- **Deterministic Anti-Drain Policy Guardrails**: Every `agent_pay` call enforces strict recipient whitelists, per-transaction caps, minimum inter-transaction cooldown intervals (stopping runaway prompt-injection loops), rolling 24-hour spend windows, and CEI balance invariants.
- **Budget-Reserved Streaming Micropayment Channels**: Agents can open capped per-second streams (`open_stream` → `settle_stream` → `close_stream`) for AI inference / metered APIs, locking `max_budget` in `reserved` so concurrent payments can never overcommit funds, with automatic refund of unspent reserve on early close.

---

## Live Stellar Testnet Deployment & Verified Proof Transactions

Every core feature — including **CAP-0084 `W...` Muxed Contract deposits**, **streaming settlement**, and **live Protocol 30 `ML-DSA-44` post-quantum verification** — has been executed live on **Stellar Testnet**:

- **Live Contract ID**: [`CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK`](https://lab.stellar.org/r/testnet/contract/CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK)
- **CAP-0084 Muxed Sub-Vault `#1001` (`W...` Address)**: `WCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZIAAAAAAAAAAD5GUEM`
- **Asset Managed**: Testnet Native XLM SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`)

| Step | Action | Verified Stellar Expert Testnet Transaction |
|---|---|---|
| 1 | Upload Protocol 30 WASM | [`34a5ea81...8a8cfe`](https://stellar.expert/explorer/testnet/tx/34a5ea81fc9a1b4f767ccd52abe6168ca374a5aa50d5d3e39e768bf9918a8cfe) |
| 2 | Deploy BellGuard Contract | [`7f29594a...9f8a1`](https://stellar.expert/explorer/testnet/tx/7f29594a79cd9eac26f93689b7e1adbff04d80db10561e7bd57e3bd10679f8a1) |
| 3 | `init` (bind XLM SAC + 1,312B FIPS 204 ML-DSA-44 PQ key) | [`b07aa5b5...f20736`](https://stellar.expert/explorer/testnet/tx/b07aa5b5bb9dab82fc2bbeabb245dcb923eb6923b5c6a107125d710a8af20736) |
| 4 | `register_agent` (`sub_id = 1001`, 5 XLM/tx, 20 XLM/day, 5s cooldown, vendor whitelist) | [`bd4649a7...fdfc40`](https://stellar.expert/explorer/testnet/tx/bd4649a72a7904ba20f930cd858056b8a8bd1fa8d888beef862776f507fdfc40) |
| 5 | `deposit_muxed` (**50 XLM** routed via CAP-0084 `W...` Muxed address) | [`0902a258...eb56b`](https://stellar.expert/explorer/testnet/tx/0902a2581353bfb3ae87b6b96e3e83c72cb3d5d240274527fef66fc6a15eb56b) |
| 6 | `agent_pay` (**2.5 XLM** policy-checked autonomous payment to whitelisted vendor) | [`a297b88e...f1ad4c`](https://stellar.expert/explorer/testnet/tx/a297b88e91c4687e45374d7960fea0cee85b4419b56d50bceecfd48394f1ad4c) |
| 7 | `open_stream` (Stream `#1`: `0.1 XLM/s`, `10 XLM` reserved budget) | [`d9dd6524...23fabd`](https://stellar.expert/explorer/testnet/tx/d9dd65247ff1a85035da0c61340dcd5edc624764092865d995fd57956d23fabd) |
| 8 | `settle_stream` (**1.5 XLM** accrued settlement paid to vendor) | [`73ea83ee...1960d8`](https://stellar.expert/explorer/testnet/tx/73ea83eec354f82ff179bf34acba8052aee2bf9f82c46e055e236879001960d8) |
| 9 | `pq_emergency_freeze` (**Live CAP-0087 ML-DSA-44 verify** via permissionless relayer, `nonce=0`) | [`5db7edd3...e0f6d7`](https://stellar.expert/explorer/testnet/tx/5db7edd3bfed0a1d65ec5ea16332c505cf57ee2b697f9ab2c5c5b43d9ee0f6d7) |
| 10 | `pq_emergency_unfreeze` (**Live CAP-0087 ML-DSA-44 verify**, `nonce=1`) | [`02bd0754...65ed0a`](https://stellar.expert/explorer/testnet/tx/02bd07540b0a13931e11d2bd50aeb61821586a311a1e46f65ea89adc1b65ed0a) |
| 11 | `close_stream` (Final **8.5 XLM** settlement & reserve release to `0`) | [`be4b52da...08ec4d`](https://stellar.expert/explorer/testnet/tx/be4b52da6fbb0fbf5e6174cc1b0fc9a5d857b157033480015b82e63c6e08ec4d) |

Verified final live on-chain accounting (`get_metrics` / `get_agent(1001)`):
- `total_deposited`: `500,000,000` stroops (`50.0 XLM`)
- `total_paid`: `125,000,000` stroops (`12.5 XLM` = `2.5` micropay + `1.5` settle + `8.5` stream close)
- `balance`: `375,000,000` stroops (`37.5 XLM`), `reserved`: `0`, `total_pq_interventions`: `2`

---

## How to Run (Reproduce & Verify in < 1 Minute)

### Prerequisites
- Rust toolchain with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Stellar CLI `v30.0.1+` (`stellar --version`, tested on `30.1.0`)

### 1. Clone & Run Full Adversarial + Post-Quantum Test Suite
```bash
git clone https://github.com/mofan20040518-crypto/bellguard-stellar-p30.git
cd bellguard-stellar-p30
cargo test --workspace
```
All 5 comprehensive test suites execute offline against the Protocol 30 Soroban host (including real FIPS 204 `ML-DSA-44` key generation, signing, verification, replay nonce rejection, forged signature rejection, CAP-0084 `MuxedAddress` isolation, prompt-injection attack blocks, and streaming refunds).

### 2. Build the Protocol 30 WASM Contract & Offline PQ Signer
```bash
stellar contract build
cargo build --release -p pq-helper
```
Outputs:
- `target/wasm32v1-none/release/bellguard.wasm`
- `target/release/pq-helper` (generates deterministic FIPS 204 `ML-DSA-44` public keys/signatures and CAP-0084 `W...` muxed contract addresses)

### 3. Query the Live Testnet Contract Directly (No Keys Required)
```bash
stellar contract invoke \
  --id CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK \
  --network testnet --send=no -- get_metrics

stellar contract invoke \
  --id CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK \
  --network testnet --send=no -- get_agent --sub_id 1001
```
Or run `./scripts/verify_live.sh` to run tests, build WASM, and query live Testnet in one command.

---

## Architecture & Repository Layout

```text
bellguard-stellar-p30/
├── contracts/bellguard/src/
│   ├── types.rs     # VaultConfig, AgentVault, PaymentStream, VaultError (#[contracterror])
│   ├── lib.rs       # BellGuardContract: CAP-0084 Muxed routing, Policy Engine, Streams, CAP-0087 ML-DSA-44
│   └── test.rs      # 5 end-to-end & adversarial test suites (real FIPS 204 ML-DSA-44)
├── tools/pq-helper/ # Standalone Rust CLI: ML-DSA-44 pubkey/sign + CAP-0084 W... muxed address encoder
├── scripts/         # One-command judge verification script (verify_live.sh)
├── AGENTS.md        # Concise reproduction steps for automated/human reviewers
└── LICENSE          # MIT
```

## Scope, Honesty & Limitations
- **What is fully implemented and live on Testnet**: Complete single-contract multi-agent vault with CAP-0084 `W...` muxed deposits, whitelist / per-tx / cooldown / 24h rolling limits, budgeted streaming channels, and live Protocol 30 CAP-0087 `ML-DSA-44` emergency freeze & unfreeze with replay protection.
- **What is intentionally out of scope for this hackathon build**: No web frontend UI (focus is 100% on verifiable on-chain contract security, CLI tooling, and live Testnet execution); Testnet demo uses a fixed deterministic demo seed for reproducible verification (production deployments must generate hardware/HSM entropy seeds for ML-DSA-44 keys); dynamic whitelist updates and key rotation are straightforward follow-ups not yet added in v0.1.
