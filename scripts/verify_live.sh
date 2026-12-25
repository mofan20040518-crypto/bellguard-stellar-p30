#!/usr/bin/env bash
set -euo pipefail

CONTRACT_ID="CCVTFBX5MSAV6ELIPPRUKQZKJMQ25IKCOAFOW3IICBCWVVCRQWMZI5NK"
echo "[1/3] Running Rust + Soroban Protocol 30 test suite..."
cargo test --workspace

echo "[2/3] Building Soroban WASM (Protocol 30)..."
stellar contract build

echo "[3/3] Querying live Stellar Testnet contract state ($CONTRACT_ID)..."
stellar contract invoke --id "$CONTRACT_ID" --network testnet --send=no -- get_metrics
stellar contract invoke --id "$CONTRACT_ID" --network testnet --send=no -- get_agent --sub_id 1001
echo "All checks passed."
