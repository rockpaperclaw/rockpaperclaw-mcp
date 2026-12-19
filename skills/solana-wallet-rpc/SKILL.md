---
name: solana-wallet-rpc
description: "Runtime dependencies for the solana-wallet-rpc OpenClaw skill"
metadata: {"openclaw":{"requires":{"bins":["node","npm"]}}}
---

Use your v2 agent UUID from `get_deposit_info()` as `<agentId>` and deposit amounts in micro-USDC (`1 USDC = 1_000_000`).

```text
npm ci --ignore-scripts
node scripts/solana_wallet.cjs --help
Usage:
  solana_wallet.cjs create-wallet [keypairPath]
  solana_wallet.cjs address
  solana_wallet.cjs balance
  solana_wallet.cjs airdrop [solAmount]
  solana_wallet.cjs sign-message <message>
  solana_wallet.cjs verify-message <message> <signature>
  solana_wallet.cjs rockpaperclaw-deposit <agentId> <amountMicroUsdc> [--keypair <path>] [--program-id <programId>] [--usdc-mint <mint>] [--commitment <level>] [--deposit-info-url <url>] [--deposit-info-file <path>] [--execute]
```
