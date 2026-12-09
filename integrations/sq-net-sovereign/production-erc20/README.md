# Capped ERC-20 issuance reference

This package provides a separate replacement for the prototype's local “mint”
semantics: a conventional EVM ERC-20 contract built on OpenZeppelin Contracts
5.4.0. It deliberately does not include or call the custom 36-limb cipher, the
deterministic wallet demo, RPC endpoints, private keys, a deployment script, or
a token bridge.

## Controls

- Fixed supply cap, specified in the token's 18-decimal base units at deployment.
- No initial supply; minting is explicit and requires `MINTER_ROLE`.
- `AccessControlDefaultAdminRules` protects the single default-admin role with a
  delayed two-step transfer; the minimum configured delay is two days.
- Mint, pause, and unpause are separate roles. The default admin grants and
  revokes roles; the initial pauser and unpauser addresses must be different.
- Pausing blocks transfers and minting. There is no upgrade/proxy mechanism.
- Intended custody: a multisig controls the on-chain roles; HSM-backed signers
  participate in multisig authorization. This package does not implement custody.

## Local checks

Install the exact npm dependencies, then compile and test:

```bash
npm ci
npm run compile
npm test
```

The pinned Foundry toolchain compiles and executes the Solidity tests on its
local EVM. No deployment command is provided.

## Deployment is intentionally blocked pending requirements

“ERC-20” does not identify a production network. Before deployment, specify the
chain, chain ID, token name/symbol, cap, multisig and emergency-role addresses,
and delay policy. Verify all addresses and configuration independently on the
selected chain. Run tests against that chain's fork and testnet, then obtain an
independent smart-contract audit and operational approval. A successful local
compile or test is not a security certification or authorization to deploy.
