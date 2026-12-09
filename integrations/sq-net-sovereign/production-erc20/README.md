# Capped ERC-20 issuance reference

This package provides a separate replacement for the prototype's local “mint”
semantics: a conventional EVM ERC-20 contract built on OpenZeppelin Contracts
5.4.0. It deliberately does not include or call the custom 36-limb cipher, the
deterministic wallet demo, embedded RPC endpoints, private keys, or a token
bridge.

## Controls

- Fixed supply cap, specified in the token's 18-decimal base units at deployment.
- Deployment rejects empty metadata and a zero cap.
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
local EVM. The deployment script is compiled as part of `forge build`; it is not
run by the test or CI commands.

## Guarded deployment procedure

The deployment script requires an explicit expected chain ID, a deployed
contract admin (such as the approved multisig), nonzero role addresses, distinct
pauser/unpauser addresses, nonempty metadata, a nonzero cap, and an admin delay
of at least two days. The checks are a safety gate, not a substitute for
independently verifying the configuration and the RPC endpoint.

Set these variables in an untracked `.env` file or the deployment environment:

| Variable | Meaning |
| --- | --- |
| `EXPECTED_CHAIN_ID` | Exact chain ID; must match the connected RPC |
| `TOKEN_NAME`, `TOKEN_SYMBOL` | ERC-20 metadata |
| `TOKEN_CAP` | Maximum supply in 18-decimal base units |
| `INITIAL_ADMIN` | Already-deployed multisig/admin contract |
| `INITIAL_MINTER` | Address approved to mint |
| `INITIAL_PAUSER`, `INITIAL_UNPAUSER` | Distinct emergency operators |
| `INITIAL_ADMIN_DELAY_SECONDS` | At least `172800` |

Use a Foundry keystore, hardware signer, or other approved signer configured
with `--account`; do not put a private key in `.env`, source control, or command
history. First run a simulation against the intended RPC without `--broadcast`:

```bash
forge script script/DeploySovereignERC20.s.sol:DeploySovereignERC20 \
  --rpc-url "$RPC_URL" --account "$FOUNDRY_ACCOUNT"
```

Review the simulation, deployment parameters, signer, chain ID, and estimated
fees with the authorized operators. Only after explicit approval, repeat with
`--broadcast`. Save the deployment receipt and transaction hash, verify the
contract source and constructor arguments using the target chain's official
explorer/verifier, and independently read back the name, symbol, decimals, cap,
admin, and role memberships. The deployment script does not automatically
verify source or grant any role beyond those passed to the constructor.

Do not deploy to a production network until the exact network, metadata, cap,
multisig and operator addresses, RPC source, and fee policy are approved; the
test suite has passed against the intended fork/testnet; and an independent
smart-contract audit and operational approval are complete. A local compile,
simulation, or test is not an audit or authorization to deploy.
