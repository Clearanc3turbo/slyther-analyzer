#!/usr/bin/env bash
set -euo pipefail

RPC_URL="${SEPOLIA_RPC_URL:?Set SEPOLIA_RPC_URL}"
PRIVATE_KEY="${DEPLOYER_PRIVATE_KEY:?Set DEPLOYER_PRIVATE_KEY in the process environment}"
RECIPIENT="${RECIPIENT:?Set RECIPIENT}"
METADATA_URI="${METADATA_URI:?Set METADATA_URI}"
SPHINCS_SIGNATURE_HEX="${SPHINCS_SIGNATURE_HEX:?Set SPHINCS_SIGNATURE_HEX}"

if ! command -v forge >/dev/null 2>&1; then
  echo "Foundry (forge/cast) is required" >&2
  exit 127
fi

CONTRACT_ADDRESS="${CONTRACT_ADDRESS:-}"
if [[ -z "$CONTRACT_ADDRESS" ]]; then
  forge script script/DeployPostQuantumERC721.s.sol \
    --rpc-url "$RPC_URL" \
    --private-key "$PRIVATE_KEY" \
    --broadcast \
    --sig 'run(string,string,string)' "PostQuantum" "PQNFT" "$METADATA_URI"
  echo "Capture the deployed contract address, then rerun with CONTRACT_ADDRESS."
  exit 0
fi

cast send "$CONTRACT_ADDRESS" \
  "mint(address,bytes)" "$RECIPIENT" "$SPHINCS_SIGNATURE_HEX" \
  --rpc-url "$RPC_URL" \
  --private-key "$PRIVATE_KEY"
