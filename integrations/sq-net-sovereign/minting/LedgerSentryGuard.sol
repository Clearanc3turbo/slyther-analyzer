// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract LedgerSentryGuard {
    error ReplayNonce(uint64 nonceLimb);
    error InvalidLimbArray(uint256 length);
    error ZeroAmount();

    mapping(uint64 => bool) public usedNonces;

    event LimbRecordMinted(
        address indexed recipient,
        uint64 indexed nonceLimb,
        uint256 amountLimbs,
        bytes32 ctDigest
    );

    function guardAndMint36Limbs(
        address recipient,
        uint64 nonceLimb,
        uint256 amountLimbs,
        uint64[36] calldata limbs
    ) external returns (bytes32 digest) {
        if (recipient == address(0)) revert InvalidLimbArray(0);
        if (amountLimbs == 0) revert ZeroAmount();
        if (usedNonces[nonceLimb]) revert ReplayNonce(nonceLimb);

        usedNonces[nonceLimb] = true;
        digest = keccak256(abi.encodePacked(recipient, nonceLimb, amountLimbs, limbs));
        emit LimbRecordMinted(recipient, nonceLimb, amountLimbs, digest);
    }
}
