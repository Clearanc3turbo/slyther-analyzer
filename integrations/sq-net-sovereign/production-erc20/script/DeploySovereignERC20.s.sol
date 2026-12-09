// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SovereignERC20} from "../src/SovereignERC20.sol";

interface Vm {
    function envAddress(string calldata name) external returns (address);
    function envString(string calldata name) external returns (string memory);
    function envUint(string calldata name) external returns (uint256);
    function startBroadcast() external;
    function stopBroadcast() external;
}

contract DeploySovereignERC20 {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    error ChainIdMismatch(uint256 expected, uint256 actual);
    error InvalidConfiguration(string field);
    error AdminMustBeDeployedContract(address admin);
    error AdminDelayOutOfRange(uint256 supplied);

    function run() external returns (SovereignERC20 token) {
        uint256 expectedChainId = vm.envUint("EXPECTED_CHAIN_ID");
        if (expectedChainId == 0 || block.chainid != expectedChainId) {
            revert ChainIdMismatch(expectedChainId, block.chainid);
        }

        string memory tokenName = vm.envString("TOKEN_NAME");
        string memory tokenSymbol = vm.envString("TOKEN_SYMBOL");
        uint256 cap = vm.envUint("TOKEN_CAP");
        address initialAdmin = vm.envAddress("INITIAL_ADMIN");
        address initialMinter = vm.envAddress("INITIAL_MINTER");
        address initialPauser = vm.envAddress("INITIAL_PAUSER");
        address initialUnpauser = vm.envAddress("INITIAL_UNPAUSER");
        uint256 adminDelay = vm.envUint("INITIAL_ADMIN_DELAY_SECONDS");

        if (bytes(tokenName).length == 0) revert InvalidConfiguration("TOKEN_NAME");
        if (bytes(tokenSymbol).length == 0) revert InvalidConfiguration("TOKEN_SYMBOL");
        if (cap == 0) revert InvalidConfiguration("TOKEN_CAP");
        if (
            initialAdmin == address(0) || initialMinter == address(0) || initialPauser == address(0)
                || initialUnpauser == address(0)
        ) revert InvalidConfiguration("role address");
        if (initialPauser == initialUnpauser) revert InvalidConfiguration("pause role separation");
        if (initialAdmin.code.length == 0) revert AdminMustBeDeployedContract(initialAdmin);
        if (adminDelay > type(uint48).max) revert AdminDelayOutOfRange(adminDelay);
        if (adminDelay < 2 days) revert InvalidConfiguration("INITIAL_ADMIN_DELAY_SECONDS");

        // Safe because adminDelay is bounded above by type(uint48).max.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint48 adminDelay48 = uint48(adminDelay);
        vm.startBroadcast();
        token = new SovereignERC20(
            tokenName, tokenSymbol, cap, initialAdmin, initialMinter, initialPauser, initialUnpauser, adminDelay48
        );
        vm.stopBroadcast();
    }
}
