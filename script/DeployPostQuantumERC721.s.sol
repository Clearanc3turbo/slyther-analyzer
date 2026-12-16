// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../contracts/PostQuantumERC721.sol";

interface Vm {
    function startBroadcast() external;
    function stopBroadcast() external;
}

contract DeployPostQuantumERC721 {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run(string memory name_, string memory symbol_, string memory metadataURI_)
        external
        returns (PostQuantumERC721 deployed)
    {
        vm.startBroadcast();
        deployed = new PostQuantumERC721(name_, symbol_, metadataURI_);
        vm.stopBroadcast();
    }
}
