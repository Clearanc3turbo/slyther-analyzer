// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {
    AccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Capped} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Capped.sol";
import {ERC20Pausable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Pausable.sol";

contract SovereignERC20 is ERC20, ERC20Capped, ERC20Pausable, AccessControlDefaultAdminRules {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant UNPAUSER_ROLE = keccak256("UNPAUSER_ROLE");

    uint48 public constant MIN_DEFAULT_ADMIN_DELAY = 2 days;

    error ZeroRoleAddress();
    error ZeroCap();
    error EmptyTokenName();
    error EmptyTokenSymbol();
    error AdminDelayTooShort(uint48 supplied, uint48 minimum);
    error PauseRolesMustBeDistinct();

    constructor(
        string memory name_,
        string memory symbol_,
        uint256 cap_,
        address initialAdmin,
        address initialMinter,
        address initialPauser,
        address initialUnpauser,
        uint48 initialAdminDelay
    ) ERC20(name_, symbol_) ERC20Capped(cap_) AccessControlDefaultAdminRules(initialAdminDelay, initialAdmin) {
        if (bytes(name_).length == 0) revert EmptyTokenName();
        if (bytes(symbol_).length == 0) revert EmptyTokenSymbol();
        if (cap_ == 0) revert ZeroCap();
        if (
            initialAdmin == address(0) || initialMinter == address(0) || initialPauser == address(0)
                || initialUnpauser == address(0)
        ) revert ZeroRoleAddress();
        if (initialPauser == initialUnpauser) revert PauseRolesMustBeDistinct();
        if (initialAdminDelay < MIN_DEFAULT_ADMIN_DELAY) {
            revert AdminDelayTooShort(initialAdminDelay, MIN_DEFAULT_ADMIN_DELAY);
        }

        _grantRole(MINTER_ROLE, initialMinter);
        _grantRole(PAUSER_ROLE, initialPauser);
        _grantRole(UNPAUSER_ROLE, initialUnpauser);
    }

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _mint(to, amount);
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(UNPAUSER_ROLE) {
        _unpause();
    }

    function changeDefaultAdminDelay(uint48 newDelay) public override onlyRole(DEFAULT_ADMIN_ROLE) {
        if (newDelay < MIN_DEFAULT_ADMIN_DELAY) {
            revert AdminDelayTooShort(newDelay, MIN_DEFAULT_ADMIN_DELAY);
        }
        super.changeDefaultAdminDelay(newDelay);
    }

    function _update(address from, address to, uint256 value) internal override(ERC20, ERC20Capped, ERC20Pausable) {
        super._update(from, to, value);
    }
}
