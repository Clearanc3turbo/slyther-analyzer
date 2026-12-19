// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {SovereignERC20} from "../src/SovereignERC20.sol";

interface Vm {
    function prank(address caller) external;
    function warp(uint256 timestamp) external;
}

contract UnauthorizedCaller {
    function tryMint(SovereignERC20 token, address recipient, uint256 amount) external returns (bool) {
        (bool success,) = address(token).call(abi.encodeCall(SovereignERC20.mint, (recipient, amount)));
        return success;
    }

    function tryPause(SovereignERC20 token) external returns (bool) {
        (bool success,) = address(token).call(abi.encodeCall(SovereignERC20.pause, ()));
        return success;
    }
}

contract SovereignERC20Test {
    uint256 private constant CAP = 100 ether;
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testAuthorizedMintWithinCap() external {
        SovereignERC20 token = _newToken();
        token.mint(address(this), 10 ether);

        require(token.totalSupply() == 10 ether, "unexpected supply");
        require(token.balanceOf(address(this)) == 10 ether, "unexpected balance");
        require(token.cap() == CAP, "unexpected cap");
    }

    function testCapCannotBeExceeded() external {
        SovereignERC20 token = _newToken();
        token.mint(address(this), CAP);

        (bool success,) = address(token).call(abi.encodeCall(SovereignERC20.mint, (address(this), 1)));

        require(!success, "cap bypassed");
        require(token.totalSupply() == CAP, "supply changed after cap");
    }

    function testUnauthorizedMintIsRejected() external {
        SovereignERC20 token = _newToken();
        UnauthorizedCaller attacker = new UnauthorizedCaller();

        require(!attacker.tryMint(token, address(attacker), 1 ether), "unauthorized mint");
        require(token.totalSupply() == 0, "unauthorized supply created");
    }

    function testPauseBlocksTransfersAndMintUntilUnpaused() external {
        SovereignERC20 token = _newToken();
        token.mint(address(this), 1 ether);
        vm.prank(address(0xBEEF));
        token.pause();

        (bool mintSuccess,) = address(token).call(abi.encodeCall(SovereignERC20.mint, (address(this), 1)));
        (bool transferSuccess,) =
            address(token).call(abi.encodeWithSignature("transfer(address,uint256)", address(0xBEEF), 1));
        require(!mintSuccess, "mint succeeded while paused");
        require(!transferSuccess, "transfer succeeded while paused");

        vm.prank(address(0xBEEF));
        (bool pauserUnpaused,) = address(token).call(abi.encodeCall(SovereignERC20.unpause, ()));
        require(!pauserUnpaused, "pauser unpaused token");
        require(token.paused(), "token unexpectedly unpaused");

        vm.prank(address(0xCAFE));
        token.unpause();
        require(token.transfer(address(0xBEEF), 1), "transfer failed after unpause");
    }

    function testUnauthorizedCallerCannotPause() external {
        SovereignERC20 token = _newToken();
        UnauthorizedCaller attacker = new UnauthorizedCaller();

        require(!attacker.tryPause(token), "unauthorized pause");
        vm.prank(address(0xCAFE));
        (bool unpauserPaused,) = address(token).call(abi.encodeCall(SovereignERC20.pause, ()));
        require(!unpauserPaused, "unpauser paused token");
        require(!token.paused(), "token unexpectedly paused");
    }

    function testPauserAndUnpauserMustBeDistinct() external {
        bool deployed;
        try new SovereignERC20(
            "Test Asset", "TST", CAP, address(this), address(this), address(0xBEEF), address(0xBEEF), 2 days
        ) {
            deployed = true;
        } catch {
            deployed = false;
        }

        require(!deployed, "pause roles were allowed to overlap");
    }

    function testZeroCapIsRejected() external {
        bool deployed;
        try new SovereignERC20(
            "Test Asset", "TST", 0, address(this), address(this), address(0xBEEF), address(0xCAFE), 2 days
        ) {
            deployed = true;
        } catch {
            deployed = false;
        }

        require(!deployed, "zero cap was accepted");
    }

    function testEmptyMetadataIsRejected() external {
        bool emptyNameDeployed;
        try new SovereignERC20("", "TST", CAP, address(this), address(this), address(0xBEEF), address(0xCAFE), 2 days) {
            emptyNameDeployed = true;
        } catch {
            emptyNameDeployed = false;
        }
        require(!emptyNameDeployed, "empty name was accepted");

        bool emptySymbolDeployed;
        try new SovereignERC20(
            "Test Asset", "", CAP, address(this), address(this), address(0xBEEF), address(0xCAFE), 2 days
        ) {
            emptySymbolDeployed = true;
        } catch {
            emptySymbolDeployed = false;
        }
        require(!emptySymbolDeployed, "empty symbol was accepted");
    }

    function testAdminDelayCannotBeReducedBelowMinimum() external {
        SovereignERC20 token = _newToken();
        (bool success,) = address(token).call(abi.encodeCall(SovereignERC20.changeDefaultAdminDelay, (1 days)));

        require(!success, "admin delay reduced below minimum");
        require(token.defaultAdminDelay() == token.MIN_DEFAULT_ADMIN_DELAY(), "admin delay changed");
    }

    function testDefaultAdminTransferRequiresDelayAndAcceptance() external {
        SovereignERC20 token = _newToken();
        address nextAdmin = address(0xA11CE);
        uint48 initialTimestamp = 1_000_000;
        vm.warp(initialTimestamp);
        token.beginDefaultAdminTransfer(nextAdmin);

        (address pendingAdmin, uint48 schedule) = token.pendingDefaultAdmin();
        require(pendingAdmin == nextAdmin, "wrong pending admin");
        require(schedule == initialTimestamp + token.MIN_DEFAULT_ADMIN_DELAY(), "wrong transfer delay");

        vm.prank(nextAdmin);
        (bool acceptedEarly,) = address(token).call(abi.encodeWithSignature("acceptDefaultAdminTransfer()"));
        require(!acceptedEarly, "admin transfer accepted early");
        require(token.defaultAdmin() == address(this), "admin changed before delay");

        vm.warp(uint256(schedule) + 1);
        vm.prank(nextAdmin);
        token.acceptDefaultAdminTransfer();
        require(token.defaultAdmin() == nextAdmin, "admin transfer failed");
    }

    function _newToken() private returns (SovereignERC20) {
        return new SovereignERC20(
            "Test Asset", "TST", CAP, address(this), address(this), address(0xBEEF), address(0xCAFE), 2 days
        );
    }
}
