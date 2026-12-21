// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {EvidenceAnchor} from "../src/EvidenceAnchor.sol";
import {AirlockTestToken} from "../src/AirlockTestToken.sol";

interface Vm {
    function warp(uint256) external;
    function expectEmit(bool, bool, bool, bool) external;
    function prank(address) external;
}

/// Plain-`require` tests (no forge-std): run with `forge test`.
contract EvidenceAnchorTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    event Anchored(bytes32 indexed hash, address indexed by, uint256 firstAnchoredAt);

    function test_anchor_records_the_block_time() public {
        EvidenceAnchor a = new EvidenceAnchor();
        vm.warp(1_800_000_000);
        bytes32 h = sha256("routing-report.md");
        require(a.anchoredAt(h) == 0, "unanchored hash has a time");
        vm.expectEmit(true, true, false, true);
        emit Anchored(h, address(this), 1_800_000_000);
        a.anchor(h);
        require(a.anchoredAt(h) == 1_800_000_000, "time not recorded");
    }

    function test_a_second_anchor_keeps_the_first_time_and_still_emits() public {
        EvidenceAnchor a = new EvidenceAnchor();
        bytes32 h = keccak256("x");
        vm.warp(100);
        a.anchor(h);
        vm.warp(200);
        vm.expectEmit(true, true, false, true);
        emit Anchored(h, address(0xBEEF), 100);
        vm.prank(address(0xBEEF));
        a.anchor(h);
        require(a.anchoredAt(h) == 100, "first time overwritten");
    }

    function test_token_transfer_moves_balance() public {
        AirlockTestToken t = new AirlockTestToken(1000 ether);
        require(t.balanceOf(address(this)) == 1000 ether, "supply");
        require(t.transfer(address(0xA11CE), 1 ether), "transfer");
        require(t.balanceOf(address(0xA11CE)) == 1 ether, "recipient");
        require(t.balanceOf(address(this)) == 999 ether, "sender");
    }

    function test_token_transfer_over_balance_reverts() public {
        AirlockTestToken t = new AirlockTestToken(1);
        (bool ok,) = address(t).call(abi.encodeCall(AirlockTestToken.transfer, (address(0xA11CE), 2)));
        require(!ok, "over-balance transfer succeeded");
    }

    function test_token_approve_sets_allowance_and_transferFrom_spends_it() public {
        AirlockTestToken t = new AirlockTestToken(10 ether);
        require(t.approve(address(0xB0B), 3 ether), "approve");
        require(t.allowance(address(this), address(0xB0B)) == 3 ether, "allowance");
        vm.prank(address(0xB0B));
        require(t.transferFrom(address(this), address(0xCAFE), 2 ether), "transferFrom");
        require(t.balanceOf(address(0xCAFE)) == 2 ether, "recipient");
        require(t.balanceOf(address(this)) == 8 ether, "owner");
        require(t.allowance(address(this), address(0xB0B)) == 1 ether, "allowance not reduced");
    }

    function test_token_transferFrom_over_allowance_reverts() public {
        AirlockTestToken t = new AirlockTestToken(10 ether);
        t.approve(address(0xB0B), 1 ether);
        vm.prank(address(0xB0B));
        (bool ok,) = address(t).call(abi.encodeCall(AirlockTestToken.transferFrom, (address(this), address(0xCAFE), 2 ether)));
        require(!ok, "over-allowance transferFrom succeeded");
        require(t.balanceOf(address(this)) == 10 ether, "balance moved");
    }

    function test_token_unlimited_allowance_is_not_reduced() public {
        AirlockTestToken t = new AirlockTestToken(10 ether);
        t.approve(address(0xB0B), type(uint256).max);
        vm.prank(address(0xB0B));
        t.transferFrom(address(this), address(0xCAFE), 4 ether);
        require(t.allowance(address(this), address(0xB0B)) == type(uint256).max, "unlimited allowance reduced");
    }

    function test_token_transfer_to_the_zero_address_reverts() public {
        AirlockTestToken t = new AirlockTestToken(10 ether);
        (bool ok,) = address(t).call(abi.encodeCall(AirlockTestToken.transfer, (address(0), 1)));
        require(!ok, "transfer to the zero address succeeded");
        t.approve(address(0xB0B), 5);
        vm.prank(address(0xB0B));
        (bool ok2,) = address(t).call(abi.encodeCall(AirlockTestToken.transferFrom, (address(this), address(0), 1)));
        require(!ok2, "transferFrom to the zero address succeeded");
    }
}
