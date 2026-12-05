// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// URI_FUZZ_MAX: longest random URI the fuzz test stores (the contract caps at IcebergNFT.MAX_URI_BYTES).

import {Test} from "forge-std/Test.sol";
import {IcebergNFT} from "../src/IcebergNFT.sol";

contract Receiver {
    bytes4 public answer;
    constructor(bytes4 a) { answer = a; }
    function onERC721Received(address, address, uint256, bytes calldata) external view returns (bytes4) {
        return answer;
    }
}

contract IcebergNFTTest is Test {
    uint256 constant URI_FUZZ_MAX = 2_000;

    address owner = makeAddr("owner");
    address session = makeAddr("session");
    address thief = makeAddr("thief");
    IcebergNFT nft;

    function setUp() public {
        nft = new IcebergNFT(owner, session, "Iceberg", "ICE", 100);
    }

    function test_mint_goes_to_owner_with_exact_uri() public {
        bytes memory uri = bytes('data:application/json;base64,eyJuYW1lIjoiYSJ9');
        vm.prank(session);
        uint256 id = nft.mint(uri);
        assertEq(id, 1);
        assertEq(nft.ownerOf(1), owner);
        assertEq(nft.balanceOf(owner), 1);
        assertEq(nft.totalSupply(), 1);
        assertEq(bytes(nft.tokenURI(1)), uri);
    }

    function testFuzz_uri_round_trips(bytes memory uri) public {
        vm.assume(uri.length > 0 && uri.length <= URI_FUZZ_MAX);
        vm.prank(session);
        uint256 id = nft.mint(uri);
        assertEq(bytes(nft.tokenURI(id)), uri);
    }

    function test_max_size_uri_fits() public {
        bytes memory uri = new bytes(nft.MAX_URI_BYTES());
        uri[0] = "d";
        uri[uri.length - 1] = "z";
        vm.prank(session);
        uint256 id = nft.mint(uri);
        assertEq(bytes(nft.tokenURI(id)), uri);
    }

    function test_only_minter_mints_and_bad_uris_revert() public {
        vm.prank(thief);
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("x");
        vm.prank(owner);
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("x");
        vm.startPrank(session);
        vm.expectRevert(IcebergNFT.BadUri.selector);
        nft.mint("");
        bytes memory big = new bytes(nft.MAX_URI_BYTES() + 1);
        vm.expectRevert(IcebergNFT.BadUri.selector);
        nft.mint(big);
        vm.stopPrank();
    }

    function test_minter_cannot_move_or_approve_tokens() public {
        vm.prank(session);
        nft.mint("x");
        vm.startPrank(session);
        vm.expectRevert(IcebergNFT.NotAllowed.selector);
        nft.transferFrom(owner, session, 1);
        vm.expectRevert(IcebergNFT.NotAllowed.selector);
        nft.approve(session, 1);
        vm.stopPrank();
        assertEq(nft.ownerOf(1), owner);
    }

    function test_owner_rotates_and_disables_the_minter() public {
        vm.prank(thief);
        vm.expectRevert(IcebergNFT.NotOwner.selector);
        nft.setMinter(thief);
        vm.prank(owner);
        nft.setMinter(address(0));
        vm.prank(session);
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("x");
        vm.prank(address(0));
        vm.expectRevert(IcebergNFT.NotMinter.selector);
        nft.mint("x");
    }

    function test_holder_transfers_and_safe_transfer_checks_receiver() public {
        vm.prank(session);
        nft.mint("x");
        Receiver bad = new Receiver(0xdeadbeef);
        vm.prank(owner);
        vm.expectRevert(IcebergNFT.BadRecipient.selector);
        nft.safeTransferFrom(owner, address(bad), 1);
        Receiver good = new Receiver(0x150b7a02);
        vm.prank(owner);
        nft.safeTransferFrom(owner, address(good), 1);
        assertEq(nft.ownerOf(1), address(good));
        assertEq(nft.balanceOf(owner), 0);
    }

    function test_approved_operator_can_transfer() public {
        vm.prank(session);
        nft.mint("x");
        vm.prank(owner);
        nft.setApprovalForAll(thief, true);
        vm.prank(thief);
        nft.transferFrom(owner, thief, 1);
        assertEq(nft.ownerOf(1), thief);
    }

    function test_interfaces_and_missing_token() public {
        assertTrue(nft.supportsInterface(0x80ac58cd));
        assertTrue(nft.supportsInterface(0x5b5e139f));
        assertFalse(nft.supportsInterface(0xffffffff));
        vm.expectRevert(IcebergNFT.NoToken.selector);
        nft.tokenURI(7);
    }

    function test_uri_data_contract_cannot_be_executed() public {
        vm.prank(session);
        nft.mint("hello");
        // the data contract is the first contract the collection created (nonce 1)
        address data = vm.computeCreateAddress(address(nft), 1);
        assertEq(data.code, bytes.concat(hex"00", "hello"));
        (bool ok, bytes memory ret) = data.call("");
        assertTrue(ok);
        assertEq(ret.length, 0);
    }

    function test_max_mint_gas_is_bounded() public {
        bytes memory uri = new bytes(nft.MAX_URI_BYTES());
        vm.prank(session);
        uint256 g = gasleft();
        nft.mint(uri);
        assertLt(g - gasleft(), 5_600_000);
    }

    function test_daily_cap_resets_each_utc_day_and_owner_sets_it() public {
        vm.warp(10 days);
        vm.prank(thief);
        vm.expectRevert(IcebergNFT.NotOwner.selector);
        nft.setMaxMintsPerDay(5);
        vm.prank(owner);
        nft.setMaxMintsPerDay(2);
        assertEq(nft.mintsLeftToday(), 2);
        vm.startPrank(session);
        nft.mint("a");
        nft.mint("b");
        assertEq(nft.mintsLeftToday(), 0);
        vm.expectRevert(IcebergNFT.DailyCapReached.selector);
        nft.mint("c");
        vm.warp(11 days);
        assertEq(nft.mintsLeftToday(), 2);
        nft.mint("c");
        vm.stopPrank();
        vm.prank(owner);
        nft.setMaxMintsPerDay(0);
        vm.prank(session);
        vm.expectRevert(IcebergNFT.DailyCapReached.selector);
        nft.mint("d");
    }
}
