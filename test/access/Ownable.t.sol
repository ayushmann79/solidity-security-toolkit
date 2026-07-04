// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "../../src/access/Ownable.sol";

/// @title OwnableHarness
/// @notice Minimal concrete contract exposing `Ownable` for testing.
/// @dev WHY THIS FILE EXISTS
///      `Ownable` is `abstract` (by design — it's meant to be inherited,
///      not deployed on its own), so it cannot be instantiated directly
///      in a test. This harness adds nothing beyond a constructor that
///      forwards to `Ownable`'s, keeping the tests below focused purely
///      on `Ownable`'s own behavior rather than any application logic.
contract OwnableHarness is Ownable {
    constructor(address initialOwner) Ownable(initialOwner) {}

    /// @dev A trivial `onlyOwner`-gated function, used to prove the
    ///      modifier itself works end-to-end (not just its `_checkOwner`
    ///      internals).
    uint256 public value;

    function setValue(uint256 newValue) external onlyOwner {
        value = newValue;
    }
}

/// @title OwnableTest
/// @notice Unit and fuzz tests for `src/access/Ownable.sol`.
/// @dev WHY THIS FILE EXISTS
///      `Ownable` guards privileged actions across every contract that
///      inherits it, so a bug here (e.g. a missing check that lets a
///      non-owner transfer ownership) would silently compromise every
///      downstream user. These tests exist to pin down every state
///      transition — who can call what, from which state, and what the
///      resulting state and emitted events are — so any future change to
///      `Ownable.sol` that breaks one of these guarantees fails CI
///      immediately instead of being discovered in production.
///
///      COVERAGE STRATEGY
///      - Unit tests cover each function's happy path, its revert
///        conditions, and its edge cases (zero address, self-transfer).
///      - Fuzz tests cover the same properties across the full address
///        space, since access-control bugs are often address-dependent
///        (e.g. an off-by-one in an equality check that only manifests
///        for specific bit patterns) rather than caught by a few
///        hand-picked example addresses.
contract OwnableTest is Test {
    OwnableHarness internal ownable;

    address internal owner = makeAddr("owner");
    address internal newOwner = makeAddr("newOwner");
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        ownable = new OwnableHarness(owner);
    }

    // ---------------------------------------------------------------------
    // Constructor
    // ---------------------------------------------------------------------

    function test_Constructor_SetsInitialOwner() public view {
        assertEq(ownable.owner(), owner);
        assertEq(ownable.pendingOwner(), address(0));
    }

    function test_RevertWhen_ConstructorGivenZeroAddress() public {
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableInvalidOwner.selector, address(0)));
        new OwnableHarness(address(0));
    }

    // ---------------------------------------------------------------------
    // onlyOwner modifier
    // ---------------------------------------------------------------------

    function test_OnlyOwner_AllowsOwner() public {
        vm.prank(owner);
        ownable.setValue(42);
        assertEq(ownable.value(), 42);
    }

    function test_RevertWhen_NonOwnerCallsOnlyOwnerFunction() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger)
        );
        ownable.setValue(42);
    }

    function testFuzz_RevertWhen_NonOwnerCallsOnlyOwnerFunction(address caller) public {
        vm.assume(caller != owner);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        ownable.setValue(1);
    }

    // ---------------------------------------------------------------------
    // transferOwnership (step 1)
    // ---------------------------------------------------------------------

    function test_TransferOwnership_SetsPendingOwnerWithoutChangingOwner() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);

        assertEq(ownable.owner(), owner, "owner must not change until accepted");
        assertEq(ownable.pendingOwner(), newOwner);
    }

    function test_TransferOwnership_EmitsOwnershipTransferStarted() public {
        vm.prank(owner);
        vm.expectEmit(true, true, false, false, address(ownable));
        emit Ownable.OwnershipTransferStarted(owner, newOwner);
        ownable.transferOwnership(newOwner);
    }

    function test_TransferOwnership_OverwritesPreviousProposal() public {
        address firstProposed = makeAddr("firstProposed");

        vm.startPrank(owner);
        ownable.transferOwnership(firstProposed);
        ownable.transferOwnership(newOwner);
        vm.stopPrank();

        assertEq(ownable.pendingOwner(), newOwner);

        // The overwritten proposal must no longer be able to accept.
        vm.prank(firstProposed);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableInvalidPendingOwner.selector, firstProposed)
        );
        ownable.acceptOwnership();
    }

    function test_RevertWhen_TransferOwnershipCalledByNonOwner() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger)
        );
        ownable.transferOwnership(newOwner);
    }

    function test_RevertWhen_TransferOwnershipToZeroAddress() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableInvalidOwner.selector, address(0)));
        ownable.transferOwnership(address(0));
    }

    function testFuzz_TransferOwnership_OnlyOwnerCanPropose(address caller, address proposed)
        public
    {
        vm.assume(caller != owner);
        vm.assume(proposed != address(0));

        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        ownable.transferOwnership(proposed);
    }

    // ---------------------------------------------------------------------
    // acceptOwnership (step 2)
    // ---------------------------------------------------------------------

    function test_AcceptOwnership_CompletesTransfer() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);

        vm.prank(newOwner);
        ownable.acceptOwnership();

        assertEq(ownable.owner(), newOwner);
        assertEq(ownable.pendingOwner(), address(0), "pending owner must be cleared");
    }

    function test_AcceptOwnership_EmitsOwnershipTransferred() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);

        vm.prank(newOwner);
        vm.expectEmit(true, true, false, false, address(ownable));
        emit Ownable.OwnershipTransferred(owner, newOwner);
        ownable.acceptOwnership();
    }

    function test_RevertWhen_AcceptOwnershipCalledWithNoPendingTransfer() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableInvalidPendingOwner.selector, stranger)
        );
        ownable.acceptOwnership();
    }

    function test_RevertWhen_AcceptOwnershipCalledByWrongAccount() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);

        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableInvalidPendingOwner.selector, stranger)
        );
        ownable.acceptOwnership();
    }

    function test_NewOwnerCanImmediatelyUseOnlyOwnerFunctions() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);
        vm.prank(newOwner);
        ownable.acceptOwnership();

        vm.prank(newOwner);
        ownable.setValue(7);
        assertEq(ownable.value(), 7);
    }

    function test_OldOwnerLosesAccessAfterTransferCompletes() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);
        vm.prank(newOwner);
        ownable.acceptOwnership();

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, owner));
        ownable.setValue(7);
    }

    function testFuzz_AcceptOwnership_OnlyProposedAddressCanAccept(
        address proposed,
        address caller
    ) public {
        vm.assume(proposed != address(0));
        vm.assume(caller != proposed);

        vm.prank(owner);
        ownable.transferOwnership(proposed);

        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableInvalidPendingOwner.selector, caller));
        ownable.acceptOwnership();
    }

    // ---------------------------------------------------------------------
    // renounceOwnership
    // ---------------------------------------------------------------------

    function test_RenounceOwnership_ClearsOwnerAndPending() public {
        vm.prank(owner);
        ownable.transferOwnership(newOwner);

        vm.prank(owner);
        ownable.renounceOwnership();

        assertEq(ownable.owner(), address(0));
        assertEq(ownable.pendingOwner(), address(0), "pending proposal must also be cleared");
    }

    function test_RenounceOwnership_EmitsOwnershipTransferred() public {
        vm.prank(owner);
        vm.expectEmit(true, true, false, false, address(ownable));
        emit Ownable.OwnershipTransferred(owner, address(0));
        ownable.renounceOwnership();
    }

    function test_RevertWhen_RenounceOwnershipCalledByNonOwner() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger)
        );
        ownable.renounceOwnership();
    }

    function test_AfterRenounce_NoAccountCanCallOnlyOwnerFunctions() public {
        vm.prank(owner);
        ownable.renounceOwnership();

        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, owner));
        ownable.setValue(1);
    }
}
