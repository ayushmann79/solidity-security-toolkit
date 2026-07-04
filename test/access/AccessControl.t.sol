// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {AccessControl} from "../../src/access/AccessControl.sol";

/// @title AccessControlHarness
/// @notice Minimal concrete contract exposing `AccessControl` for testing.
/// @dev WHY THIS FILE EXISTS
///      `AccessControl` is `abstract` and its role-hierarchy setter
///      (`_setRoleAdmin`) and role-granting primitive (`_grantRole`) are
///      `internal` by design (see the rationale in `AccessControl.sol`),
///      so a harness is needed to (a) instantiate the contract and (b)
///      expose thin, test-only wrappers around those internal functions
///      so the hierarchy behavior itself can be exercised directly,
///      without needing an unrelated concrete contract's business logic
///      in the way.
contract AccessControlHarness is AccessControl {
    bytes32 public constant ROLE_A = keccak256("ROLE_A");
    bytes32 public constant ROLE_B = keccak256("ROLE_B");

    /// @dev A trivial `onlyRole`-gated function, used to prove the
    ///      modifier itself works end-to-end.
    uint256 public value;

    constructor(address initialAdmin) {
        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
    }

    function setValue(uint256 newValue) external onlyRole(ROLE_A) {
        value = newValue;
    }

    /// @dev Test-only wrapper around the internal `_setRoleAdmin`.
    function exposed_setRoleAdmin(bytes32 role, bytes32 adminRole) external {
        _setRoleAdmin(role, adminRole);
    }

    /// @dev Test-only wrapper around the internal `_grantRole`, used to
    ///      seed state without going through the public, admin-gated
    ///      `grantRole` (which is itself under test).
    function exposed_grantRole(bytes32 role, address account) external {
        _grantRole(role, account);
    }
}

/// @title AccessControlTest
/// @notice Unit and fuzz tests for `src/access/AccessControl.sol`.
/// @dev WHY THIS FILE EXISTS
///      `AccessControl` is the finer-grained permission system every
///      multi-role contract in this toolkit (and downstream) will rely
///      on. Its correctness hinges on subtle invariants — e.g. "only the
///      current admin role of X can grant/revoke X, and changing X's
///      admin role takes effect for future grants without needing
///      existing holders to be touched" — that are easy to get wrong and
///      hard to notice by inspection. These tests exist to make each of
///      those invariants an explicit, always-checked assertion.
///
///      COVERAGE STRATEGY
///      - Unit tests cover the default (`DEFAULT_ADMIN_ROLE`-administered)
///        case, the idempotency of grant/revoke, self-service
///        `renounceRole` (including its confirmation guard), and a
///        reconfigured admin-role hierarchy.
///      - Fuzz tests cover the same access checks across the address
///        space, and specifically that `hasRole` accurately reflects an
///        arbitrary sequence of grants/revokes for a fuzzed account.
contract AccessControlTest is Test {
    AccessControlHarness internal ac;

    address internal defaultAdmin = makeAddr("defaultAdmin");
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address internal stranger = makeAddr("stranger");

    bytes32 internal constant ROLE_A = keccak256("ROLE_A");
    bytes32 internal constant ROLE_B = keccak256("ROLE_B");
    bytes32 internal constant DEFAULT_ADMIN_ROLE = 0x00;

    function setUp() public {
        ac = new AccessControlHarness(defaultAdmin);
    }

    // ---------------------------------------------------------------------
    // Constructor / defaults
    // ---------------------------------------------------------------------

    function test_Constructor_GrantsDefaultAdminRole() public view {
        assertTrue(ac.hasRole(DEFAULT_ADMIN_ROLE, defaultAdmin));
    }

    function test_DefaultAdminRole_IsZero() public view {
        assertEq(ac.DEFAULT_ADMIN_ROLE(), bytes32(0));
    }

    function test_UngrantedRole_AdminDefaultsToDefaultAdminRole() public view {
        assertEq(ac.getRoleAdmin(ROLE_A), DEFAULT_ADMIN_ROLE);
    }

    function test_UngrantedRole_HasNoMembersInitially() public view {
        assertFalse(ac.hasRole(ROLE_A, alice));
        assertFalse(ac.hasRole(ROLE_A, defaultAdmin));
    }

    // ---------------------------------------------------------------------
    // grantRole
    // ---------------------------------------------------------------------

    function test_GrantRole_AddsMember() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);
        assertTrue(ac.hasRole(ROLE_A, alice));
    }

    function test_GrantRole_EmitsRoleGranted() public {
        vm.prank(defaultAdmin);
        vm.expectEmit(true, true, true, false, address(ac));
        emit AccessControl.RoleGranted(ROLE_A, alice, defaultAdmin);
        ac.grantRole(ROLE_A, alice);
    }

    function test_GrantRole_IsIdempotent() public {
        vm.startPrank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);
        // Second grant must succeed silently (no revert) and must not
        // re-emit RoleGranted for an already-held role.
        vm.recordLogs();
        ac.grantRole(ROLE_A, alice);
        vm.stopPrank();

        assertTrue(ac.hasRole(ROLE_A, alice));
        assertEq(vm.getRecordedLogs().length, 0, "no event should be emitted on a no-op grant");
    }

    function test_RevertWhen_GrantRoleCalledByNonAdmin() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, stranger, DEFAULT_ADMIN_ROLE
            )
        );
        ac.grantRole(ROLE_A, alice);
    }

    function testFuzz_RevertWhen_GrantRoleCalledByNonAdmin(address caller, address account)
        public
    {
        vm.assume(caller != defaultAdmin);

        vm.prank(caller);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, caller, DEFAULT_ADMIN_ROLE
            )
        );
        ac.grantRole(ROLE_A, account);
    }

    // ---------------------------------------------------------------------
    // revokeRole
    // ---------------------------------------------------------------------

    function test_RevokeRole_RemovesMember() public {
        vm.startPrank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);
        ac.revokeRole(ROLE_A, alice);
        vm.stopPrank();

        assertFalse(ac.hasRole(ROLE_A, alice));
    }

    function test_RevokeRole_EmitsRoleRevoked() public {
        vm.startPrank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        vm.expectEmit(true, true, true, false, address(ac));
        emit AccessControl.RoleRevoked(ROLE_A, alice, defaultAdmin);
        ac.revokeRole(ROLE_A, alice);
        vm.stopPrank();
    }

    function test_RevokeRole_IsNoOpIfNotHeld() public {
        vm.prank(defaultAdmin);
        vm.recordLogs();
        ac.revokeRole(ROLE_A, alice);
        assertEq(vm.getRecordedLogs().length, 0, "no event should be emitted on a no-op revoke");
    }

    function test_RevertWhen_RevokeRoleCalledByNonAdmin() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, stranger, DEFAULT_ADMIN_ROLE
            )
        );
        ac.revokeRole(ROLE_A, alice);
    }

    function test_RevokedAccount_ImmediatelyLosesAccess() public {
        vm.startPrank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);
        ac.revokeRole(ROLE_A, alice);
        vm.stopPrank();

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(AccessControl.AccessControlUnauthorizedAccount.selector, alice, ROLE_A)
        );
        ac.setValue(1);
    }

    // ---------------------------------------------------------------------
    // renounceRole
    // ---------------------------------------------------------------------

    function test_RenounceRole_RemovesOwnRoleWithoutAdmin() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        vm.prank(alice);
        ac.renounceRole(ROLE_A, alice);

        assertFalse(ac.hasRole(ROLE_A, alice));
    }

    function test_RevertWhen_RenounceRoleConfirmationMismatch() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        vm.prank(alice);
        vm.expectRevert(AccessControl.AccessControlBadConfirmation.selector);
        ac.renounceRole(ROLE_A, bob);
    }

    function test_RevertWhen_RenounceRoleCalledForSomeoneElse() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        // bob cannot renounce alice's role even by passing alice as the
        // confirmation address, because confirmation must equal
        // msg.sender, not the target account.
        vm.prank(bob);
        vm.expectRevert(AccessControl.AccessControlBadConfirmation.selector);
        ac.renounceRole(ROLE_A, alice);

        assertTrue(ac.hasRole(ROLE_A, alice), "alice's role must be untouched");
    }

    // ---------------------------------------------------------------------
    // getRoleAdmin / _setRoleAdmin hierarchy
    // ---------------------------------------------------------------------

    function test_SetRoleAdmin_ChangesAdminRole() public {
        ac.exposed_setRoleAdmin(ROLE_A, ROLE_B);
        assertEq(ac.getRoleAdmin(ROLE_A), ROLE_B);
    }

    function test_SetRoleAdmin_EmitsRoleAdminChanged() public {
        vm.expectEmit(true, true, true, false, address(ac));
        emit AccessControl.RoleAdminChanged(ROLE_A, DEFAULT_ADMIN_ROLE, ROLE_B);
        ac.exposed_setRoleAdmin(ROLE_A, ROLE_B);
    }

    function test_ReconfiguredHierarchy_NewAdminRoleControlsGrants() public {
        // Make ROLE_B the admin of ROLE_A, and grant ROLE_B to bob.
        ac.exposed_setRoleAdmin(ROLE_A, ROLE_B);
        ac.exposed_grantRole(ROLE_B, bob);

        // bob (holding ROLE_B) can now grant ROLE_A.
        vm.prank(bob);
        ac.grantRole(ROLE_A, alice);
        assertTrue(ac.hasRole(ROLE_A, alice));

        // The original default admin can no longer grant ROLE_A directly,
        // since ROLE_A's admin is now ROLE_B, not DEFAULT_ADMIN_ROLE.
        vm.prank(defaultAdmin);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, defaultAdmin, ROLE_B
            )
        );
        ac.grantRole(ROLE_A, bob);
    }

    function test_ReconfiguringAdminRole_DoesNotRevokeExistingHolders() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        ac.exposed_setRoleAdmin(ROLE_A, ROLE_B);

        assertTrue(ac.hasRole(ROLE_A, alice), "existing holders must be unaffected");
    }

    // ---------------------------------------------------------------------
    // onlyRole modifier (end-to-end)
    // ---------------------------------------------------------------------

    function test_OnlyRole_AllowsHolder() public {
        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, alice);

        vm.prank(alice);
        ac.setValue(99);
        assertEq(ac.value(), 99);
    }

    function test_RevertWhen_NonHolderCallsOnlyRoleFunction() public {
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccessControl.AccessControlUnauthorizedAccount.selector, stranger, ROLE_A
            )
        );
        ac.setValue(99);
    }

    // ---------------------------------------------------------------------
    // Fuzz: hasRole reflects an arbitrary grant/revoke sequence
    // ---------------------------------------------------------------------

    function testFuzz_HasRole_ReflectsGrantThenRevoke(address account) public {
        vm.startPrank(defaultAdmin);

        assertFalse(ac.hasRole(ROLE_A, account));

        ac.grantRole(ROLE_A, account);
        assertTrue(ac.hasRole(ROLE_A, account));

        ac.revokeRole(ROLE_A, account);
        assertFalse(ac.hasRole(ROLE_A, account));

        vm.stopPrank();
    }

    function testFuzz_RoleGrant_IsScopedToSpecificRoleAndAccount(
        address grantedAccount,
        address otherAccount
    ) public {
        vm.assume(grantedAccount != otherAccount);

        vm.prank(defaultAdmin);
        ac.grantRole(ROLE_A, grantedAccount);

        assertTrue(ac.hasRole(ROLE_A, grantedAccount));
        assertFalse(ac.hasRole(ROLE_A, otherAccount), "unrelated account must be unaffected");
        assertFalse(ac.hasRole(ROLE_B, grantedAccount), "unrelated role must be unaffected");
    }
}
