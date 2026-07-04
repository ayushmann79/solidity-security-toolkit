// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title AccessControl
/// @author Solidity Security Toolkit
/// @notice A generic, multi-role access control primitive: arbitrary
///         `bytes32` roles can be granted to or revoked from any number
///         of accounts, and each role can have its own admin role.
/// @dev WHY THIS FILE EXISTS
///      `Ownable` (see `src/access/Ownable.sol`) is deliberately limited
///      to a single privileged address, which is too coarse for most
///      real systems: a protocol usually needs to distinguish, say, an
///      `OPERATOR_ROLE` that can rebalance funds from a `PAUSER_ROLE`
///      that can only halt the system in an emergency, without either
///      one being able to do the other's job. `AccessControl` provides
///      that finer-grained, many-roles/many-holders model as a single
///      reusable base contract, so downstream contracts declare their
///      role constants and inherit the granting/revoking/checking logic
///      instead of hand-rolling their own role mappings.
///
///      DESIGN NOTES
///      - Roles are opaque `bytes32` values (typically
///        `keccak256("ROLE_NAME")`), so the module has no built-in notion
///        of *what* a role means — that is entirely up to the inheriting
///        contract. This keeps the API generic and reusable.
///      - Every role has an "admin role" that controls who may grant or
///        revoke it. By default every role's admin is `DEFAULT_ADMIN_ROLE`.
///        This produces a configurable hierarchy (e.g. a `MANAGER_ROLE`
///        that itself administers `OPERATOR_ROLE`) instead of a flat,
///        single-admin model.
///      - `DEFAULT_ADMIN_ROLE` is `bytes32(0)` and is its own admin
///        (granting/revoking it requires already holding it). Whoever
///        holds it can grant or revoke every role that has not been
///        given a more specific admin role.
///      - `renounceRole` lets an account give up its own role without
///        needing the admin's involvement, and requires the caller to
///        pass their own address as `confirmation` — a deliberate
///        guard against accidentally renouncing a role via a malformed
///        call or a UI bug.
///
///      HOW IT IS USED
///      Inherit from `AccessControl`, define role constants as
///      `bytes32 public constant X_ROLE = keccak256("X_ROLE");`, grant an
///      initial holder in the constructor via `_grantRole`, and guard
///      functions with `onlyRole(X_ROLE)`. See
///      `src/examples/ExampleVault.sol` for a worked example.
abstract contract AccessControl {
    // ---------------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------------

    /// @dev Storage for a single role: its members and its admin role.
    struct RoleData {
        mapping(address account => bool) members;
        bytes32 adminRole;
    }

    // ---------------------------------------------------------------------
    // Storage
    // ---------------------------------------------------------------------

    /// @dev role => RoleData. Not exposed directly; use the view functions
    ///      below, which read individual fields.
    mapping(bytes32 role => RoleData) private _roles;

    /// @notice The root role. Its holders can grant or revoke any role
    ///         that has not been assigned a more specific admin role.
    bytes32 public constant DEFAULT_ADMIN_ROLE = 0x00;

    // ---------------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------------

    /// @notice Emitted when `account` is granted `role`.
    /// @param role The role that was granted.
    /// @param account The account that received the role.
    /// @param sender The account that performed the grant.
    event RoleGranted(bytes32 indexed role, address indexed account, address indexed sender);

    /// @notice Emitted when `account` has `role` revoked (including via
    ///         self-service `renounceRole`).
    /// @param role The role that was revoked.
    /// @param account The account that lost the role.
    /// @param sender The account that performed the revocation.
    event RoleRevoked(bytes32 indexed role, address indexed account, address indexed sender);

    /// @notice Emitted when `role`'s admin role changes.
    /// @param role The role whose admin changed.
    /// @param previousAdminRole The previous admin role.
    /// @param newAdminRole The new admin role.
    event RoleAdminChanged(
        bytes32 indexed role, bytes32 indexed previousAdminRole, bytes32 indexed newAdminRole
    );

    // ---------------------------------------------------------------------
    // Errors
    // ---------------------------------------------------------------------

    /// @notice Reverts when `account` is missing `neededRole`.
    error AccessControlUnauthorizedAccount(address account, bytes32 neededRole);

    /// @notice Reverts when `renounceRole` is called with a `confirmation`
    ///         address that does not match `msg.sender`.
    error AccessControlBadConfirmation();

    // ---------------------------------------------------------------------
    // Modifiers
    // ---------------------------------------------------------------------

    /// @notice Restricts a function to holders of `role`.
    modifier onlyRole(bytes32 role) {
        _checkRole(role);
        _;
    }

    // ---------------------------------------------------------------------
    // View functions
    // ---------------------------------------------------------------------

    /// @notice Returns whether `account` currently holds `role`.
    function hasRole(bytes32 role, address account) public view virtual returns (bool) {
        return _roles[role].members[account];
    }

    /// @notice Returns the admin role that controls granting/revoking of
    ///         `role`. Defaults to `DEFAULT_ADMIN_ROLE` until changed via
    ///         `_setRoleAdmin`.
    function getRoleAdmin(bytes32 role) public view virtual returns (bytes32) {
        return _roles[role].adminRole;
    }

    // ---------------------------------------------------------------------
    // Admin-gated actions
    // ---------------------------------------------------------------------

    /// @notice Grants `role` to `account`.
    /// @dev Caller must hold `getRoleAdmin(role)`. No-op (does not emit)
    ///      if `account` already holds `role`, so callers can grant
    ///      idempotently.
    function grantRole(bytes32 role, address account) public virtual onlyRole(getRoleAdmin(role)) {
        _grantRole(role, account);
    }

    /// @notice Revokes `role` from `account`.
    /// @dev Caller must hold `getRoleAdmin(role)`. No-op (does not emit)
    ///      if `account` does not hold `role`.
    function revokeRole(bytes32 role, address account)
        public
        virtual
        onlyRole(getRoleAdmin(role))
    {
        _revokeRole(role, account);
    }

    // ---------------------------------------------------------------------
    // Self-service action
    // ---------------------------------------------------------------------

    /// @notice Allows an account to voluntarily give up a role it holds,
    ///         without needing the role's admin to act.
    /// @param role The role to give up.
    /// @param confirmation Must equal `msg.sender`. Requiring the caller
    ///        to restate their own address guards against this being
    ///        triggered unintentionally (e.g. by a batched/relayed call
    ///        built for a different account).
    function renounceRole(bytes32 role, address confirmation) public virtual {
        if (confirmation != msg.sender) revert AccessControlBadConfirmation();
        _revokeRole(role, msg.sender);
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    /// @dev Reverts if `msg.sender` does not hold `role`.
    function _checkRole(bytes32 role) internal view virtual {
        if (!hasRole(role, msg.sender)) {
            revert AccessControlUnauthorizedAccount(msg.sender, role);
        }
    }

    /// @dev Unconditionally attempts to grant `role` to `account`,
    ///      emitting `RoleGranted` only if it was not already held.
    ///      Internal and unguarded so constructors (and admin functions
    ///      above) can (re)use it without re-deriving the admin check.
    function _grantRole(bytes32 role, address account) internal virtual returns (bool granted) {
        if (!hasRole(role, account)) {
            _roles[role].members[account] = true;
            emit RoleGranted(role, account, msg.sender);
            return true;
        }
        return false;
    }

    /// @dev Unconditionally attempts to revoke `role` from `account`,
    ///      emitting `RoleRevoked` only if it was actually held.
    function _revokeRole(bytes32 role, address account) internal virtual returns (bool revoked) {
        if (hasRole(role, account)) {
            _roles[role].members[account] = false;
            emit RoleRevoked(role, account, msg.sender);
            return true;
        }
        return false;
    }

    /// @dev Sets `adminRole` as the admin role for `role` and emits
    ///      `RoleAdminChanged`. Internal — exposing this publicly would
    ///      let any account holding `role`'s *old* admin role redirect
    ///      administration anywhere, which should be a deliberate design
    ///      decision made by the inheriting contract, not a runtime
    ///      capability of this generic base.
    function _setRoleAdmin(bytes32 role, bytes32 adminRole) internal virtual {
        bytes32 previousAdminRole = getRoleAdmin(role);
        _roles[role].adminRole = adminRole;
        emit RoleAdminChanged(role, previousAdminRole, adminRole);
    }
}
