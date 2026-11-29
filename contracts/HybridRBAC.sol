// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title HybridRBAC
 * @notice Hybrid Role-Based Access Control combining OpenZeppelin AccessControl
 *         with a custom dynamic management layer (`isActive` flag) for real-time
 *         activation/deactivation without revoking cryptographic role assignments.
 * @dev Implements the dual-layered RBAC mechanism from Baradia & Jain (2026)
 *      and supports multi-organization IoT edge roles (Admin, DeviceOwner, EdgeNode, User, AA, Auditor).
 */
contract HybridRBAC is AccessControl {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    bytes32 public constant DEVICE_OWNER_ROLE = keccak256("DEVICE_OWNER_ROLE");
    bytes32 public constant EDGE_NODE_ROLE = keccak256("EDGE_NODE_ROLE");
    bytes32 public constant USER_ROLE = keccak256("USER_ROLE");
    bytes32 public constant AA_ROLE = keccak256("AA_ROLE");
    bytes32 public constant AUDITOR_ROLE = keccak256("AUDITOR_ROLE");

    struct UserRecord {
        bool exists;
        bool isActive;
        uint256 networkId;
        string zone;
        bytes32 primaryRole;
        uint256 createdAt;
        uint256 updatedAt;
    }

    mapping(address => UserRecord) private s_users;
    address[] private s_userList;

    event UserAdded(address indexed user, bytes32 indexed role, uint256 networkId, string zone, uint256 timestamp);
    event UserStatusChanged(address indexed user, bool isActive, uint256 timestamp);
    event RoleAssigned(address indexed user, bytes32 indexed role, uint256 timestamp);
    event RoleRemoved(address indexed user, bytes32 indexed role, uint256 timestamp);

    error UnauthorizedAdmin();
    error UserAlreadyExists(address user);
    error UserDoesNotExist(address user);
    error ZeroAddressNotAllowed();

    modifier onlyActiveAdmin() {
        if (!hasRole(ADMIN_ROLE, msg.sender) || !s_users[msg.sender].isActive) {
            revert UnauthorizedAdmin();
        }
        _;
    }

    constructor(address initialAdmin, uint256 defaultNetworkId, string memory defaultZone) {
        if (initialAdmin == address(0)) revert ZeroAddressNotAllowed();

        _grantRole(DEFAULT_ADMIN_ROLE, initialAdmin);
        _grantRole(ADMIN_ROLE, initialAdmin);

        s_users[initialAdmin] = UserRecord({
            exists: true,
            isActive: true,
            networkId: defaultNetworkId,
            zone: defaultZone,
            primaryRole: ADMIN_ROLE,
            createdAt: block.timestamp,
            updatedAt: block.timestamp
        });
        s_userList.push(initialAdmin);

        emit UserAdded(initialAdmin, ADMIN_ROLE, defaultNetworkId, defaultZone, block.timestamp);
    }

    /**
     * @notice Registers a user/node in the active roster and grants their initial cryptographic role.
     */
    function addUser(
        address user,
        bytes32 role,
        uint256 networkId,
        string calldata zone
    ) external onlyActiveAdmin {
        if (user == address(0)) revert ZeroAddressNotAllowed();
        if (s_users[user].exists) revert UserAlreadyExists(user);

        _grantRole(role, user);
        s_users[user] = UserRecord({
            exists: true,
            isActive: true,
            networkId: networkId,
            zone: zone,
            primaryRole: role,
            createdAt: block.timestamp,
            updatedAt: block.timestamp
        });
        s_userList.push(user);

        emit UserAdded(user, role, networkId, zone, block.timestamp);
    }

    /**
     * @notice Dynamically activates or suspends a user in real-time without revoking role credentials.
     */
    function setUserActive(address user, bool active) external onlyActiveAdmin {
        if (!s_users[user].exists) revert UserDoesNotExist(user);
        s_users[user].isActive = active;
        s_users[user].updatedAt = block.timestamp;
        emit UserStatusChanged(user, active, block.timestamp);
    }

    /**
     * @notice Grants an additional OpenZeppelin role to an existing registered entity.
     */
    function grantUserRole(address user, bytes32 role) external onlyActiveAdmin {
        if (!s_users[user].exists) revert UserDoesNotExist(user);
        _grantRole(role, user);
        emit RoleAssigned(user, role, block.timestamp);
    }

    /**
     * @notice Permanently revokes a cryptographic role from an entity.
     */
    function revokeUserRole(address user, bytes32 role) external onlyActiveAdmin {
        if (!s_users[user].exists) revert UserDoesNotExist(user);
        _revokeRole(role, user);
        emit RoleRemoved(user, role, block.timestamp);
    }

    /**
     * @notice Enforces the hybrid model: user must hold the cryptographic role AND be active.
     */
    function checkUserRole(address user, bytes32 role) external view returns (bool) {
        return hasRole(role, user) && s_users[user].exists && s_users[user].isActive;
    }

    function isUserActive(address user) external view returns (bool) {
        return s_users[user].exists && s_users[user].isActive;
    }

    function getUserRecord(address user) external view returns (UserRecord memory) {
        if (!s_users[user].exists) revert UserDoesNotExist(user);
        return s_users[user];
    }

    function getUserCount() external view returns (uint256) {
        return s_userList.length;
    }

    function getUserAt(uint256 index) external view returns (address) {
        return s_userList[index];
    }
}
