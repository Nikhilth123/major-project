// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import "./HybridRBAC.sol";

/**
 * @title AttributeAuthority
 * @notice Manages IoT User & Device ABAC attributes (BloAC 7-attribute model),
 *         on-chain hash + AA signature anchoring (BB-ABAC),
 *         DT-PKC encrypted attribute certificates [S]_pkSigma (Wu et al.),
 *         and linear Trust Level updates with DDoS auto-blocking.
 */
contract AttributeAuthority {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    enum UserLevel {
        Guest,   // 0: read only
        Regular, // 1: read, write
        Admin    // 2: read, write, execute
    }

    enum SensitivityLevel {
        Public,       // 0 (P)
        Restricted,   // 1 (R)
        Classified,   // 2 (Cl)
        Confidential  // 3 (C)
    }

    enum DeviceType {
        Sensor,   // 0: supports read
        Actuator, // 1: supports write, execute
        Both      // 2: supports read, write, execute
    }

    struct UserAttributes {
        string userId;
        address account;
        uint256 networkId;
        UserLevel userLevel;
        SensitivityLevel accessSensitivity;
        string zone;
        uint256 validity; // Unix timestamp expiry for Guest (0 = no expiry for Admin/Regular)
        uint256 trustLevel; // Initial 100, +5 valid, -10 invalid, blocked at 0
        bool blacklisted;
        bool exists;
    }

    struct DeviceAttributes {
        string deviceId;
        address deviceAddress;
        address owner;
        uint256 networkId;
        DeviceType deviceType;
        SensitivityLevel sensitivity;
        string zone;
        uint8 accessStartHour; // 0..23 UTC/local logical hour
        uint8 accessEndHour;   // 0..23 (supports wrap-around e.g. 22..6)
        uint256 trustLevel;    // Initial 100
        string supportedResource;
        bool blacklisted;
        bool exists;
    }

    // Paper 3 (BB-ABAC): On-chain hash pointer + AA signature anchor
    struct AttributeAnchor {
        bytes32 attrHash;
        bytes aaSignature;
        address aaSigner;
        uint256 timestamp;
    }

    // Paper 1 (Wu et al.): Encrypted attribute [H(value)]_pkSigma stored in certificate
    struct EncryptedAttribute {
        string attrName;
        bytes t1;
        bytes t2;
    }

    HybridRBAC public immutable rbac;
    address public pdpContract;

    mapping(address => UserAttributes) private s_users;
    mapping(string => address) private s_userIdToAddr;
    address[] private s_userAddresses;

    mapping(string => DeviceAttributes) private s_devices;
    mapping(address => string) private s_deviceAddrToId;
    string[] private s_deviceIds;

    mapping(address => AttributeAnchor) private s_anchors;
    mapping(address => EncryptedAttribute[]) private s_encryptedAttrs;

    uint256 public constant MAX_TRUST = 100;
    uint256 public constant TRUST_REWARD = 5;
    uint256 public constant TRUST_PENALTY = 10;

    event UserAttributesRegistered(address indexed account, string userId, uint256 networkId, UserLevel level, string zone);
    event UserAttributesUpdated(address indexed account, string userId, uint256 trustLevel, bool blacklisted);
    event DeviceRegistered(string indexed deviceIdHash, string deviceId, address indexed deviceAddress, uint256 networkId, DeviceType deviceType);
    event DeviceUpdated(string indexed deviceIdHash, string deviceId, uint256 trustLevel, bool blacklisted);
    event AttributeAnchored(address indexed entity, bytes32 attrHash, address indexed aaSigner, uint256 timestamp);
    event EncryptedAttributesStored(address indexed entity, uint256 count);
    event TrustUpdated(address indexed entity, bool isUser, uint256 newTrust, bool blacklisted);
    event PDPAuthorized(address indexed pdpContract);

    error Unauthorized();
    error InvalidInput(string reason);
    error EntityNotFound(string identifier);
    error EntityAlreadyExists(string identifier);

    modifier onlyAdminOrAA() {
        bool isAdmin = rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE());
        bool isAA = rbac.checkUserRole(msg.sender, rbac.AA_ROLE());
        if (!isAdmin && !isAA) revert Unauthorized();
        _;
    }

    modifier onlyAdmin() {
        if (!rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) revert Unauthorized();
        _;
    }

    modifier onlyTrustUpdater() {
        if (msg.sender != pdpContract && !rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) {
            revert Unauthorized();
        }
        _;
    }

    constructor(address rbacAddress) {
        if (rbacAddress == address(0)) revert InvalidInput("zero rbac");
        rbac = HybridRBAC(rbacAddress);
    }

    function setPDPContract(address _pdpContract) external onlyAdmin {
        if (_pdpContract == address(0)) revert InvalidInput("zero pdp");
        pdpContract = _pdpContract;
        emit PDPAuthorized(_pdpContract);
    }

    /**
     * @notice Registers a user's 7 BloAC attributes + optional off-chain AA hash anchor.
     */
    function registerUserAttributes(
        string calldata userId,
        address account,
        uint256 networkId,
        UserLevel userLevel,
        SensitivityLevel accessSensitivity,
        string calldata zone,
        uint256 validity,
        bytes32 attrHash,
        bytes calldata aaSignature
    ) external onlyAdminOrAA {
        if (account == address(0) || bytes(userId).length == 0) revert InvalidInput("invalid user");
        if (s_users[account].exists) revert EntityAlreadyExists(userId);
        if (s_userIdToAddr[userId] != address(0)) revert EntityAlreadyExists(userId);

        s_users[account] = UserAttributes({
            userId: userId,
            account: account,
            networkId: networkId,
            userLevel: userLevel,
            accessSensitivity: accessSensitivity,
            zone: zone,
            validity: validity,
            trustLevel: MAX_TRUST,
            blacklisted: false,
            exists: true
        });
        s_userIdToAddr[userId] = account;
        s_userAddresses.push(account);

        if (attrHash != bytes32(0)) {
            _anchorAttribute(account, attrHash, aaSignature);
        }

        emit UserAttributesRegistered(account, userId, networkId, userLevel, zone);
    }

    function updateUserAttributes(
        address account,
        uint256 networkId,
        UserLevel userLevel,
        SensitivityLevel accessSensitivity,
        string calldata zone,
        uint256 validity,
        bytes32 attrHash,
        bytes calldata aaSignature
    ) external onlyAdminOrAA {
        if (!s_users[account].exists) revert EntityNotFound("user");
        UserAttributes storage u = s_users[account];
        u.networkId = networkId;
        u.userLevel = userLevel;
        u.accessSensitivity = accessSensitivity;
        u.zone = zone;
        u.validity = validity;

        if (attrHash != bytes32(0)) {
            _anchorAttribute(account, attrHash, aaSignature);
        }

        emit UserAttributesUpdated(account, u.userId, u.trustLevel, u.blacklisted);
    }

    /**
     * @notice Registers an IoT device's 7 BloAC attributes + optional off-chain AA hash anchor.
     */
    function registerDeviceAttributes(
        string calldata deviceId,
        address deviceAddress,
        address owner,
        uint256 networkId,
        DeviceType deviceType,
        SensitivityLevel sensitivity,
        string calldata zone,
        uint8 accessStartHour,
        uint8 accessEndHour,
        string calldata supportedResource,
        bytes32 attrHash,
        bytes calldata aaSignature
    ) external onlyAdminOrAA {
        if (bytes(deviceId).length == 0 || deviceAddress == address(0) || owner == address(0)) {
            revert InvalidInput("invalid device");
        }
        if (accessStartHour > 23 || accessEndHour > 23) revert InvalidInput("hour out of range");
        if (s_devices[deviceId].exists) revert EntityAlreadyExists(deviceId);

        s_devices[deviceId] = DeviceAttributes({
            deviceId: deviceId,
            deviceAddress: deviceAddress,
            owner: owner,
            networkId: networkId,
            deviceType: deviceType,
            sensitivity: sensitivity,
            zone: zone,
            accessStartHour: accessStartHour,
            accessEndHour: accessEndHour,
            trustLevel: MAX_TRUST,
            supportedResource: supportedResource,
            blacklisted: false,
            exists: true
        });
        s_deviceAddrToId[deviceAddress] = deviceId;
        s_deviceIds.push(deviceId);

        if (attrHash != bytes32(0)) {
            _anchorAttribute(deviceAddress, attrHash, aaSignature);
        }

        emit DeviceRegistered(deviceId, deviceId, deviceAddress, networkId, deviceType);
    }

    function updateDeviceAttributes(
        string calldata deviceId,
        uint256 networkId,
        DeviceType deviceType,
        SensitivityLevel sensitivity,
        string calldata zone,
        uint8 accessStartHour,
        uint8 accessEndHour,
        string calldata supportedResource
    ) external onlyAdminOrAA {
        if (!s_devices[deviceId].exists) revert EntityNotFound(deviceId);
        if (accessStartHour > 23 || accessEndHour > 23) revert InvalidInput("hour out of range");

        DeviceAttributes storage d = s_devices[deviceId];
        d.networkId = networkId;
        d.deviceType = deviceType;
        d.sensitivity = sensitivity;
        d.zone = zone;
        d.accessStartHour = accessStartHour;
        d.accessEndHour = accessEndHour;
        d.supportedResource = supportedResource;

        emit DeviceUpdated(deviceId, deviceId, d.trustLevel, d.blacklisted);
    }

    /**
     * @notice Paper 1: Stores DT-PKC encrypted attribute certificate [S]_pkSigma for an entity.
     */
    function setEncryptedAttributes(
        address entity,
        string[] calldata attrNames,
        bytes[] calldata t1s,
        bytes[] calldata t2s
    ) external onlyAdminOrAA {
        if (attrNames.length != t1s.length || t1s.length != t2s.length) {
            revert InvalidInput("length mismatch");
        }
        delete s_encryptedAttrs[entity];
        for (uint256 i = 0; i < attrNames.length; i++) {
            s_encryptedAttrs[entity].push(
                EncryptedAttribute({attrName: attrNames[i], t1: t1s[i], t2: t2s[i]})
            );
        }
        emit EncryptedAttributesStored(entity, attrNames.length);
    }

    function _anchorAttribute(address entity, bytes32 attrHash, bytes calldata aaSignature) internal {
        if (aaSignature.length > 0) {
            address recovered = attrHash.toEthSignedMessageHash().recover(aaSignature);
            if (recovered != msg.sender && !rbac.checkUserRole(recovered, rbac.AA_ROLE())) {
                revert InvalidInput("invalid AA signature");
            }
            s_anchors[entity] = AttributeAnchor({
                attrHash: attrHash,
                aaSignature: aaSignature,
                aaSigner: recovered,
                timestamp: block.timestamp
            });
            emit AttributeAnchored(entity, attrHash, recovered, block.timestamp);
        } else {
            s_anchors[entity] = AttributeAnchor({
                attrHash: attrHash,
                aaSignature: aaSignature,
                aaSigner: msg.sender,
                timestamp: block.timestamp
            });
            emit AttributeAnchored(entity, attrHash, msg.sender, block.timestamp);
        }
    }

    /**
     * @notice Paper 3 (Algorithm 3): Verifies off-chain attribute hash & AA signature against on-chain anchor.
     */
    function verifyAttributeAnchor(
        address entity,
        bytes32 offchainHash,
        bytes calldata aaSignature
    ) external view returns (bool) {
        AttributeAnchor memory anchor = s_anchors[entity];
        if (anchor.timestamp == 0 || anchor.attrHash != offchainHash) return false;
        if (aaSignature.length == 0) return true;
        address recovered = offchainHash.toEthSignedMessageHash().recover(aaSignature);
        return recovered == anchor.aaSigner;
    }

    /**
     * @notice Paper 2 linear trust update (+5 valid, -10 failed, auto-blacklist at 0).
     */
    function updateTrust(address entity, bool isUser, bool success) external onlyTrustUpdater returns (uint256 newTrust, bool isBlacklisted) {
        if (isUser) {
            UserAttributes storage u = s_users[entity];
            if (!u.exists) revert EntityNotFound("user");
            if (success) {
                u.trustLevel = u.trustLevel + TRUST_REWARD > MAX_TRUST ? MAX_TRUST : u.trustLevel + TRUST_REWARD;
            } else {
                u.trustLevel = u.trustLevel > TRUST_PENALTY ? u.trustLevel - TRUST_PENALTY : 0;
                if (u.trustLevel == 0) u.blacklisted = true;
            }
            emit TrustUpdated(entity, true, u.trustLevel, u.blacklisted);
            return (u.trustLevel, u.blacklisted);
        } else {
            string memory devId = s_deviceAddrToId[entity];
            DeviceAttributes storage d = s_devices[devId];
            if (!d.exists) revert EntityNotFound("device");
            if (success) {
                d.trustLevel = d.trustLevel + TRUST_REWARD > MAX_TRUST ? MAX_TRUST : d.trustLevel + TRUST_REWARD;
            } else {
                d.trustLevel = d.trustLevel > TRUST_PENALTY ? d.trustLevel - TRUST_PENALTY : 0;
                if (d.trustLevel == 0) d.blacklisted = true;
            }
            emit TrustUpdated(entity, false, d.trustLevel, d.blacklisted);
            return (d.trustLevel, d.blacklisted);
        }
    }

    function setEntityBlacklist(address entity, bool isUser, bool status) external onlyAdmin {
        if (isUser) {
            if (!s_users[entity].exists) revert EntityNotFound("user");
            s_users[entity].blacklisted = status;
            if (!status && s_users[entity].trustLevel == 0) {
                s_users[entity].trustLevel = 50; // Admin rehabilitation
            }
        } else {
            string memory devId = s_deviceAddrToId[entity];
            if (!s_devices[devId].exists) revert EntityNotFound("device");
            s_devices[devId].blacklisted = status;
            if (!status && s_devices[devId].trustLevel == 0) {
                s_devices[devId].trustLevel = 50;
            }
        }
    }

    function getUserAttributes(address account) external view returns (UserAttributes memory) {
        if (!s_users[account].exists) revert EntityNotFound("user");
        return s_users[account];
    }

    function getDeviceAttributes(string calldata deviceId) external view returns (DeviceAttributes memory) {
        if (!s_devices[deviceId].exists) revert EntityNotFound(deviceId);
        return s_devices[deviceId];
    }

    function getDeviceIdByAddress(address deviceAddr) external view returns (string memory) {
        return s_deviceAddrToId[deviceAddr];
    }

    function getAttributeAnchor(address entity) external view returns (AttributeAnchor memory) {
        return s_anchors[entity];
    }

    function getEncryptedAttributes(address entity) external view returns (EncryptedAttribute[] memory) {
        return s_encryptedAttrs[entity];
    }

    function getUserAddresses() external view returns (address[] memory) {
        return s_userAddresses;
    }

    function getDeviceIds() external view returns (string[] memory) {
        return s_deviceIds;
    }
}
