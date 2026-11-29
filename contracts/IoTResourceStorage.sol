// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./HybridRBAC.sol";
import "./AttributeAuthority.sol";

/**
 * @title IoTResourceStorage
 * @notice Zero-trust Gated-Access Storage layer (Baradia & Jain 2026) combined with
 *         IoT telemetry metadata pointers, session audit logs, and time-bound consent delegation.
 * @dev Only pre-authorized "gatehouse" contracts (e.g., PolicyDecisionPoint) or active admins
 *      can execute state-changing storage operations, mitigating msg.sender and inter-contract
 *      bypass vulnerabilities.
 */
contract IoTResourceStorage {
    struct TelemetryRecord {
        uint256 recordId;
        string deviceId;
        string dataHash;
        string edgeUri;
        uint256 timestamp;
        address recordedBy;
    }

    struct ConsentRecord {
        address grantor;
        address grantee;
        string deviceId;
        uint256 expiresAt;
        bool active;
    }

    struct SessionAudit {
        bytes32 tokenId;
        address requester;
        string deviceId;
        uint8 action;
        bytes32 sessionKeyCommitment;
        uint256 timestamp;
    }

    HybridRBAC public immutable rbac;
    AttributeAuthority public immutable aa;

    mapping(address => bool) public authorizedContracts;
    mapping(string => TelemetryRecord[]) private s_deviceTelemetry;
    mapping(string => mapping(address => ConsentRecord)) private s_consents;
    SessionAudit[] private s_sessionAudits;
    uint256 private s_nextRecordId = 1;

    event ContractAuthorized(address indexed gatehouse, bool status);
    event TelemetryStored(uint256 indexed recordId, string deviceId, string dataHash, address indexed recordedBy);
    event ConsentGranted(string indexed deviceIdHash, string deviceId, address indexed grantor, address indexed grantee, uint256 expiresAt);
    event ConsentRevoked(string indexed deviceIdHash, string deviceId, address indexed grantor, address indexed grantee);
    event AuthorizedSessionRecorded(bytes32 indexed tokenId, address indexed requester, string deviceId, uint256 timestamp);

    error UnauthorizedGatehouse(address caller);
    error UnauthorizedOwner();
    error InvalidInput(string reason);

    modifier onlyAdmin() {
        if (!rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) {
            revert UnauthorizedGatehouse(msg.sender);
        }
        _;
    }

    modifier onlyAuthorized() {
        bool isGatehouse = authorizedContracts[msg.sender];
        bool isAdmin = rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE());
        if (!isGatehouse && !isAdmin) {
            revert UnauthorizedGatehouse(msg.sender);
        }
        _;
    }

    constructor(address rbacAddress, address aaAddress) {
        if (rbacAddress == address(0) || aaAddress == address(0)) revert InvalidInput("zero address");
        rbac = HybridRBAC(rbacAddress);
        aa = AttributeAuthority(aaAddress);
    }

    /**
     * @notice Paper 4 one-time setup: Registers trusted gatehouse contracts (e.g., PDP).
     */
    function authorizeContract(address gatehouse, bool status) external onlyAdmin {
        if (gatehouse == address(0)) revert InvalidInput("zero gatehouse");
        authorizedContracts[gatehouse] = status;
        emit ContractAuthorized(gatehouse, status);
    }

    /**
     * @notice Stores IoT sensory data hash & edge URI pointer; gated strictly to authorized contracts/admins.
     */
    function storeTelemetry(
        string calldata deviceId,
        string calldata dataHash,
        string calldata edgeUri
    ) external onlyAuthorized returns (uint256 recordId) {
        if (bytes(deviceId).length == 0 || bytes(dataHash).length == 0) {
            revert InvalidInput("empty telemetry fields");
        }
        recordId = s_nextRecordId++;
        s_deviceTelemetry[deviceId].push(
            TelemetryRecord({
                recordId: recordId,
                deviceId: deviceId,
                dataHash: dataHash,
                edgeUri: edgeUri,
                timestamp: block.timestamp,
                recordedBy: msg.sender
            })
        );
        emit TelemetryStored(recordId, deviceId, dataHash, msg.sender);
    }

    /**
     * @notice Records a verified access session key commitment from the PDP gatehouse.
     */
    function recordAuthorizedSession(
        bytes32 tokenId,
        address requester,
        string calldata deviceId,
        uint8 action,
        bytes32 sessionKeyCommitment
    ) external onlyAuthorized {
        s_sessionAudits.push(
            SessionAudit({
                tokenId: tokenId,
                requester: requester,
                deviceId: deviceId,
                action: action,
                sessionKeyCommitment: sessionKeyCommitment,
                timestamp: block.timestamp
            })
        );
        emit AuthorizedSessionRecorded(tokenId, requester, deviceId, block.timestamp);
    }

    /**
     * @notice Paper 4: Device owner / patient grants temporary delegated consent to another user.
     */
    function giveConsent(
        string calldata deviceId,
        address grantee,
        uint256 durationDays
    ) external {
        if (grantee == address(0) || durationDays == 0) revert InvalidInput("invalid consent params");
        AttributeAuthority.DeviceAttributes memory dev = aa.getDeviceAttributes(deviceId);
        if (dev.owner != msg.sender && !rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) {
            revert UnauthorizedOwner();
        }
        if (!rbac.isUserActive(msg.sender)) revert UnauthorizedOwner();

        uint256 expiresAt = block.timestamp + (durationDays * 1 days);
        s_consents[deviceId][grantee] = ConsentRecord({
            grantor: dev.owner,
            grantee: grantee,
            deviceId: deviceId,
            expiresAt: expiresAt,
            active: true
        });
        emit ConsentGranted(deviceId, deviceId, dev.owner, grantee, expiresAt);
    }

    function revokeConsent(string calldata deviceId, address grantee) external {
        AttributeAuthority.DeviceAttributes memory dev = aa.getDeviceAttributes(deviceId);
        if (dev.owner != msg.sender && !rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) {
            revert UnauthorizedOwner();
        }
        s_consents[deviceId][grantee].active = false;
        emit ConsentRevoked(deviceId, deviceId, dev.owner, grantee);
    }

    function checkConsent(string calldata deviceId, address grantee) external view returns (bool) {
        ConsentRecord memory c = s_consents[deviceId][grantee];
        return c.active && block.timestamp <= c.expiresAt;
    }

    function getDeviceTelemetry(string calldata deviceId) external view returns (TelemetryRecord[] memory) {
        return s_deviceTelemetry[deviceId];
    }

    function getSessionAudits() external view returns (SessionAudit[] memory) {
        return s_sessionAudits;
    }
}
