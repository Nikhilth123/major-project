// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./HybridRBAC.sol";
import "./AttributeAuthority.sol";

/**
 * @title PolicyAdministration
 * @notice PAP (Policy Administration Point) managing both:
 *         1. Structured BB-ABAC / BloAC access control policies (Wang et al. 2022, Roy & Ghosh 2024)
 *         2. Privacy-preserving Hidden Encrypted Policies [P]_pkSigma (Wu et al. 2023)
 *            plus DT-PKC coalition public parameters (N, N^2, g, h_Sigma, assistant group h_i).
 */
contract PolicyAdministration {
    struct ABACPolicy {
        bytes32 policyId;
        string deviceId;
        address owner;
        uint256 minTrust;
        uint8 allowedActionMask; // bit 0: Read (1), bit 1: Write (2), bit 2: Execute (4)
        bool permit;             // true = Permit rule, false = Explicit Deny rule
        bool active;
        string envCondition;     // e.g., "inTime", "emergency", "standard"
        uint256 createdAt;
    }

    // Paper 1: Each clause encrypts [H(value) + 1]_pkSigma
    struct HiddenClause {
        string attrName;
        bytes t1;
        bytes t2;
        uint8 groupIndex; // Clauses with same groupIndex are OR-ed; groups are AND-ed (or vice versa)
    }

    enum CombineMode {
        ALL_AND,
        ALL_OR,
        CNF_AND_OF_ORS
    }

    struct HiddenPolicy {
        bytes32 policyId;
        string resourceId;
        string deviceId;
        address owner;
        string metadata;
        string dataAddress;
        CombineMode combineMode;
        bool active;
        uint256 createdAt;
    }

    struct DTPKCSystemParams {
        bytes N;
        bytes N2;
        bytes g;
        bytes hSum;
        uint256 bitLength;
        bool initialized;
    }

    HybridRBAC public immutable rbac;
    AttributeAuthority public immutable aa;

    DTPKCSystemParams private s_dtpkcParams;
    bytes[] private s_assistantPublicKeys; // h_i for i = 1..M assistant groups

    mapping(bytes32 => ABACPolicy) private s_abacPolicies;
    mapping(string => bytes32[]) private s_devicePolicyIds;
    bytes32[] private s_allABACPolicyIds;

    mapping(bytes32 => HiddenPolicy) private s_hiddenPolicies;
    mapping(bytes32 => HiddenClause[]) private s_hiddenClauses;
    bytes32[] private s_allHiddenPolicyIds;

    uint256 private s_nonce;

    event DTPKCParamsConfigured(uint256 bitLength, uint256 numAssistantGroups);
    event ABACPolicyAdded(bytes32 indexed policyId, string deviceId, address indexed owner, bool permit);
    event ABACPolicyStatusChanged(bytes32 indexed policyId, bool active);
    event HiddenPolicyUploaded(bytes32 indexed policyId, string resourceId, string deviceId, address indexed owner, uint256 clauseCount);
    event HiddenPolicyStatusChanged(bytes32 indexed policyId, bool active);

    error Unauthorized();
    error PolicyAlreadyExists(bytes32 policyId);
    error PolicyNotFound(bytes32 policyId);
    error InvalidInput(string reason);

    modifier onlyOwnerOrAdmin() {
        bool isAdmin = rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE());
        bool isOwner = rbac.checkUserRole(msg.sender, rbac.DEVICE_OWNER_ROLE());
        if (!isAdmin && !isOwner) revert Unauthorized();
        _;
    }

    modifier onlyAdmin() {
        if (!rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) revert Unauthorized();
        _;
    }

    constructor(address rbacAddress, address aaAddress) {
        if (rbacAddress == address(0) || aaAddress == address(0)) revert InvalidInput("zero address");
        rbac = HybridRBAC(rbacAddress);
        aa = AttributeAuthority(aaAddress);
    }

    /**
     * @notice Configures Paper 1 DT-PKC joint public key pk_Sigma = (N, g, h_Sigma) and assistant group keys h_i.
     */
    function setDTPKCSystemParams(
        bytes calldata N,
        bytes calldata N2,
        bytes calldata g,
        bytes calldata hSum,
        uint256 bitLength,
        bytes[] calldata assistantGroupKeys
    ) external onlyAdmin {
        if (N.length == 0 || N2.length == 0 || g.length == 0 || assistantGroupKeys.length == 0) {
            revert InvalidInput("empty DTPKC params");
        }
        s_dtpkcParams = DTPKCSystemParams({
            N: N,
            N2: N2,
            g: g,
            hSum: hSum,
            bitLength: bitLength,
            initialized: true
        });
        delete s_assistantPublicKeys;
        for (uint256 i = 0; i < assistantGroupKeys.length; i++) {
            s_assistantPublicKeys.push(assistantGroupKeys[i]);
        }
        emit DTPKCParamsConfigured(bitLength, assistantGroupKeys.length);
    }

    /**
     * @notice Paper 3 (Algorithm 1: AddPolicy): Adds a structured ABAC policy for an IoT device.
     */
    function addABACPolicy(
        string calldata deviceId,
        uint256 minTrust,
        uint8 allowedActionMask,
        bool permit,
        string calldata envCondition
    ) external onlyOwnerOrAdmin returns (bytes32 policyId) {
        AttributeAuthority.DeviceAttributes memory dev = aa.getDeviceAttributes(deviceId);
        if (!rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE()) && dev.owner != msg.sender) {
            revert Unauthorized();
        }

        s_nonce++;
        policyId = keccak256(abi.encodePacked(msg.sender, deviceId, minTrust, allowedActionMask, permit, block.timestamp, s_nonce));
        if (s_abacPolicies[policyId].createdAt != 0) revert PolicyAlreadyExists(policyId);

        s_abacPolicies[policyId] = ABACPolicy({
            policyId: policyId,
            deviceId: deviceId,
            owner: msg.sender,
            minTrust: minTrust,
            allowedActionMask: allowedActionMask,
            permit: permit,
            active: true,
            envCondition: envCondition,
            createdAt: block.timestamp
        });

        s_devicePolicyIds[deviceId].push(policyId);
        s_allABACPolicyIds.push(policyId);

        emit ABACPolicyAdded(policyId, deviceId, msg.sender, permit);
    }

    function setABACPolicyActive(bytes32 policyId, bool active) external onlyOwnerOrAdmin {
        ABACPolicy storage p = s_abacPolicies[policyId];
        if (p.createdAt == 0) revert PolicyNotFound(policyId);
        if (p.owner != msg.sender && !rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) {
            revert Unauthorized();
        }
        p.active = active;
        emit ABACPolicyStatusChanged(policyId, active);
    }

    /**
     * @notice Paper 1 (Algorithm 1: data_upload): Uploads an encrypted access policy [P]_pkSigma
     *         where each attribute value is blinded as [H(value) + 1]_pkSigma.
     */
    function uploadHiddenPolicy(
        string calldata resourceId,
        string calldata deviceId,
        string calldata metadata,
        string calldata dataAddress,
        CombineMode combineMode,
        string[] calldata attrNames,
        bytes[] calldata t1s,
        bytes[] calldata t2s,
        uint8[] calldata groupIndices
    ) external onlyOwnerOrAdmin returns (bytes32 policyId) {
        if (
            bytes(resourceId).length == 0 ||
            attrNames.length == 0 ||
            attrNames.length != t1s.length ||
            t1s.length != t2s.length ||
            t2s.length != groupIndices.length
        ) {
            revert InvalidInput("invalid hidden policy clauses");
        }

        s_nonce++;
        policyId = keccak256(abi.encodePacked(msg.sender, resourceId, deviceId, block.timestamp, s_nonce));

        s_hiddenPolicies[policyId] = HiddenPolicy({
            policyId: policyId,
            resourceId: resourceId,
            deviceId: deviceId,
            owner: msg.sender,
            metadata: metadata,
            dataAddress: dataAddress,
            combineMode: combineMode,
            active: true,
            createdAt: block.timestamp
        });

        for (uint256 i = 0; i < attrNames.length; i++) {
            s_hiddenClauses[policyId].push(
                HiddenClause({
                    attrName: attrNames[i],
                    t1: t1s[i],
                    t2: t2s[i],
                    groupIndex: groupIndices[i]
                })
            );
        }

        s_allHiddenPolicyIds.push(policyId);
        emit HiddenPolicyUploaded(policyId, resourceId, deviceId, msg.sender, attrNames.length);
    }

    function setHiddenPolicyActive(bytes32 policyId, bool active) external onlyOwnerOrAdmin {
        HiddenPolicy storage hp = s_hiddenPolicies[policyId];
        if (hp.createdAt == 0) revert PolicyNotFound(policyId);
        if (hp.owner != msg.sender && !rbac.checkUserRole(msg.sender, rbac.ADMIN_ROLE())) {
            revert Unauthorized();
        }
        hp.active = active;
        emit HiddenPolicyStatusChanged(policyId, active);
    }

    function getDTPKCSystemParams() external view returns (DTPKCSystemParams memory, bytes[] memory) {
        return (s_dtpkcParams, s_assistantPublicKeys);
    }

    function getABACPolicy(bytes32 policyId) external view returns (ABACPolicy memory) {
        if (s_abacPolicies[policyId].createdAt == 0) revert PolicyNotFound(policyId);
        return s_abacPolicies[policyId];
    }

    function getPoliciesForDevice(string calldata deviceId) external view returns (ABACPolicy[] memory) {
        bytes32[] memory ids = s_devicePolicyIds[deviceId];
        ABACPolicy[] memory list = new ABACPolicy[](ids.length);
        for (uint256 i = 0; i < ids.length; i++) {
            list[i] = s_abacPolicies[ids[i]];
        }
        return list;
    }

    function getHiddenPolicy(bytes32 policyId) external view returns (HiddenPolicy memory) {
        if (s_hiddenPolicies[policyId].createdAt == 0) revert PolicyNotFound(policyId);
        return s_hiddenPolicies[policyId];
    }

    function getHiddenClauses(bytes32 policyId) external view returns (HiddenClause[] memory) {
        if (s_hiddenPolicies[policyId].createdAt == 0) revert PolicyNotFound(policyId);
        return s_hiddenClauses[policyId];
    }

    function getAllABACPolicyIds() external view returns (bytes32[] memory) {
        return s_allABACPolicyIds;
    }

    function getAllHiddenPolicyIds() external view returns (bytes32[] memory) {
        return s_allHiddenPolicyIds;
    }
}
