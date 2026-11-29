// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./HybridRBAC.sol";
import "./AttributeAuthority.sol";
import "./PolicyAdministration.sol";
import "./IoTResourceStorage.sol";
import "./BigIntModMath.sol";

/**
 * @title PolicyDecisionPoint
 * @notice Unified PDP / Access Control Contract (ACC) synthesizing:
 *         - BloAC User-to-Device (Alg 1) & Device-to-Device (Alg 2) ABAC + linear Trust (Roy & Ghosh 2024)
 *         - BB-ABAC AA hash verification, blacklisting & capability Access Tokens (Wang et al. 2022)
 *         - Hidden Policy homomorphic subtraction & on-chain ZKP verification (Wu et al. 2023)
 *         - Hybrid RBAC isActive enforcement & Gated-Access session logging (Baradia & Jain 2026)
 */
contract PolicyDecisionPoint {
    enum ActionType {
        Read,    // 0
        Write,   // 1
        Execute  // 2
    }

    struct AccessToken {
        bytes32 tokenId;
        address requester;
        string deviceId;
        ActionType action;
        uint256 issuedAt;
        uint256 expiresAt;
        uint256 remainingUses;
        bool valid;
    }

    struct AuditEntry {
        uint256 id;
        address requester;
        bool isDeviceRequester;
        string deviceId;
        ActionType action;
        bool permitted;
        string reason;
        bytes32 tokenId;
        uint256 timestamp;
    }

    struct HiddenAccessRequest {
        bytes32 requestId;
        bytes32 policyId;
        address requester;
        ActionType action;
        bytes[] deltaT1;
        bytes[] deltaT2;
        bool decided;
        bool authorized;
        bytes32 tokenId;
        uint256 createdAt;
    }

    struct ZKPProofBatch {
        bytes[][] wtPerClausePerGroup;
        bytes32[][] challenges;
        bytes[][] r2s;
        uint256[] ptResults;
    }

    HybridRBAC public immutable rbac;
    AttributeAuthority public immutable aa;
    PolicyAdministration public immutable pap;
    IoTResourceStorage public immutable storageContract;

    uint256 public constant DEFAULT_TOKEN_TTL = 1 hours;
    uint256 public constant DEFAULT_TOKEN_FREQ = 10;

    mapping(bytes32 => AccessToken) private s_tokens;
    mapping(bytes32 => HiddenAccessRequest) private s_hiddenRequests;
    bytes32[] private s_hiddenRequestIds;
    AuditEntry[] private s_auditLog;

    uint256 private s_nonce;

    event AccessEvaluated(
        uint256 indexed auditId,
        address indexed requester,
        bool isDeviceRequester,
        string deviceId,
        ActionType action,
        bool permitted,
        string reason,
        bytes32 tokenId
    );
    event TokenConsumed(bytes32 indexed tokenId, address indexed requester, uint256 remainingUses);
    event HiddenAccessRequested(
        bytes32 indexed requestId,
        bytes32 indexed policyId,
        address indexed requester,
        uint256 clauseCount
    );
    event HiddenAccessDecided(
        bytes32 indexed requestId,
        bytes32 indexed policyId,
        address indexed requester,
        bool authorized,
        bytes32 tokenId
    );

    error InvalidInput(string reason);
    error RequestNotFound(bytes32 requestId);
    error RequestAlreadyDecided(bytes32 requestId);
    error InvalidZKP(uint256 clauseIndex, uint256 groupIndex);
    error InvalidPlaintextClaim(uint256 clauseIndex);
    error MissingEncryptedAttribute(string attrName);
    error TokenInvalid(bytes32 tokenId);

    constructor(
        address rbacAddress,
        address aaAddress,
        address papAddress,
        address storageAddress
    ) {
        if (
            rbacAddress == address(0) ||
            aaAddress == address(0) ||
            papAddress == address(0) ||
            storageAddress == address(0)
        ) {
            revert InvalidInput("zero address");
        }
        rbac = HybridRBAC(rbacAddress);
        aa = AttributeAuthority(aaAddress);
        pap = PolicyAdministration(papAddress);
        storageContract = IoTResourceStorage(storageAddress);
    }

    // =========================================================================
    // 1. BloAC + BB-ABAC + Hybrid RBAC Access Evaluation (Papers 2, 3, 4)
    // =========================================================================

    /**
     * @notice Evaluates a User-to-Device or Device-to-Device access request,
     *         updates Trust Level, issues an Access Token on Permit, and logs audit trail.
     * @param requester Address of requesting user or IoT device
     * @param isDeviceRequester true for Device-to-Device (Alg 2), false for User-to-Device (Alg 1)
     * @param deviceId Target IoT device identifier
     * @param action Read, Write, or Execute
     * @param requestedResource Name of resource requested on target device
     * @param logicalTime Unix timestamp (pass 0 to use block.timestamp)
     * @param logicalHour Hour of day 0..23 (pass 255 to derive from logicalTime)
     * @param offchainAttrHash Optional BB-ABAC hash anchor check (pass bytes32(0) to skip)
     * @param aaSignature Optional AA signature corresponding to offchainAttrHash
     * @param sessionKeyCommitment Commitment hash of edge ChaCha20 session key (or bytes32(0))
     */
    function evaluateAccessRequest(
        address requester,
        bool isDeviceRequester,
        string calldata deviceId,
        ActionType action,
        string calldata requestedResource,
        uint256 logicalTime,
        uint8 logicalHour,
        bytes32 offchainAttrHash,
        bytes calldata aaSignature,
        bytes32 sessionKeyCommitment
    ) external returns (bool permitted, string memory reason, bytes32 tokenId) {
        uint256 ts = logicalTime == 0 ? block.timestamp : logicalTime;
        uint8 hourOfDay = logicalHour <= 23 ? logicalHour : uint8((ts / 3600) % 24);

        AttributeAuthority.DeviceAttributes memory dev = aa.getDeviceAttributes(deviceId);

        if (dev.blacklisted) {
            return _finalizeDecision(requester, isDeviceRequester, deviceId, action, false, "Target device blacklisted", sessionKeyCommitment, false);
        }

        // Verify device capability & resource match
        if (!_isDeviceCapable(dev.deviceType, action, dev.supportedResource, requestedResource)) {
            return _finalizeDecision(requester, isDeviceRequester, deviceId, action, false, "Device incapable of action/resource", sessionKeyCommitment, true);
        }

        // Optional BB-ABAC off-chain hash & AA signature verification
        if (offchainAttrHash != bytes32(0)) {
            if (!aa.verifyAttributeAnchor(requester, offchainAttrHash, aaSignature)) {
                return _finalizeDecision(requester, isDeviceRequester, deviceId, action, false, "AA attribute anchor mismatch", sessionKeyCommitment, true);
            }
        }

        // Evaluate policy rules from PAP (BB-ABAC minTrust / explicit deny / action mask)
        (bool papOk, string memory papReason) = _checkPAPPolicies(deviceId, requester, isDeviceRequester, action);
        if (!papOk) {
            return _finalizeDecision(requester, isDeviceRequester, deviceId, action, false, papReason, sessionKeyCommitment, true);
        }

        if (!isDeviceRequester) {
            // Hybrid RBAC check: active status required
            if (!rbac.isUserActive(requester)) {
                return _finalizeDecision(requester, false, deviceId, action, false, "User deactivated in HybridRBAC", sessionKeyCommitment, true);
            }
            (permitted, reason) = _evaluateUserToDevice(requester, dev, action, ts, hourOfDay);
        } else {
            (permitted, reason) = _evaluateDeviceToDevice(requester, dev, hourOfDay);
        }

        // Check delegated consent fallback from IoTResourceStorage (Paper 4)
        if (!permitted && !isDeviceRequester && storageContract.checkConsent(deviceId, requester)) {
            AttributeAuthority.UserAttributes memory u = aa.getUserAttributes(requester);
            if (!u.blacklisted) {
                permitted = true;
                reason = "Allowed via Owner Delegated Consent";
            }
        }

        return _finalizeDecision(requester, isDeviceRequester, deviceId, action, permitted, reason, sessionKeyCommitment, true);
    }

    function _evaluateUserToDevice(
        address requester,
        AttributeAuthority.DeviceAttributes memory dev,
        ActionType action,
        uint256 ts,
        uint8 hourOfDay
    ) internal view returns (bool, string memory) {
        AttributeAuthority.UserAttributes memory u = aa.getUserAttributes(requester);

        if (u.blacklisted || u.trustLevel == 0) {
            return (false, "Requester blacklisted (Trust=0)");
        }

        if (!_isUserLevelPermittedForAction(u.userLevel, action)) {
            return (false, "Action not permitted for UserLevel");
        }

        // Algorithm 1 (BloAC): Admin branch
        if (u.userLevel == AttributeAuthority.UserLevel.Admin) {
            if (u.networkId == dev.networkId) {
                return (true, "Allowed: Same-network Admin");
            }
            if (
                _inUsualAccessTime(hourOfDay, dev.accessStartHour, dev.accessEndHour) &&
                uint8(u.accessSensitivity) >= uint8(dev.sensitivity) &&
                u.trustLevel >= dev.trustLevel
            ) {
                return (true, "Allowed: Cross-network Admin in time & clearance");
            }
            return (false, "Denied: Cross-network Admin failed time/clearance/trust");
        }

        // Algorithm 1 (BloAC): Regular & Guest branch
        if (u.userLevel == AttributeAuthority.UserLevel.Guest) {
            if (u.validity != 0 && ts > u.validity) {
                return (false, "Denied: Guest validity expired");
            }
        }

        if (
            u.userLevel == AttributeAuthority.UserLevel.Regular &&
            u.networkId == dev.networkId &&
            keccak256(bytes(u.zone)) == keccak256(bytes(dev.zone))
        ) {
            return (true, "Allowed: Same-zone Regular user");
        }

        if (
            u.userLevel == AttributeAuthority.UserLevel.Guest &&
            u.networkId == dev.networkId &&
            keccak256(bytes(u.zone)) == keccak256(bytes(dev.zone))
        ) {
            return (true, "Allowed: Valid same-zone Guest user");
        }

        if (!_inUsualAccessTime(hourOfDay, dev.accessStartHour, dev.accessEndHour)) {
            return (false, "Denied: Outside Usual Access Time");
        }
        if (u.trustLevel < dev.trustLevel) {
            return (false, "Denied: Insufficient User Trust Level");
        }
        if (uint8(u.accessSensitivity) < uint8(dev.sensitivity)) {
            return (false, "Denied: Insufficient Sensitivity Clearance");
        }

        return (true, "Allowed: Cross-zone/network ABAC policy satisfied");
    }

    function _evaluateDeviceToDevice(
        address requester,
        AttributeAuthority.DeviceAttributes memory dev,
        uint8 hourOfDay
    ) internal view returns (bool, string memory) {
        string memory rDevId = aa.getDeviceIdByAddress(requester);
        if (bytes(rDevId).length == 0) {
            return (false, "Denied: Requester device not registered");
        }
        AttributeAuthority.DeviceAttributes memory rDev = aa.getDeviceAttributes(rDevId);

        if (rDev.blacklisted || rDev.trustLevel == 0) {
            return (false, "Denied: Requester device blacklisted");
        }

        // Algorithm 2 (BloAC)
        if (rDev.networkId == dev.networkId) {
            if (keccak256(bytes(rDev.zone)) == keccak256(bytes(dev.zone))) {
                return (true, "Allowed: Same-network & same-zone D2D");
            }
            if (!_inUsualAccessTime(hourOfDay, dev.accessStartHour, dev.accessEndHour)) {
                return (false, "Denied: D2D outside Usual Access Time");
            }
            if (uint8(rDev.sensitivity) < uint8(dev.sensitivity)) {
                return (false, "Denied: D2D insufficient sensitivity");
            }
            return (true, "Allowed: Same-network cross-zone D2D");
        } else {
            if (rDev.trustLevel < dev.trustLevel) {
                return (false, "Denied: Cross-network D2D trust too low");
            }
            if (!_inUsualAccessTime(hourOfDay, dev.accessStartHour, dev.accessEndHour)) {
                return (false, "Denied: Cross-network D2D outside Usual Access Time");
            }
            if (uint8(rDev.sensitivity) < uint8(dev.sensitivity)) {
                return (false, "Denied: Cross-network D2D insufficient sensitivity");
            }
            return (true, "Allowed: Cross-network D2D satisfied");
        }
    }

    function _checkPAPPolicies(
        string memory deviceId,
        address requester,
        bool isDeviceRequester,
        ActionType action
    ) internal view returns (bool, string memory) {
        PolicyAdministration.ABACPolicy[] memory policies = pap.getPoliciesForDevice(deviceId);
        if (policies.length == 0) return (true, "");

        uint256 reqTrust;
        if (!isDeviceRequester) {
            reqTrust = aa.getUserAttributes(requester).trustLevel;
        } else {
            string memory rDevId = aa.getDeviceIdByAddress(requester);
            if (bytes(rDevId).length == 0) return (false, "Denied: Unregistered device");
            reqTrust = aa.getDeviceAttributes(rDevId).trustLevel;
        }

        uint8 actionBit = uint8(1 << uint8(action));
        bool matchedPermit = false;
        bool hasActivePolicy = false;

        for (uint256 i = 0; i < policies.length; i++) {
            PolicyAdministration.ABACPolicy memory p = policies[i];
            if (!p.active) continue;
            hasActivePolicy = true;

            if (reqTrust < p.minTrust) {
                return (false, "Denied: Trust below PAP minTrust threshold");
            }
            if (!p.permit && (p.allowedActionMask & actionBit) != 0) {
                return (false, "Denied: Explicit PAP Deny policy");
            }
            if (p.permit && (p.allowedActionMask & actionBit) != 0) {
                matchedPermit = true;
            }
        }

        if (hasActivePolicy && !matchedPermit) {
            return (false, "Denied: Action not covered by active PAP policy");
        }
        return (true, "");
    }

    function _finalizeDecision(
        address requester,
        bool isDeviceRequester,
        string memory deviceId,
        ActionType action,
        bool permitted,
        string memory reason,
        bytes32 sessionKeyCommitment,
        bool updateTrustScore
    ) internal returns (bool, string memory, bytes32 tokenId) {
        if (updateTrustScore) {
            aa.updateTrust(requester, !isDeviceRequester, permitted);
        }

        if (permitted) {
            s_nonce++;
            tokenId = keccak256(abi.encodePacked(requester, deviceId, uint8(action), block.timestamp, s_nonce));
            s_tokens[tokenId] = AccessToken({
                tokenId: tokenId,
                requester: requester,
                deviceId: deviceId,
                action: action,
                issuedAt: block.timestamp,
                expiresAt: block.timestamp + DEFAULT_TOKEN_TTL,
                remainingUses: DEFAULT_TOKEN_FREQ,
                valid: true
            });
            storageContract.recordAuthorizedSession(tokenId, requester, deviceId, uint8(action), sessionKeyCommitment);
        }

        uint256 auditId = s_auditLog.length + 1;
        s_auditLog.push(
            AuditEntry({
                id: auditId,
                requester: requester,
                isDeviceRequester: isDeviceRequester,
                deviceId: deviceId,
                action: action,
                permitted: permitted,
                reason: reason,
                tokenId: tokenId,
                timestamp: block.timestamp
            })
        );

        emit AccessEvaluated(auditId, requester, isDeviceRequester, deviceId, action, permitted, reason, tokenId);
        return (permitted, reason, tokenId);
    }

    function consumeToken(bytes32 tokenId) external returns (bool) {
        AccessToken storage tok = s_tokens[tokenId];
        if (!tok.valid || block.timestamp > tok.expiresAt || tok.remainingUses == 0) {
            revert TokenInvalid(tokenId);
        }
        tok.remainingUses -= 1;
        if (tok.remainingUses == 0) {
            tok.valid = false;
        }
        emit TokenConsumed(tokenId, tok.requester, tok.remainingUses);
        return true;
    }

    // =========================================================================
    // 2. Hidden Policy Homomorphic Evaluation & On-Chain ZKP (Paper 1: Wu et al.)
    // =========================================================================

    /**
     * @notice Paper 1 (Algorithm 1: access_request): Computes homomorphic difference
     *         CT_result = [H(val_p) + 1]_pkSigma - [H(val_s)]_pkSigma on-chain without revealing
     *         attribute values or policy values!
     */
    function submitHiddenAccessRequest(
        bytes32 policyId,
        ActionType action
    ) external returns (bytes32 requestId) {
        if (!rbac.isUserActive(msg.sender)) revert InvalidInput("user inactive");

        PolicyAdministration.HiddenPolicy memory hp = pap.getHiddenPolicy(policyId);
        if (!hp.active) revert InvalidInput("policy inactive");

        PolicyAdministration.HiddenClause[] memory clauses = pap.getHiddenClauses(policyId);
        AttributeAuthority.EncryptedAttribute[] memory userAttrs = aa.getEncryptedAttributes(msg.sender);
        (PolicyAdministration.DTPKCSystemParams memory params, ) = pap.getDTPKCSystemParams();
        if (!params.initialized) revert InvalidInput("DTPKC params not set");

        // N - 1 (N is odd, so decrementing last byte by 1 yields exact N - 1)
        bytes memory nMinus1 = params.N;
        uint256 lastIdx = nMinus1.length - 1;
        require(uint8(nMinus1[lastIdx]) >= 1, "N must be >= 1");
        nMinus1[lastIdx] = bytes1(uint8(nMinus1[lastIdx]) - 1);

        bytes[] memory deltaT1 = new bytes[](clauses.length);
        bytes[] memory deltaT2 = new bytes[](clauses.length);

        for (uint256 i = 0; i < clauses.length; i++) {
            (bool found, bytes memory sT1, bytes memory sT2) = _findEncryptedAttr(userAttrs, clauses[i].attrName);
            if (!found) revert MissingEncryptedAttribute(clauses[i].attrName);

            // [-m_s] = ([m_s])^(N-1) mod N^2
            bytes memory negT1 = BigIntModMath.modExp(sT1, nMinus1, params.N2);
            bytes memory negT2 = BigIntModMath.modExp(sT2, nMinus1, params.N2);

            // [m_p - m_s] = [m_p] * [-m_s] mod N^2
            deltaT1[i] = BigIntModMath.mulMod(clauses[i].t1, negT1, params.N2);
            deltaT2[i] = BigIntModMath.mulMod(clauses[i].t2, negT2, params.N2);
        }

        s_nonce++;
        requestId = keccak256(abi.encodePacked(policyId, msg.sender, block.timestamp, s_nonce));
        s_hiddenRequests[requestId] = HiddenAccessRequest({
            requestId: requestId,
            policyId: policyId,
            requester: msg.sender,
            action: action,
            deltaT1: deltaT1,
            deltaT2: deltaT2,
            decided: false,
            authorized: false,
            tokenId: bytes32(0),
            createdAt: block.timestamp
        });
        s_hiddenRequestIds.push(requestId);

        emit HiddenAccessRequested(requestId, policyId, msg.sender, clauses.length);
    }

    /**
     * @notice Paper 1 (Algorithm 1: result_upload): Verifies each assistant group leader's
     *         Zero-Knowledge Proof PK{(r, theta_i)} on-chain, verifies plaintext consistency,
     *         and evaluates the hidden Boolean policy decision.
     */
    function submitHiddenDecryptionWithZKP(
        bytes32 requestId,
        ZKPProofBatch calldata batch,
        bytes32 sessionKeyCommitment
    ) external returns (bool authorized, bytes32 tokenId) {
        HiddenAccessRequest storage req = s_hiddenRequests[requestId];
        if (req.createdAt == 0) revert RequestNotFound(requestId);
        if (req.decided) revert RequestAlreadyDecided(requestId);

        PolicyAdministration.HiddenPolicy memory hp = pap.getHiddenPolicy(req.policyId);
        PolicyAdministration.HiddenClause[] memory clauses = pap.getHiddenClauses(req.policyId);
        (PolicyAdministration.DTPKCSystemParams memory params, bytes[] memory groupPubKeys) = pap.getDTPKCSystemParams();

        uint256 numClauses = clauses.length;
        uint256 numGroups = groupPubKeys.length;

        if (
            batch.wtPerClausePerGroup.length != numClauses ||
            batch.challenges.length != numClauses ||
            batch.r2s.length != numClauses ||
            batch.ptResults.length != numClauses
        ) {
            revert InvalidInput("batch clause count mismatch");
        }

        bool[] memory clauseMatches = new bool[](numClauses);

        for (uint256 k = 0; k < numClauses; k++) {
            if (
                batch.wtPerClausePerGroup[k].length != numGroups ||
                batch.challenges[k].length != numGroups ||
                batch.r2s[k].length != numGroups
            ) {
                revert InvalidInput("batch group count mismatch");
            }

            bytes memory wtProd = _verifyClauseZKPsAndAggregateWT(
                params,
                groupPubKeys,
                req.deltaT2[k],
                batch,
                k
            );

            // Verify claimed ptResults[k] against deltaT1[k] and aggregated WT
            _verifyPlaintextClaim(params, req.deltaT1[k], wtProd, batch.ptResults[k], k);
            clauseMatches[k] = (batch.ptResults[k] == 1);
        }

        authorized = _evaluateBooleanStructure(hp.combineMode, clauses, clauseMatches);
        req.decided = true;
        req.authorized = authorized;

        (, , tokenId) = _finalizeDecision(
            req.requester,
            false,
            hp.deviceId,
            req.action,
            authorized,
            authorized ? "Allowed: Hidden DT-PKC Policy + ZKP Verified" : "Denied: Hidden DT-PKC Policy Unmatched",
            sessionKeyCommitment,
            true
        );
        req.tokenId = tokenId;

        emit HiddenAccessDecided(requestId, req.policyId, req.requester, authorized, tokenId);
    }

    function _verifyClauseZKPsAndAggregateWT(
        PolicyAdministration.DTPKCSystemParams memory params,
        bytes[] memory groupPubKeys,
        bytes memory ti2,
        ZKPProofBatch calldata batch,
        uint256 clauseIdx
    ) internal view returns (bytes memory wtProd) {
        uint256 modLen = params.N2.length;
        bytes memory gPadded = BigIntModMath.padLeft(params.g, modLen);
        bytes memory ti2Padded = BigIntModMath.padLeft(ti2, modLen);

        wtProd = BigIntModMath.padLeft(hex"01", modLen);

        for (uint256 i = 0; i < groupPubKeys.length; i++) {
            bytes memory cBytes = abi.encodePacked(batch.challenges[clauseIdx][i]);
            bytes memory hiPadded = BigIntModMath.padLeft(groupPubKeys[i], modLen);
            bytes memory wtPadded = BigIntModMath.padLeft(batch.wtPerClausePerGroup[clauseIdx][i], modLen);

            // T1' = g^r2 * h_i^c mod N^2
            bytes memory t1Prime = BigIntModMath.mulMod(
                BigIntModMath.modExp(gPadded, batch.r2s[clauseIdx][i], params.N2),
                BigIntModMath.modExp(hiPadded, cBytes, params.N2),
                params.N2
            );

            // T3' = Ti2^r2 * WT^(i)^c mod N^2
            bytes memory t3Prime = BigIntModMath.mulMod(
                BigIntModMath.modExp(ti2Padded, batch.r2s[clauseIdx][i], params.N2),
                BigIntModMath.modExp(wtPadded, cBytes, params.N2),
                params.N2
            );

            bytes32 cPrime = keccak256(
                abi.encodePacked(gPadded, hiPadded, ti2Padded, wtPadded, t1Prime, t3Prime)
            );
            if (cPrime != batch.challenges[clauseIdx][i]) {
                revert InvalidZKP(clauseIdx, i);
            }

            wtProd = BigIntModMath.mulMod(wtProd, wtPadded, params.N2);
        }
    }

    function _verifyPlaintextClaim(
        PolicyAdministration.DTPKCSystemParams memory params,
        bytes memory deltaT1,
        bytes memory wtProd,
        uint256 ptResult,
        uint256 clauseIdx
    ) internal view {
        // Note: (1 + N)^1 mod N^2 = 1 + N; for match claim (ptResult == 1),
        // deltaT1 MUST equal WT * (1 + N) mod N^2.
        // For non-match claim (ptResult == 0), deltaT1 MUST NOT equal WT * (1 + N) mod N^2.
        bytes memory nPadded = BigIntModMath.padLeft(params.N, params.N2.length);
        // Compute (1 + N) in N2.length bytes
        bytes memory onePlusN = nPadded;
        onePlusN[onePlusN.length - 1] = bytes1(uint8(onePlusN[onePlusN.length - 1]) + 1); // N is odd, so last bit is 1 -> wait: +1 could carry if 0xFF!
        // Safe exact computation of (1 + N) mod N^2 using modular arithmetic:
        onePlusN = _computeOnePlusN(params.N, params.N2);

        bytes memory expectedMatchT1 = BigIntModMath.mulMod(wtProd, onePlusN, params.N2);
        bytes memory actualT1 = BigIntModMath.modExp(deltaT1, hex"01", params.N2);

        bool isExactMatch = (keccak256(actualT1) == keccak256(expectedMatchT1));
        if (ptResult == 1 && !isExactMatch) revert InvalidPlaintextClaim(clauseIdx);
        if (ptResult != 1 && isExactMatch) revert InvalidPlaintextClaim(clauseIdx);
    }

    function _computeOnePlusN(bytes memory nBytes, bytes memory n2Bytes) private pure returns (bytes memory out) {
        out = BigIntModMath.padLeft(nBytes, n2Bytes.length);
        uint16 carry = 1;
        for (uint256 i = out.length; i > 0 && carry > 0; i--) {
            uint256 idx = i - 1;
            uint16 sum = uint16(uint8(out[idx])) + carry;
            out[idx] = bytes1(uint8(sum & 0xff));
            carry = sum >> 8;
        }
    }

    function _evaluateBooleanStructure(
        PolicyAdministration.CombineMode mode,
        PolicyAdministration.HiddenClause[] memory clauses,
        bool[] memory matches
    ) internal pure returns (bool) {
        if (mode == PolicyAdministration.CombineMode.ALL_AND) {
            for (uint256 i = 0; i < matches.length; i++) {
                if (!matches[i]) return false;
            }
            return true;
        }
        if (mode == PolicyAdministration.CombineMode.ALL_OR) {
            for (uint256 i = 0; i < matches.length; i++) {
                if (matches[i]) return true;
            }
            return false;
        }

        // CNF_AND_OF_ORS: clauses sharing groupIndex are OR-ed, all groups are AND-ed
        uint8 maxGroup = 0;
        for (uint256 i = 0; i < clauses.length; i++) {
            if (clauses[i].groupIndex > maxGroup) maxGroup = clauses[i].groupIndex;
        }

        for (uint8 gIdx = 0; gIdx <= maxGroup; gIdx++) {
            bool groupHasClause = false;
            bool groupSatisfied = false;
            for (uint256 i = 0; i < clauses.length; i++) {
                if (clauses[i].groupIndex == gIdx) {
                    groupHasClause = true;
                    if (matches[i]) {
                        groupSatisfied = true;
                        break;
                    }
                }
            }
            if (groupHasClause && !groupSatisfied) return false;
        }
        return true;
    }

    function _findEncryptedAttr(
        AttributeAuthority.EncryptedAttribute[] memory attrs,
        string memory name
    ) internal pure returns (bool, bytes memory, bytes memory) {
        bytes32 target = keccak256(bytes(name));
        for (uint256 i = 0; i < attrs.length; i++) {
            if (keccak256(bytes(attrs[i].attrName)) == target) {
                return (true, attrs[i].t1, attrs[i].t2);
            }
        }
        return (false, "", "");
    }

    // =========================================================================
    // Helpers & View Queries
    // =========================================================================

    function _isDeviceCapable(
        AttributeAuthority.DeviceType devType,
        ActionType action,
        string memory supportedResource,
        string calldata requestedResource
    ) internal pure returns (bool) {
        if (bytes(supportedResource).length > 0 && bytes(requestedResource).length > 0) {
            if (keccak256(bytes(supportedResource)) != keccak256(bytes(requestedResource))) {
                return false;
            }
        }
        if (devType == AttributeAuthority.DeviceType.Sensor) {
            return action == ActionType.Read;
        }
        if (devType == AttributeAuthority.DeviceType.Actuator) {
            return action == ActionType.Write || action == ActionType.Execute;
        }
        return true; // Both
    }

    function _isUserLevelPermittedForAction(
        AttributeAuthority.UserLevel level,
        ActionType action
    ) internal pure returns (bool) {
        if (level == AttributeAuthority.UserLevel.Admin) return true;
        if (level == AttributeAuthority.UserLevel.Regular) {
            return action == ActionType.Read || action == ActionType.Write;
        }
        return action == ActionType.Read;
    }

    function _inUsualAccessTime(uint8 currentHour, uint8 startHour, uint8 endHour) internal pure returns (bool) {
        if (startHour <= endHour) {
            return currentHour >= startHour && currentHour <= endHour;
        }
        // Wrap-around window (e.g., 20:00 to 06:00)
        return currentHour >= startHour || currentHour <= endHour;
    }

    function getAccessToken(bytes32 tokenId) external view returns (AccessToken memory) {
        return s_tokens[tokenId];
    }

    function getHiddenRequest(bytes32 requestId) external view returns (HiddenAccessRequest memory) {
        return s_hiddenRequests[requestId];
    }

    function getHiddenRequestIds() external view returns (bytes32[] memory) {
        return s_hiddenRequestIds;
    }

    function getAuditLog() external view returns (AuditEntry[] memory) {
        return s_auditLog;
    }

    function getAuditLogCount() external view returns (uint256) {
        return s_auditLog.length;
    }
}
