const express = require("express");
const path = require("path");
const { ethers } = require("hardhat");
const { DTPKC, toHexBytes } = require("./crypto/dtpkc");
const { ZKPProver, ZKPVerifier } = require("./crypto/zkp");
const { SecureSessionChannel } = require("./crypto/sessionChannel");
const { CoalitionDecryptionCoordinator } = require("./consensus/raftAssistant");
const { EdgeGatewayService } = require("./edge/edgeGateway");
const { BlockchainClient } = require("./blockchain/client");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, "../public")));

let system = {
  initialized: false,
  client: null,
  contracts: {},
  dtpkc: null,
  coordinator: null,
  edgeGateway: null,
  signers: []
};

async function initSystem() {
  if (system.initialized) return;

  const signers = await ethers.getSigners();
  system.signers = signers;

  // Initialize DT-PKC (256-bit for instant real-time web responsiveness and gas efficiency)
  const dtpkc = new DTPKC(256, 3);
  system.dtpkc = dtpkc;

  // Initialize Raft Assistant Coalition Coordinator (3 groups, 3 nodes each)
  const coordinator = new CoalitionDecryptionCoordinator(dtpkc, 3);
  system.coordinator = coordinator;

  // Deploy smart contracts
  const client = new BlockchainClient(signers);
  const contracts = await client.deployAll({
    defaultNetworkId: 1,
    defaultZone: "ZoneA",
    dtpkc
  });
  system.client = client;
  system.contracts = contracts;

  // Initialize Edge Gateway
  const edgeGateway = new EdgeGatewayService(signers[1], contracts.pdp, contracts.storage);
  system.edgeGateway = edgeGateway;

  // Grant AA role to signers[1]
  const aaRole = await contracts.rbac.AA_ROLE();
  await (await contracts.rbac.addUser(signers[1].address, aaRole, 1, "ZoneA")).wait();

  // Pre-seed sample users and IoT devices (Hospital IoT / Smart City Scenario)
  await seedInitialData(contracts, signers, dtpkc);

  system.initialized = true;
  console.log("Access Control System initialized successfully!");
}

async function seedInitialData(contracts, signers, dtpkc) {
  const admin = signers[0];
  const doctor = signers[2];
  const patient = signers[3];
  const nurse = signers[4];
  const deviceOwner = signers[5];
  const guestUser = signers[6];

  const userRole = await contracts.rbac.USER_ROLE();
  const ownerRole = await contracts.rbac.DEVICE_OWNER_ROLE();

  // Register users in HybridRBAC
  await (await contracts.rbac.addUser(doctor.address, userRole, 1, "ICU")).wait();
  await (await contracts.rbac.addUser(patient.address, userRole, 1, "Ward_B")).wait();
  await (await contracts.rbac.addUser(nurse.address, userRole, 1, "ICU")).wait();
  await (await contracts.rbac.addUser(deviceOwner.address, ownerRole, 1, "Lab")).wait();
  await (await contracts.rbac.addUser(guestUser.address, userRole, 1, "Lobby")).wait();

  // Register User Attributes in AttributeAuthority (BloAC 7-Attribute Model)
  // UserLevel: 0: Guest, 1: Regular, 2: Admin
  // Sensitivity: 0: Public, 1: Restricted, 2: Classified, 3: Confidential
  await (await contracts.aa.registerUserAttributes(
    "DOC_01",
    doctor.address,
    1, // networkId
    1, // Regular (doctor has read/write)
    3, // Confidential clearance
    "ICU",
    0, // validity (no expiry)
    ethers.ZeroHash,
    "0x"
  )).wait();

  await (await contracts.aa.registerUserAttributes(
    "NURSE_01",
    nurse.address,
    1,
    1, // Regular
    2, // Classified clearance
    "ICU",
    0,
    ethers.ZeroHash,
    "0x"
  )).wait();

  const oneDayLater = Math.floor(Date.now() / 1000) + 86400;
  await (await contracts.aa.registerUserAttributes(
    "GUEST_01",
    guestUser.address,
    1,
    0, // Guest (read-only)
    0, // Public clearance
    "Lobby",
    oneDayLater,
    ethers.ZeroHash,
    "0x"
  )).wait();

  // Register IoT Devices in AttributeAuthority (BloAC 7-Attribute Model)
  // DeviceType: 0: Sensor, 1: Actuator, 2: Both
  // Dev 1: ICU Heart Monitor (Sensor, Confidential, ICU, hours 0..23)
  const dev1Addr = ethers.Wallet.createRandom().address;
  await (await contracts.aa.registerDeviceAttributes(
    "HEART_MONITOR_01",
    dev1Addr,
    deviceOwner.address,
    1,
    0, // Sensor
    3, // Confidential
    "ICU",
    0, // 00:00
    23, // 23:00
    "heart_rate_stream",
    ethers.ZeroHash,
    "0x"
  )).wait();

  // Dev 2: Smart Infusion Pump (Actuator, Classified, ICU, hours 8..20)
  const dev2Addr = ethers.Wallet.createRandom().address;
  await (await contracts.aa.registerDeviceAttributes(
    "INFUSION_PUMP_01",
    dev2Addr,
    deviceOwner.address,
    1,
    1, // Actuator
    2, // Classified
    "ICU",
    8, // 08:00
    20, // 20:00
    "dosage_actuator",
    ethers.ZeroHash,
    "0x"
  )).wait();

  // Store DT-PKC Encrypted Attributes for Doctor [S]_pkSigma (Paper 1)
  const byteLen = Math.ceil(dtpkc.N2.toString(16).length / 2);
  const encDept = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Cardiology"))));
  const encRole = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Doctor"))));

  await (await contracts.aa.setEncryptedAttributes(
    doctor.address,
    ["department", "role"],
    [toHexBytes(encDept.T1, byteLen), toHexBytes(encRole.T1, byteLen)],
    [toHexBytes(encDept.T2, byteLen), toHexBytes(encRole.T2, byteLen)]
  )).wait();

  // Upload sample Hidden Policy [P]_pkSigma: (department == "Cardiology" AND role == "Doctor") (Paper 1 Eq. 11)
  // Owner blinds hash with +1: [H(val) + 1]
  const blindDept = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Cardiology"))) + 1n);
  const blindRole = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Doctor"))) + 1n);

  await (await contracts.pap.uploadHiddenPolicy(
    "RES_HEART_STREAM_01",
    "HEART_MONITOR_01",
    "Encrypted Cardiology EMR Feed",
    "ipfs://QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco",
    0, // CombineMode.ALL_AND
    ["department", "role"],
    [toHexBytes(blindDept.T1, byteLen), toHexBytes(blindRole.T1, byteLen)],
    [toHexBytes(blindDept.T2, byteLen), toHexBytes(blindRole.T2, byteLen)],
    [0, 0]
  )).wait();

  // Store sample telemetry in IoTResourceStorage (gated)
  await (await contracts.storage.storeTelemetry(
    "HEART_MONITOR_01",
    ethers.keccak256(ethers.toUtf8Bytes("sample_vital_signs_data")),
    "ipfs://QmSampleHeartTelemetry123"
  )).wait();
}

// =============================================================================
// REST API ROUTES
// =============================================================================

app.get("/api/status", async (req, res) => {
  try {
    await initSystem();
    const addresses = {
      HybridRBAC: await system.contracts.rbac.getAddress(),
      AttributeAuthority: await system.contracts.aa.getAddress(),
      PolicyAdministration: await system.contracts.pap.getAddress(),
      IoTResourceStorage: await system.contracts.storage.getAddress(),
      PolicyDecisionPoint: await system.contracts.pdp.getAddress()
    };
    const pub = system.dtpkc.getPublicParams();
    const raftStatus = system.coordinator.getGroupStatus();

    res.json({
      success: true,
      contractAddresses: addresses,
      dtpkcParams: {
        bitLength: pub.bitLength,
        N: pub.N.toString(),
        numGroups: system.dtpkc.numGroups
      },
      raftStatus
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.get("/api/entities", async (req, res) => {
  try {
    await initSystem();
    const userAddrs = await system.contracts.aa.getUserAddresses();
    const users = [];
    for (const addr of userAddrs) {
      const u = await system.contracts.aa.getUserAttributes(addr);
      const rbacRecord = await system.contracts.rbac.getUserRecord(addr);
      users.push({
        account: addr,
        userId: u.userId,
        networkId: u.networkId.toString(),
        userLevel: Number(u.userLevel), // 0: Guest, 1: Regular, 2: Admin
        accessSensitivity: Number(u.accessSensitivity), // 0..3
        zone: u.zone,
        validity: Number(u.validity),
        trustLevel: Number(u.trustLevel),
        blacklisted: u.blacklisted,
        isActive: rbacRecord.isActive
      });
    }

    const deviceIds = await system.contracts.aa.getDeviceIds();
    const devices = [];
    for (const id of deviceIds) {
      const d = await system.contracts.aa.getDeviceAttributes(id);
      devices.push({
        deviceId: d.deviceId,
        deviceAddress: d.deviceAddress,
        owner: d.owner,
        networkId: d.networkId.toString(),
        deviceType: Number(d.deviceType), // 0: Sensor, 1: Actuator, 2: Both
        sensitivity: Number(d.sensitivity),
        zone: d.zone,
        accessStartHour: Number(d.accessStartHour),
        accessEndHour: Number(d.accessEndHour),
        trustLevel: Number(d.trustLevel),
        supportedResource: d.supportedResource,
        blacklisted: d.blacklisted
      });
    }

    res.json({ success: true, users, devices });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/api/users/toggle-active", async (req, res) => {
  try {
    await initSystem();
    const { userAddress, active } = req.body;
    const tx = await system.contracts.rbac.setUserActive(userAddress, active);
    const receipt = await tx.wait();
    res.json({ success: true, userAddress, active, gasUsed: receipt.gasUsed.toString() });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/api/access/standard", async (req, res) => {
  try {
    await initSystem();
    const {
      requesterAddress,
      isDeviceRequester = false,
      deviceId,
      action = 0, // 0: Read, 1: Write, 2: Execute
      requestedResource,
      logicalHour = 12
    } = req.body;

    const signer = system.signers.find(
      (s) => s.address.toLowerCase() === requesterAddress.toLowerCase()
    ) || system.signers[0];

    const startTime = Date.now();
    const result = await system.edgeGateway.handleAccessRequest({
      requesterSigner: signer,
      isDeviceRequester,
      deviceId,
      action,
      requestedResource,
      logicalHour
    });
    const durationMs = Date.now() - startTime;

    res.json({
      success: true,
      ...result,
      durationMs
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/api/access/hidden", async (req, res) => {
  try {
    await initSystem();
    const { policyId, requesterAddress, action = 0 } = req.body;

    const signer = system.signers.find(
      (s) => s.address.toLowerCase() === requesterAddress.toLowerCase()
    ) || system.signers[2]; // Default to doctor

    const byteLen = Math.ceil(system.dtpkc.N2.toString(16).length / 2);
    const startTime = Date.now();

    // Step 1: Submit hidden access request (Solidity ACC computes homomorphic difference on-chain!)
    const txReq = await system.contracts.pdp.connect(signer).submitHiddenAccessRequest(policyId, action);
    const receiptReq = await txReq.wait();

    const reqEvent = receiptReq.logs
      .map((log) => {
        try {
          return system.contracts.pdp.interface.parseLog(log);
        } catch (e) {
          return null;
        }
      })
      .find((e) => e && e.name === "HiddenAccessRequested");

    const requestId = reqEvent.args.requestId;
    const reqData = await system.contracts.pdp.getHiddenRequest(requestId);

    // Step 2: Off-chain collaborative decryption via Raft assistant nodes
    const ciphertexts = reqData.deltaT1.map((t1Hex, idx) => ({
      T1: BigInt(t1Hex),
      T2: BigInt(reqData.deltaT2[idx]),
      r: 12345n // Dummy non-critical r for ZKP response calculation
    }));

    const collab = system.coordinator.collaborativeDecrypt(ciphertexts, byteLen);

    // Format batch payload for Solidity verification
    const wtPerClauseHex = collab.wtPerClausePerGroup.map((groupWTs) =>
      groupWTs.map((wt) => toHexBytes(wt, byteLen))
    );
    const r2sHex = collab.r2s.map((groupR2s) =>
      groupR2s.map((r2) => toHexBytes(r2, byteLen))
    );
    const ptResultsArr = collab.ptResults.map((pt) => Number(pt));

    const session = SecureSessionChannel.generateSessionKey();

    // Step 3: Submit ZKP batch & plaintext claims for on-chain verification in PDP
    const txDec = await system.contracts.pdp.submitHiddenDecryptionWithZKP(
      requestId,
      {
        wtPerClausePerGroup: wtPerClauseHex,
        challenges: collab.challenges,
        r2s: r2sHex,
        ptResults: ptResultsArr
      },
      session.commitment
    );
    const receiptDec = await txDec.wait();
    const durationMs = Date.now() - startTime;

    const decEvent = receiptDec.logs
      .map((log) => {
        try {
          return system.contracts.pdp.interface.parseLog(log);
        } catch (e) {
          return null;
        }
      })
      .find((e) => e && e.name === "HiddenAccessDecided");

    res.json({
      success: true,
      requestId,
      authorized: decEvent.args.authorized,
      tokenId: decEvent.args.tokenId,
      sessionKeyHex: session.keyHex,
      ptResults: ptResultsArr,
      gasUsedStep1: receiptReq.gasUsed.toString(),
      gasUsedStep2: receiptDec.gasUsed.toString(),
      totalGas: (receiptReq.gasUsed + receiptDec.gasUsed).toString(),
      durationMs
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.post("/api/raft/fail-leader", async (req, res) => {
  try {
    await initSystem();
    const { groupId = 0 } = req.body;
    const group = system.coordinator.groups[groupId];
    const oldLeader = group.failLeader();
    const electionResult = group.runElection();

    res.json({
      success: true,
      groupId,
      failedLeader: oldLeader ? oldLeader.nodeId : null,
      electionResult,
      currentLeader: group.getLeader() ? group.getLeader().nodeId : null
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.get("/api/audits", async (req, res) => {
  try {
    await initSystem();
    const log = await system.contracts.pdp.getAuditLog();
    const entries = log.map((e) => ({
      id: Number(e.id),
      requester: e.requester,
      isDeviceRequester: e.isDeviceRequester,
      deviceId: e.deviceId,
      action: Number(e.action),
      permitted: e.permitted,
      reason: e.reason,
      tokenId: e.tokenId,
      timestamp: Number(e.timestamp)
    }));
    res.json({ success: true, audits: entries.reverse() });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

app.get("/api/policies", async (req, res) => {
  try {
    await initSystem();
    const hiddenIds = await system.contracts.pap.getAllHiddenPolicyIds();
    const hiddenPolicies = [];
    for (const id of hiddenIds) {
      const p = await system.contracts.pap.getHiddenPolicy(id);
      const clauses = await system.contracts.pap.getHiddenClauses(id);
      hiddenPolicies.push({
        policyId: id,
        resourceId: p.resourceId,
        deviceId: p.deviceId,
        owner: p.owner,
        metadata: p.metadata,
        combineMode: Number(p.combineMode),
        active: p.active,
        clauses: clauses.map((c) => ({
          attrName: c.attrName,
          groupIndex: Number(c.groupIndex)
        }))
      });
    }

    const abacIds = await system.contracts.pap.getAllABACPolicyIds();
    const abacPolicies = [];
    for (const id of abacIds) {
      const p = await system.contracts.pap.getABACPolicy(id);
      abacPolicies.push({
        policyId: id,
        deviceId: p.deviceId,
        minTrust: Number(p.minTrust),
        allowedActionMask: Number(p.allowedActionMask),
        permit: p.permit,
        active: p.active
      });
    }

    res.json({ success: true, hiddenPolicies, abacPolicies });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

// Start Server if run directly
if (require.main === module) {
  initSystem().then(() => {
    app.listen(PORT, () => {
      console.log(`Web Dashboard & Access Control API running at http://localhost:${PORT}`);
    });
  });
}

module.exports = { app, initSystem };
