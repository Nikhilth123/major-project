const { expect } = require("chai");
const { ethers } = require("hardhat");
const { BlockchainClient } = require("../src/blockchain/client");
const { DTPKC, toHexBytes } = require("../src/crypto/dtpkc");
const { CoalitionDecryptionCoordinator } = require("../src/consensus/raftAssistant");
const { SecureSessionChannel } = require("../src/crypto/sessionChannel");

describe("Blockchain-Based IoT Access Control System - Comprehensive Test Suite", function () {
  let signers;
  let admin, aaSigner, doctor, patient, attacker, deviceOwner, iotSensor, iotActuator;
  let contracts;
  let rbac, aa, pap, storage, pdp;
  let dtpkc, coordinator;
  let byteLen;

  this.timeout(60000);

  before(async function () {
    signers = await ethers.getSigners();
    [admin, aaSigner, doctor, patient, attacker, deviceOwner, iotSensor, iotActuator] = signers;

    // Initialize 256-bit DT-PKC cryptosystem
    dtpkc = new DTPKC(256, 3);
    coordinator = new CoalitionDecryptionCoordinator(dtpkc, 3);
    byteLen = Math.ceil(dtpkc.N2.toString(16).length / 2);

    // Deploy all 5 smart contracts using unified BlockchainClient
    const client = new BlockchainClient(signers);
    contracts = await client.deployAll({
      defaultNetworkId: 1,
      defaultZone: "ICU",
      dtpkc
    });

    rbac = contracts.rbac;
    aa = contracts.aa;
    pap = contracts.pap;
    storage = contracts.storage;
    pdp = contracts.pdp;

    // Grant AA_ROLE
    const aaRole = await rbac.AA_ROLE();
    await rbac.addUser(aaSigner.address, aaRole, 1, "AdminZone");
  });

  describe("1. Hybrid RBAC & Dynamic User Management (Baradia & Jain Paper 4)", function () {
    it("should allow admin to register a user with cryptographic role and active roster", async function () {
      const userRole = await rbac.USER_ROLE();
      await rbac.addUser(doctor.address, userRole, 1, "ICU");

      const isActive = await rbac.isUserActive(doctor.address);
      const hasRole = await rbac.checkUserRole(doctor.address, userRole);
      expect(isActive).to.be.true;
      expect(hasRole).to.be.true;
    });

    it("should temporarily deactivate a user without revoking their cryptographic role", async function () {
      const userRole = await rbac.USER_ROLE();
      // Suspend doctor
      await rbac.setUserActive(doctor.address, false);

      expect(await rbac.isUserActive(doctor.address)).to.be.false;
      // Hybrid checkUserRole requires BOTH role and isActive
      expect(await rbac.checkUserRole(doctor.address, userRole)).to.be.false;

      // Reactivate doctor
      await rbac.setUserActive(doctor.address, true);
      expect(await rbac.checkUserRole(doctor.address, userRole)).to.be.true;
    });

    it("should reject non-admin from modifying user roles or status", async function () {
      const userRole = await rbac.USER_ROLE();
      await expect(
        rbac.connect(attacker).setUserActive(doctor.address, false)
      ).to.be.revertedWithCustomError(rbac, "UnauthorizedAdmin");
    });
  });

  describe("2. Gated-Access Zero-Trust Storage (Baradia & Jain Paper 4)", function () {
    it("should reject direct unauthorized calls to IoTResourceStorage", async function () {
      await expect(
        storage.connect(attacker).storeTelemetry("DEV_01", "0xabcd", "ipfs://bad")
      ).to.be.revertedWithCustomError(storage, "UnauthorizedGatehouse");
    });

    it("should permit pre-authorized gatehouse (PDP) or Admin to write to storage", async function () {
      const tx = await storage.connect(admin).storeTelemetry("DEV_01", "0xabcd", "ipfs://vital-telemetry");
      await tx.wait();
      const records = await storage.getDeviceTelemetry("DEV_01");
      expect(records.length).to.equal(1);
      expect(records[0].deviceId).to.equal("DEV_01");
    });

    it("should allow device owner to grant, check, and revoke delegated consent", async function () {
      // Register device owned by deviceOwner
      await aa.connect(aaSigner).registerDeviceAttributes(
        "CONSENT_DEV",
        iotSensor.address,
        deviceOwner.address,
        1,
        0, // Sensor
        1, // Restricted
        "ICU",
        0,
        23,
        "temperature",
        ethers.ZeroHash,
        "0x"
      );

      // Register deviceOwner in RBAC
      const ownerRole = await rbac.DEVICE_OWNER_ROLE();
      await rbac.addUser(deviceOwner.address, ownerRole, 1, "ICU");

      // Grant consent to patient for 7 days
      await storage.connect(deviceOwner).giveConsent("CONSENT_DEV", patient.address, 7);
      expect(await storage.checkConsent("CONSENT_DEV", patient.address)).to.be.true;

      // Revoke consent
      await storage.connect(deviceOwner).revokeConsent("CONSENT_DEV", patient.address);
      expect(await storage.checkConsent("CONSENT_DEV", patient.address)).to.be.false;
    });
  });

  describe("3. BloAC 7-Attribute Model & Access Decision Logic (Roy & Ghosh Paper 2)", function () {
    before(async function () {
      // Register Doctor attributes
      await aa.connect(aaSigner).registerUserAttributes(
        "DOC_CARDIOLOGY",
        doctor.address,
        1,
        1, // Regular
        3, // Confidential
        "ICU",
        0,
        ethers.ZeroHash,
        "0x"
      );

      // Register Patient attributes (Regular, Public, Ward_B)
      const userRole = await rbac.USER_ROLE();
      await rbac.addUser(patient.address, userRole, 1, "Ward_B");
      await aa.connect(aaSigner).registerUserAttributes(
        "PATIENT_01",
        patient.address,
        1,
        1, // Regular
        0, // Public
        "Ward_B",
        0,
        ethers.ZeroHash,
        "0x"
      );

      // Register ICU Heart Monitor (Sensor, Confidential, ICU, hours 0..23)
      await aa.connect(aaSigner).registerDeviceAttributes(
        "ICU_HEART_MONITOR",
        iotSensor.address,
        deviceOwner.address,
        1,
        0, // Sensor (supports Read only)
        3, // Confidential
        "ICU",
        0,
        23,
        "vital_signs",
        ethers.ZeroHash,
        "0x"
      );

      // Register ICU Infusion Pump (Actuator, Classified, ICU, hours 8..18)
      await aa.connect(aaSigner).registerDeviceAttributes(
        "ICU_INFUSION_PUMP",
        iotActuator.address,
        deviceOwner.address,
        1,
        1, // Actuator (supports Write/Execute only)
        2, // Classified
        "ICU",
        8,
        18,
        "dosage_actuator",
        ethers.ZeroHash,
        "0x"
      );
    });

    it("should ALLOW valid same-zone regular user accessing a resource within clearance and hours", async function () {
      const session = SecureSessionChannel.generateSessionKey();
      const tx = await pdp.connect(doctor).evaluateAccessRequest(
        doctor.address,
        false,
        "ICU_HEART_MONITOR",
        0, // Read
        "vital_signs",
        0,
        12, // 12:00
        ethers.ZeroHash,
        "0x",
        session.commitment
      );
      const rc = await tx.wait();

      const event = rc.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "AccessEvaluated");

      expect(event.args.permitted).to.be.true;
      expect(event.args.tokenId).to.not.equal(ethers.ZeroHash);
    });

    it("should DENY request when user clearance is lower than device sensitivity", async function () {
      const session = SecureSessionChannel.generateSessionKey();
      // Patient has Public (0) clearance, Heart Monitor requires Confidential (3)
      const tx = await pdp.connect(patient).evaluateAccessRequest(
        patient.address,
        false,
        "ICU_HEART_MONITOR",
        0, // Read
        "vital_signs",
        0,
        12,
        ethers.ZeroHash,
        "0x",
        session.commitment
      );
      const rc = await tx.wait();

      const event = rc.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "AccessEvaluated");

      expect(event.args.permitted).to.be.false;
      expect(event.args.reason).to.include("Clearance");
    });

    it("should DENY request when action violates device capability (e.g. Write to Sensor)", async function () {
      const session = SecureSessionChannel.generateSessionKey();
      // Heart Monitor is Sensor (Read only); Doctor attempts Write (1)
      const tx = await pdp.connect(doctor).evaluateAccessRequest(
        doctor.address,
        false,
        "ICU_HEART_MONITOR",
        1, // Write
        "vital_signs",
        0,
        12,
        ethers.ZeroHash,
        "0x",
        session.commitment
      );
      const rc = await tx.wait();

      const event = rc.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "AccessEvaluated");

      expect(event.args.permitted).to.be.false;
      expect(event.args.reason).to.include("incapable");
    });

    it("should DENY request outside usual access time window", async function () {
      const userRole = await rbac.USER_ROLE();
      const specialist = signers[8];
      await rbac.addUser(specialist.address, userRole, 1, "Ward_B");
      await aa.connect(aaSigner).registerUserAttributes(
        "VISITING_SPEC",
        specialist.address,
        1,
        1, // Regular
        2, // Classified
        "Ward_B", // Cross-zone to ICU
        0,
        ethers.ZeroHash,
        "0x"
      );

      const session = SecureSessionChannel.generateSessionKey();
      // Infusion Pump access window is 8..18; test at hour 22
      const tx = await pdp.connect(specialist).evaluateAccessRequest(
        specialist.address,
        false,
        "ICU_INFUSION_PUMP",
        1, // Write
        "dosage_actuator",
        0,
        22, // 22:00 (outside window)
        ethers.ZeroHash,
        "0x",
        session.commitment
      );
      const rc = await tx.wait();

      const event = rc.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "AccessEvaluated");

      expect(event.args.permitted).to.be.false;
      expect(event.args.reason).to.include("Usual Access Time");
    });
  });

  describe("4. Dynamic Trust Scoring & DDoS Mitigation (Roy & Ghosh Paper 2)", function () {
    it("should penalize trust (-10) on failed requests and auto-blacklist at 0", async function () {
      const userRole = await rbac.USER_ROLE();
      await rbac.addUser(attacker.address, userRole, 1, "Unknown");
      await aa.connect(aaSigner).registerUserAttributes(
        "ATTACKER_BOT",
        attacker.address,
        1,
        0, // Guest
        0, // Public
        "Unknown",
        0,
        ethers.ZeroHash,
        "0x"
      );

      let u = await aa.getUserAttributes(attacker.address);
      expect(u.trustLevel).to.equal(100n);

      // Perform 10 unauthorized requests to deplete trust
      for (let i = 0; i < 10; i++) {
        await pdp.connect(attacker).evaluateAccessRequest(
          attacker.address,
          false,
          "ICU_HEART_MONITOR",
          1, // Unauthorized write to sensor
          "vital_signs",
          0,
          12,
          ethers.ZeroHash,
          "0x",
          ethers.ZeroHash
        );
      }

      u = await aa.getUserAttributes(attacker.address);
      expect(u.trustLevel).to.equal(0n);
      expect(u.blacklisted).to.be.true;

      // Further requests are immediately blocked
      const tx = await pdp.connect(attacker).evaluateAccessRequest(
        attacker.address,
        false,
        "ICU_HEART_MONITOR",
        0,
        "vital_signs",
        0,
        12,
        ethers.ZeroHash,
        "0x",
        ethers.ZeroHash
      );
      const rc = await tx.wait();
      const event = rc.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "AccessEvaluated");

      expect(event.args.permitted).to.be.false;
      expect(event.args.reason).to.include("blacklisted");
    });
  });

  describe("5. Privacy-Preserving Hidden Policy & On-Chain ZKP (Wu et al. Paper 1)", function () {
    let hiddenPolicyId;

    before(async function () {
      // Setup doctor encrypted attributes [S]_pkSigma
      const encDept = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Cardiology"))));
      const encRole = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Doctor"))));

      await aa.connect(aaSigner).setEncryptedAttributes(
        doctor.address,
        ["dept", "role"],
        [toHexBytes(encDept.T1, byteLen), toHexBytes(encRole.T1, byteLen)],
        [toHexBytes(encDept.T2, byteLen), toHexBytes(encRole.T2, byteLen)]
      );

      // Upload hidden policy [P]_pkSigma: (dept == "Cardiology" AND role == "Doctor")
      const blindDept = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Cardiology"))) + 1n);
      const blindRole = dtpkc.encrypt(BigInt(ethers.keccak256(ethers.toUtf8Bytes("Doctor"))) + 1n);

      const txUpload = await pap.connect(deviceOwner).uploadHiddenPolicy(
        "RES_CARDIO_01",
        "ICU_HEART_MONITOR",
        "Hidden EMR Policy",
        "ipfs://QmCardioStream",
        0, // ALL_AND
        ["dept", "role"],
        [toHexBytes(blindDept.T1, byteLen), toHexBytes(blindRole.T1, byteLen)],
        [toHexBytes(blindDept.T2, byteLen), toHexBytes(blindRole.T2, byteLen)],
        [0, 0]
      );
      const rcUpload = await txUpload.wait();
      const ids = await pap.getAllHiddenPolicyIds();
      hiddenPolicyId = ids[ids.length - 1];
    });

    it("should compute encrypted difference CT_result on-chain and verify ZKP on-chain", async function () {
      // Step 1: Submit hidden access request (on-chain homomorphic subtraction)
      const txReq = await pdp.connect(doctor).submitHiddenAccessRequest(hiddenPolicyId, 0);
      const rcReq = await txReq.wait();

      const reqEvent = rcReq.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "HiddenAccessRequested");

      const requestId = reqEvent.args.requestId;
      const reqData = await pdp.getHiddenRequest(requestId);
      expect(reqData.deltaT1.length).to.equal(2);

      // Step 2: Raft Assistant Coalition collaborative decryption & ZKP generation
      const ciphertexts = reqData.deltaT1.map((t1, idx) => ({
        T1: BigInt(t1),
        T2: BigInt(reqData.deltaT2[idx]),
        r: 54321n
      }));

      const collab = coordinator.collaborativeDecrypt(ciphertexts, byteLen);
      expect(collab.ptResults[0]).to.equal(1n); // Matching dept
      expect(collab.ptResults[1]).to.equal(1n); // Matching role

      // Step 3: Submit ZKP batch for on-chain verification in PDP smart contract
      const wtPerClauseHex = collab.wtPerClausePerGroup.map((gWTs) => gWTs.map((w) => toHexBytes(w, byteLen)));
      const r2sHex = collab.r2s.map((gR2s) => gR2s.map((r) => toHexBytes(r, byteLen)));
      const ptResultsArr = collab.ptResults.map((p) => Number(p));
      const session = SecureSessionChannel.generateSessionKey();

      const txDec = await pdp.submitHiddenDecryptionWithZKP(
        requestId,
        {
          wtPerClausePerGroup: wtPerClauseHex,
          challenges: collab.challenges,
          r2s: r2sHex,
          ptResults: ptResultsArr
        },
        session.commitment
      );
      const rcDec = await txDec.wait();

      const decEvent = rcDec.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "HiddenAccessDecided");

      expect(decEvent.args.authorized).to.be.true;
      expect(decEvent.args.tokenId).to.not.equal(ethers.ZeroHash);
    });

    it("should REJECT on-chain verification if a malicious assistant tampers with ZKP proof", async function () {
      const txReq = await pdp.connect(doctor).submitHiddenAccessRequest(hiddenPolicyId, 0);
      const rcReq = await txReq.wait();

      const reqEvent = rcReq.logs
        .map((l) => {
          try {
            return pdp.interface.parseLog(l);
          } catch (e) {
            return null;
          }
        })
        .find((e) => e && e.name === "HiddenAccessRequested");

      const requestId = reqEvent.args.requestId;
      const reqData = await pdp.getHiddenRequest(requestId);
      const ciphertexts = reqData.deltaT1.map((t1, idx) => ({
        T1: BigInt(t1),
        T2: BigInt(reqData.deltaT2[idx]),
        r: 54321n
      }));

      const collab = coordinator.collaborativeDecrypt(ciphertexts, byteLen);

      // Tamper with challenge hash
      const tamperedChallenges = collab.challenges.map((row) =>
        row.map(() => ethers.keccak256(ethers.toUtf8Bytes("forged_challenge")))
      );

      const wtPerClauseHex = collab.wtPerClausePerGroup.map((gWTs) => gWTs.map((w) => toHexBytes(w, byteLen)));
      const r2sHex = collab.r2s.map((gR2s) => gR2s.map((r) => toHexBytes(r, byteLen)));
      const ptResultsArr = collab.ptResults.map((p) => Number(p));

      await expect(
        pdp.submitHiddenDecryptionWithZKP(
          requestId,
          {
            wtPerClausePerGroup: wtPerClauseHex,
            challenges: tamperedChallenges,
            r2s: r2sHex,
            ptResults: ptResultsArr
          },
          ethers.ZeroHash
        )
      ).to.be.revertedWithCustomError(pdp, "InvalidZKP");
    });
  });

  describe("6. Edge-to-Edge Secure Channel Communication (Roy & Ghosh Paper 2)", function () {
    it("should establish ChaCha20-Poly1305 AEAD channel and encrypt/decrypt CoAP packets", function () {
      const session = SecureSessionChannel.generateSessionKey();
      const coapPacket = {
        type: "CON",
        code: "0.01_GET",
        messageId: 4096,
        token: "session-auth-token-123",
        uri: "/sensors/cardio",
        payload: { pulse: 72, oxygen: 99 }
      };

      const aad = doctor.address + "ICU_HEART_MONITOR";
      const encrypted = SecureSessionChannel.encryptPacket(session.key, coapPacket, aad);
      expect(encrypted.ciphertext).to.be.a("string");
      expect(encrypted.authTag).to.be.a("string");

      const decrypted = SecureSessionChannel.decryptPacket(session.key, encrypted, aad);
      expect(decrypted.payload.pulse).to.equal(72);
      expect(decrypted.payload.oxygen).to.equal(99);
    });
  });
});
