const { ethers } = require("hardhat");
const { toHexBytes } = require("../crypto/dtpkc");

/**
 * Unified Blockchain Client & Deployment Orchestrator
 * Connects, deploys, and wires all 5 smart contracts + BigIntModMath library.
 */
class BlockchainClient {
  constructor(signers) {
    this.signers = signers;
    this.admin = signers[0];
    this.contracts = {};
  }

  static async init() {
    const signers = await ethers.getSigners();
    return new BlockchainClient(signers);
  }

  async deployAll({
    defaultNetworkId = 1,
    defaultZone = "ZoneA",
    dtpkc = null
  } = {}) {
    // 1. Deploy HybridRBAC
    const HybridRBAC = await ethers.getContractFactory("HybridRBAC", this.admin);
    const rbac = await HybridRBAC.deploy(this.admin.address, defaultNetworkId, defaultZone);
    await rbac.waitForDeployment();

    // 2. Deploy AttributeAuthority
    const AttributeAuthority = await ethers.getContractFactory("AttributeAuthority", this.admin);
    const aa = await AttributeAuthority.deploy(await rbac.getAddress());
    await aa.waitForDeployment();

    // 3. Deploy PolicyAdministration (PAP)
    const PolicyAdministration = await ethers.getContractFactory("PolicyAdministration", this.admin);
    const pap = await PolicyAdministration.deploy(await rbac.getAddress(), await aa.getAddress());
    await pap.waitForDeployment();

    // 4. Deploy IoTResourceStorage
    const IoTResourceStorage = await ethers.getContractFactory("IoTResourceStorage", this.admin);
    const storage = await IoTResourceStorage.deploy(await rbac.getAddress(), await aa.getAddress());
    await storage.waitForDeployment();

    // 5. Deploy PolicyDecisionPoint (PDP)
    const PolicyDecisionPoint = await ethers.getContractFactory("PolicyDecisionPoint", this.admin);
    const pdp = await PolicyDecisionPoint.deploy(
      await rbac.getAddress(),
      await aa.getAddress(),
      await pap.getAddress(),
      await storage.getAddress()
    );
    await pdp.waitForDeployment();

    // 6. Gated-Access Wiring (Baradia & Jain Paper 4 & Roy & Ghosh Paper 2)
    // Authorize PDP as gatehouse in IoTResourceStorage
    const txAuth = await storage.authorizeContract(await pdp.getAddress(), true);
    await txAuth.wait();

    // Authorize PDP in AttributeAuthority to update Trust Scores
    const txPDP = await aa.setPDPContract(await pdp.getAddress());
    await txPDP.wait();

    // 7. Configure DT-PKC Coalition Parameters (Wu et al. Paper 1) if provided
    if (dtpkc) {
      const pub = dtpkc.getPublicParams();
      const byteLen = Math.ceil(pub.N2.toString(16).length / 2);

      const NBytes = toHexBytes(pub.N, Math.ceil(pub.N.toString(16).length / 2));
      const N2Bytes = toHexBytes(pub.N2, byteLen);
      const gBytes = toHexBytes(pub.g, byteLen);
      const hSumBytes = toHexBytes(pub.h_Sigma, byteLen);
      const groupPubKeys = pub.assistantPublicKeys.map((k) => toHexBytes(k, byteLen));

      const txParams = await pap.setDTPKCSystemParams(
        NBytes,
        N2Bytes,
        gBytes,
        hSumBytes,
        pub.bitLength,
        groupPubKeys
      );
      await txParams.wait();
    }

    this.contracts = {
      rbac,
      aa,
      pap,
      storage,
      pdp
    };

    return this.contracts;
  }
}

module.exports = {
  BlockchainClient
};
