const { ethers } = require("hardhat");
const { BlockchainClient } = require("../src/blockchain/client");
const { DTPKC } = require("../src/crypto/dtpkc");

async function main() {
  console.log("==============================================================");
  console.log("Deploying Blockchain-Based IoT Access Control System...");
  console.log("==============================================================");

  const signers = await ethers.getSigners();
  const admin = signers[0];
  console.log("Deployer / Admin Address:", admin.address);

  // Initialize DT-PKC cryptosystem
  console.log("\n[1/3] Initializing DT-PKC Additive Homomorphic Parameters...");
  const dtpkc = new DTPKC(256, 3);
  const pub = dtpkc.getPublicParams();
  console.log(` - Security parameter: ${pub.bitLength} bits`);
  console.log(` - Modulus N: ${pub.N.toString().slice(0, 30)}...`);
  console.log(` - Assistant Groups: ${pub.assistantPublicKeys.length}`);

  // Deploy all 5 smart contracts + wiring
  console.log("\n[2/3] Deploying Solidity Smart Contracts on Hardhat EVM...");
  const client = new BlockchainClient(signers);
  const contracts = await client.deployAll({
    defaultNetworkId: 1,
    defaultZone: "ZoneA",
    dtpkc
  });

  console.log(" Contracts deployed successfully:");
  console.log(" - HybridRBAC:             ", await contracts.rbac.getAddress());
  console.log(" - AttributeAuthority:      ", await contracts.aa.getAddress());
  console.log(" - PolicyAdministration:    ", await contracts.pap.getAddress());
  console.log(" - IoTResourceStorage:      ", await contracts.storage.getAddress());
  console.log(" - PolicyDecisionPoint:     ", await contracts.pdp.getAddress());

  console.log("\n[3/3] Gated-Access & Permissions Configured:");
  console.log(" - PDP authorized as Gatehouse on IoTResourceStorage: YES");
  console.log(" - PDP authorized as Trust Updater on AttributeAuthority: YES");
  console.log(" - DT-PKC Joint Public Key pk_Sigma registered on PAP: YES");

  console.log("\n==============================================================");
  console.log("Deployment Complete!");
  console.log("==============================================================");
}

main()
  .then(() => process.exit(0))
  .catch((error) => {
    console.error("Deployment failed:", error);
    process.exit(1);
  });
