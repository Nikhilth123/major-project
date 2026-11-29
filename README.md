# Blockchain-Based Access Control System for IoT Devices

A comprehensive, production-grade Major Project synthesizing four state-of-the-art research papers into a unified, privacy-preserving, auditable, and resilient decentralized access management framework for the Internet of Things (IoT).

Implemented using **Solidity (EVM Smart Contracts on Hardhat)** and **JavaScript (Node.js, BigInt Cryptography, Express.js REST API & Interactive Web Dashboard)**.

---

## 1. Research Papers Synthesized

| Research Paper | Core Contributions | Code Implementation in This Project |
|---|---|---|
| **Wu et al. (FGCS 2023)**<br>*A blockchain based access control scheme with hidden policy and attribute* | • Additive homomorphic DT-PKC cryptosystem<br>• $[H(val)+1]$ policy blinding<br>• Raft-like assistant node consensus<br>• Zero-Knowledge Proof $PK\{(r, \theta_i)\}$ on-chain verification | • `contracts/BigIntModMath.sol` (EVM precompile `0x05`)<br>• `contracts/PolicyDecisionPoint.sol`<br>• `src/crypto/dtpkc.js`<br>• `src/crypto/zkp.js`<br>• `src/consensus/raftAssistant.js` |
| **Roy & Ghosh (JISA 2024)**<br>*BloAC: A blockchain-based secure access control management for IoT* | • Edge-hosted P2P architecture<br>• 7 User Attributes & 7 Device Attributes<br>• User-to-Device (Alg 1) & Device-to-Device (Alg 2)<br>• Linear Trust updates (+5/-10) & DDoS auto-blocking<br>• ChaCha20-Poly1305 edge channel | • `contracts/AttributeAuthority.sol`<br>• `contracts/PolicyDecisionPoint.sol`<br>• `src/crypto/sessionChannel.js`<br>• `src/edge/edgeGateway.js` |
| **Wang et al. (CCSB 2022)**<br>*A distributed ABAC access control scheme based on blockchain (BB-ABAC)* | • Modular AA, PAP, and PDP contract separation<br>• Off-chain attribute storage with on-chain hash & ECDSA signature anchoring<br>• Dynamic blacklisting ($GT < GT_{min}$)<br>• Capability Access Tokens ($Token = Enc_{pk}(token)$) | • `contracts/AttributeAuthority.sol`<br>• `contracts/PolicyAdministration.sol`<br>• `contracts/PolicyDecisionPoint.sol` |
| **Baradia & Jain (ACROSET 2026)**<br>*Secure and Dynamic Role-based Access Control Mechanism in HIoT* | • OpenZeppelin `AccessControl` + custom `isActive` flag<br>• Real-time activation/suspension without role revocation<br>• Zero-trust "Gated-Access" pattern for storage<br>• Time-bound patient/owner consent delegation | • `contracts/HybridRBAC.sol`<br>• `contracts/IoTResourceStorage.sol` |

---

## 2. System Architecture

```
                      +-------------------------------------------------------------+
                      |                 INTERACTIVE WEB DASHBOARD                   |
                      |   (Entities, RBAC Toggles, Access Studio, Hidden ZKP, Log)  |
                      +------------------------------+------------------------------+
                                                     |
                                            HTTP / JSON-RPC
                                                     |
                      +------------------------------v------------------------------+
                      |             EXPRESS.JS REST API & PEP GATEWAY               |
                      |   • Off-chain AA Signing  • CoAP ChaCha20-Poly1305 AEAD     |
                      |   • Raft Coalition Coordinator (Leader Failover Simulation) |
                      +------------------------------+------------------------------+
                                                     |
                                             ethers.js / Hardhat
                                                     |
+====================================================v====================================================+
|                                    SOLIDITY SMART CONTRACTS LAYER                                       |
|                                                                                                         |
|  +------------------------+  +------------------------+  +--------------------------------------------+ |
|  |     HybridRBAC.sol     |  | AttributeAuthority.sol |  |         PolicyAdministration.sol           | |
|  | • OpenZeppelin roles   |  | • 7 User Attributes    |  | • Structured ABAC rules                    | |
|  | • Dynamic isActive flag|  | • 7 Device Attributes  |  | • Hidden Policy clauses [P]_pkSigma        | |
|  | • checkUserRole()      |  | • On-chain Hash Anchor |  | • DT-PKC Coalition Parameters (N, g, h_i)  | |
|  | • Suspend / Reactivate |  | • Trust Scoring (+5/-10|  +---------------------+----------------------+ |
|  +-----------+------------+  +-----------+------------+                        |                        |
|              |                           |                                     |                        |
|              +-------------------+       |       +-----------------------------+                        |
|                                  |       |       |                                                      |
|                               +--v-------v-------v---+                                                  |
|                               | PolicyDecisionPoint  |                                                  |
|                               | • U2D & D2D ABAC     |                                                  |
|                               | • On-chain CT_result |                                                  |
|                               | • EVM 0x05 ZKP Verify|                                                  |
|                               | • Capability Tokens  |                                                  |
|                               +----------+-----------+                                                  |
|                                          |                                                              |
|                                 (Authorized Gatehouse)                                                  |
|                                          |                                                              |
|                               +----------v-----------+                                                  |
|                               | IoTResourceStorage   |                                                  |
|                               | • Gated Zero-Trust   |                                                  |
|                               | • Telemetry Hashes   |                                                  |
|                               | • Delegated Consent  |                                                  |
|                               +----------------------+                                                  |
+=========================================================================================================+
```

---

## 3. Directory Structure

```
newmajor project/
├── package.json                   # Dependencies: @openzeppelin/contracts, hardhat, ethers, express
├── hardhat.config.js              # Solidity 0.8.24 compiler with optimizer & viaIR
├── README.md                      # Comprehensive project guide and documentation
├── contracts/
│   ├── HybridRBAC.sol             # Dynamic RBAC with isActive flag (Paper 4)
│   ├── AttributeAuthority.sol     # 7 User & Device attributes, AA hash anchors, Trust scoring (Papers 2 & 3)
│   ├── PolicyAdministration.sol   # PAP for structured policies & blinded hidden policies (Papers 1, 2, 3)
│   ├── BigIntModMath.sol          # EVM precompile 0x05 arbitrary-precision modexp & mulmod (Paper 1)
│   ├── IoTResourceStorage.sol     # Zero-trust gated-access storage & owner consent (Paper 4)
│   └── PolicyDecisionPoint.sol    # Unified decision point: ABAC, Trust, Tokens & on-chain ZKP (Papers 1-4)
├── src/
│   ├── crypto/
│   │   ├── dtpkc.js               # Additive homomorphic DT-PKC cryptosystem in BigInt
│   │   ├── zkp.js                 # Zero-Knowledge Proof protocol PK{(r, theta_i)} prover & verifier
│   │   └── sessionChannel.js      # ChaCha20-Poly1305 AEAD edge channel with CoAP framing
│   ├── consensus/
│   │   └── raftAssistant.js       # Raft leader election, failover & multi-group decryption coordinator
│   ├── edge/
│   │   └── edgeGateway.js         # Edge PEP gateway & AA off-chain signing service
│   ├── blockchain/
│   │   └── client.js              # Unified Hardhat/ethers deployment & contract wiring
│   └── server.js                  # Express.js REST API + interactive Web Dashboard server
├── public/
│   ├── index.html                 # Modern web UI for Major Project viva & live demonstration
│   ├── styles.css                 # Dark-mode dashboard stylesheet
│   └── app.js                     # Dashboard frontend client
├── scripts/
│   ├── deploy.js                  # Hardhat deployment script for all 5 contracts
│   └── simulate.js                # Full CLI simulation and benchmark suite
└── test/
    └── AccessControl.test.js      # Comprehensive Mocha/Chai test suite (all papers covered)
```

---

## 4. Key Mathematical & Algorithmic Foundations

### A. Privacy-Preserving DT-PKC & On-Chain ZKP (Wu et al. 2023)
1. **Public Key Parameters**: $N = p \cdot q$, $N^2$, generator $g \in \mathbb{Z}^*_{N^2}$, assistant group weak private keys $\theta_i$, joint public key $h_\Sigma = g^{\sum_{i=1}^M \theta_i} \bmod N^2$.
2. **Policy Blinding**: To prevent assistant nodes from learning the policy, Data Owners add constant $1$:
   $$[P]_{pk_\Sigma} = [H(value) + 1]_{pk_\Sigma} = ((1 + (H(value)+1)N)h_\Sigma^r \bmod N^2, g^r \bmod N^2)$$
3. **Attribute Certificate**: User attributes are certified as $[S]_{pk_\Sigma} = [H(value)]_{pk_\Sigma}$.
4. **On-Chain Homomorphic Difference**: The smart contract calculates:
   $$CT_{result} = [P]_{pk_\Sigma} \cdot ([S]_{pk_\Sigma})^{N-1} \bmod N^2 = [H(val_p) + 1 - H(val_s)]_{pk_\Sigma}$$
   If attributes match ($H(val_p) = H(val_s)$), the plaintext is exactly **$1$**.
5. **On-Chain Zero-Knowledge Proof**: Each assistant group leader proves honest decryption $WT^{(i)} = T_2^{\theta_i} \bmod N^2$ via non-interactive Schnorr proof $(c, r_1, r_2)$:
   $$T_1' = g^{r_2} h_i^c \bmod N^2, \quad T_2' = g^{r_1} T_{i,2}^c \bmod N^2, \quad T_3' = T_{i,2}^{r_2} (WT^{(i)})^c \bmod N^2$$
   $$c' = \text{keccak256}(g, h_i, T_{i,2}, WT^{(i)}, T_1', T_2', T_3') \stackrel{?}{=} c$$
   Verified directly in `PolicyDecisionPoint.sol` via EVM precompile `0x05`.

### B. BloAC 7-Attribute Model & Dynamic Trust (Roy & Ghosh 2024)
- **7 User Attributes**: `User ID`, `Network ID`, `User Level` (Admin > Regular > Guest), `Access Sensitivity Level` (Confidential > Classified > Restricted > Public), `Zone`, `Validity` (timestamp for Guests), `Trust Level` (0 to 100).
- **7 Device Attributes**: `Device ID`, `Network ID`, `Type` (Sensor, Actuator, Both), `Sensitivity Level`, `Zone`, `Usual Access Time` (start/end hour), `Trust Level`.
- **Dynamic Trust Scoring**:
  - Valid access request: $+5$ trust (capped at 100).
  - Failed/unauthorized request: $-10$ trust.
  - When trust reaches $0$, user/device is **automatically blacklisted** to thwart DDoS and brute-force attacks.

### C. Dynamic Gated RBAC (Baradia & Jain 2026)
- **Dynamic `isActive` Flag**: Enables administrative suspension of users (e.g., leave, rotation) in $O(1)$ without deleting or revoking cryptographic role credentials.
- **Zero-Trust Gated Storage**: `IoTResourceStorage.sol` restricts state changes strictly to pre-authorized gatehouse contracts via `onlyAuthorized`, preventing direct manipulation and contract-call spoofing.

---

## 5. Getting Started & Execution

### Prerequisites
- Node.js (v18, v20, or v24)
- npm

### Step 1: Install Dependencies
```bash
npm install
```

### Step 2: Compile Smart Contracts
```bash
npx hardhat compile
```
*Compiles all 5 Solidity contracts and BigIntModMath with optimizer runs 200 and viaIR enabled.*

### Step 3: Run Unit & Integration Tests
```bash
npx hardhat test
```
*Executes all test cases covering Hybrid RBAC, Gated Storage, BloAC 7-attributes, dynamic trust penalties, DT-PKC homomorphic computation, and on-chain ZKP verification.*

### Step 4: Run End-to-End Simulation & Benchmark
```bash
npx hardhat run scripts/simulate.js
```
*Outputs detailed execution logs, security attack simulations, and gas consumption tables for your presentation.*

### Step 5: Start the Web Dashboard
```bash
npm start
```
Open **`http://localhost:3000`** in your browser to interact with the live graphical dashboard.

---

## 6. Viva & Project Defense Guide

1. **Why use blockchain instead of centralized access control?**
   - Eliminates single points of failure (SPoF) and insider tampering. Provides an immutable, cryptographically verifiable audit trail.
2. **How is privacy preserved if blockchains are public?**
   - By implementing Wu et al.'s additive homomorphic DT-PKC. Both the access policy and user attributes remain encrypted on-chain. The smart contract performs computation directly on ciphertexts, and multi-party assistant nodes partially decrypt differences without exposing underlying attributes or policy rules.
3. **How does the system prevent dishonest assistant nodes from fabricating decryption results?**
   - Each assistant node must provide a Zero-Knowledge Proof $PK\{(r, \theta_i)\}$. The smart contract verifies $c' == c$ on-chain before accepting any partial decryption.
4. **How are IoT edge constraints addressed?**
   - Heavy raw sensory data remains off-chain (stored in edge nodes or IPFS); only cryptographic hashes and commitments are stored on-chain. Post-authorization sessions use lightweight ChaCha20-Poly1305 AEAD.
5. **How does the system defend against DDoS attacks?**
   - Through Roy & Ghosh's linear trust penalty mechanism. Malicious flooded requests rapidly deplete trust score; upon reaching zero, the entity is auto-blacklisted at the smart contract level.
