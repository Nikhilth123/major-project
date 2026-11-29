const { ethers } = require("ethers");
const { SecureSessionChannel } = require("../crypto/sessionChannel");

/**
 * Edge Gateway & PEP (Policy Enforcement Point) Service (Roy & Ghosh Paper 2, Wang et al. Paper 3)
 *
 * Implements:
 * - Off-chain Attribute Authority (AA) signing and hash anchor generation:
 *   H(A) = keccak256(attrTuple), Sig_AA = signMessage(H(A))
 * - PEP Client: Translates Natural Access Requests (NAR) to Attribute Access Requests (AAR)
 * - Interacts with on-chain PDP for decision enforcement
 * - Post-authorization secure CoAP/ChaCha20-Poly1305 session establishment
 */
class EdgeGatewayService {
  constructor(aaWallet, pdpContract, storageContract) {
    this.aaWallet = aaWallet;
    this.pdpContract = pdpContract;
    this.storageContract = storageContract;
    this.activeSessions = new Map(); // tokenId -> sessionInfo
  }

  /**
   * AA Off-chain Service: Computes attribute hash H(A) and digital signature Sig_AA
   */
  async anchorAttributeData(entityAddress, attributeData) {
    const rawString = JSON.stringify(attributeData);
    const attrHash = ethers.keccak256(ethers.toUtf8Bytes(rawString));
    const signature = await this.aaWallet.signMessage(ethers.getBytes(attrHash));

    return {
      entityAddress,
      rawString,
      attrHash,
      signature,
      signer: this.aaWallet.address,
      timestamp: Math.floor(Date.now() / 1000)
    };
  }

  /**
   * PEP Client (Algorithm 1 / Algorithm 4 in Papers):
   * Receives incoming access request, handles PDP on-chain evaluation,
   * generates ChaCha20 session key, and returns encrypted session token packet.
   */
  async handleAccessRequest({
    requesterSigner,
    isDeviceRequester = false,
    deviceId,
    action = 0, // 0: Read, 1: Write, 2: Execute
    requestedResource = "telemetry",
    logicalHour = 12,
    logicalTime = 0,
    offchainAttrHash = ethers.ZeroHash,
    aaSignature = "0x"
  }) {
    // Generate fresh session key and commitment
    const session = SecureSessionChannel.generateSessionKey();

    // Call on-chain PDP evaluation
    const tx = await this.pdpContract.connect(requesterSigner).evaluateAccessRequest(
      requesterSigner.address,
      isDeviceRequester,
      deviceId,
      action,
      requestedResource,
      logicalTime,
      logicalHour,
      offchainAttrHash,
      aaSignature,
      session.commitment
    );

    const receipt = await tx.wait();

    // Parse AccessEvaluated event
    const event = receipt.logs
      .map((log) => {
        try {
          return this.pdpContract.interface.parseLog(log);
        } catch (e) {
          return null;
        }
      })
      .find((e) => e && e.name === "AccessEvaluated");

    const permitted = event ? event.args.permitted : false;
    const reason = event ? event.args.reason : "Evaluation completed";
    const tokenId = event ? event.args.tokenId : ethers.ZeroHash;

    if (!permitted) {
      return {
        permitted: false,
        reason,
        gasUsed: receipt.gasUsed.toString(),
        receipt
      };
    }

    // Cache active session
    this.activeSessions.set(tokenId, {
      tokenId,
      deviceId,
      requester: requesterSigner.address,
      sessionKey: session.key,
      sessionKeyHex: session.keyHex,
      commitment: session.commitment,
      createdAt: Date.now()
    });

    // Create encrypted CoAP acknowledgment containing session payload
    const coapAck = {
      type: "ACK",
      code: "2.05_CONTENT",
      messageId: Math.floor(Math.random() * 65535),
      token: tokenId,
      payload: {
        status: "AUTHORIZED",
        deviceId,
        accessGranted: true,
        expiresInSeconds: 3600
      }
    };

    const encryptedAck = SecureSessionChannel.encryptPacket(
      session.key,
      coapAck,
      requesterSigner.address + deviceId
    );

    return {
      permitted: true,
      reason,
      tokenId,
      sessionKeyHex: session.keyHex,
      commitment: session.commitment,
      encryptedAck,
      gasUsed: receipt.gasUsed.toString(),
      receipt
    };
  }

  /**
   * Exchanges encrypted telemetry data across an established secure edge channel.
   */
  exchangeEdgeData(tokenId, coapRequest, aad) {
    const session = this.activeSessions.get(tokenId);
    if (!session) {
      throw new Error(`Session for token ${tokenId} not found or expired`);
    }

    const encrypted = SecureSessionChannel.encryptPacket(session.sessionKey, coapRequest, aad);
    const decrypted = SecureSessionChannel.decryptPacket(session.sessionKey, encrypted, aad);

    return {
      encrypted,
      decrypted,
      verified: true
    };
  }
}

module.exports = {
  EdgeGatewayService
};
