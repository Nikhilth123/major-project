const { ethers } = require("ethers");
const { modPow, toHexBytes } = require("./dtpkc");

/**
 * Chaum-Pedersen Zero-Knowledge Proof Protocol for DT-PKC Partial Decryption
 * Based on Wu et al. (FGCS 2023) Section 5.2.4 & DLEQ(g, h_i; T_2, WT^(i)):
 * Proves that log_g(h_i) == log_{T_2}(WT^(i)) == theta_i without revealing theta_i.
 */

function computeChallenge(g, hi, Ti2, WTi, T1, T3, byteLen) {
  const gHex = toHexBytes(BigInt(g), byteLen);
  const hiHex = toHexBytes(BigInt(hi), byteLen);
  const Ti2Hex = toHexBytes(BigInt(Ti2), byteLen);
  const WTiHex = toHexBytes(BigInt(WTi), byteLen);
  const T1Hex = toHexBytes(BigInt(T1), byteLen);
  const T3Hex = toHexBytes(BigInt(T3), byteLen);

  const packed = ethers.solidityPacked(
    ["bytes", "bytes", "bytes", "bytes", "bytes", "bytes"],
    [gHex, hiHex, Ti2Hex, WTiHex, T1Hex, T3Hex]
  );
  return ethers.keccak256(packed);
}

class ZKPProver {
  /**
   * Generates non-interactive proof = (challengeHex, r2)
   */
  static generateProof(params, groupKey, ciphertext, WTi) {
    const { g, N2, byteLen } = params;
    const { h_i, theta_i } = groupKey;
    const Ti2 = ciphertext.T2;

    // v is chosen sufficiently large so that v > c * theta_i is always positive
    // c is 256-bit, theta_i < N/4 (<= 512-bit). We pick shift of 2^800
    const randomShift = 2n ** 800n;
    const randBuf = ethers.randomBytes(32);
    const v = randomShift + BigInt(ethers.hexlify(randBuf));

    const T1 = modPow(g, v, N2);
    const T3 = modPow(Ti2, v, N2);

    const challengeHex = computeChallenge(g, h_i, Ti2, WTi, T1, T3, byteLen);
    const c = BigInt(challengeHex);

    // Response r2 = v - c * theta_i (always > 0)
    const r2 = v - c * BigInt(theta_i);

    return {
      challengeHex,
      c,
      r2,
      T1,
      T3
    };
  }
}

class ZKPVerifier {
  static verifyProof(params, hi, Ti2, WTi, proof) {
    const { g, N2, byteLen } = params;
    const { challengeHex, r2 } = proof;
    const c = BigInt(challengeHex);

    // T1' = g^{r2} * h_i^c mod N^2
    const gPowR2 = modPow(g, r2, N2);
    const hiPowC = modPow(hi, c, N2);
    const T1Prime = (gPowR2 * hiPowC) % N2;

    // T3' = Ti2^{r2} * WTi^c mod N^2
    const Ti2PowR2 = modPow(Ti2, r2, N2);
    const WTiPowC = modPow(WTi, c, N2);
    const T3Prime = (Ti2PowR2 * WTiPowC) % N2;

    const computedChallenge = computeChallenge(g, hi, Ti2, WTi, T1Prime, T3Prime, byteLen);
    return {
      isValid: computedChallenge.toLowerCase() === challengeHex.toLowerCase(),
      computedChallenge,
      T1Prime,
      T3Prime
    };
  }
}

module.exports = {
  ZKPProver,
  ZKPVerifier,
  computeChallenge
};
