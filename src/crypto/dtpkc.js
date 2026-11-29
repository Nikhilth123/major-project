const crypto = require("crypto");

/**
 * Distributed Two Trapdoors Public-Key Cryptosystem (DT-PKC)
 * Based on Liu et al. (2016) & Wu et al. (FGCS 2023) Section 3.2.
 *
 * Implements:
 * - Key Generation: N = p*q, N^2, generator g in Z*_{N^2},
 *   weak private keys theta_i for M assistant groups,
 *   public keys h_i = g^{theta_i} mod N^2,
 *   joint public key h_Sigma = g^{sum theta_i} mod N^2 = prod h_i mod N^2.
 * - Encryption: [m]_{pk_Sigma} = (T_1, T_2) where
 *   T_1 = (1 + m*N) * (h_Sigma)^r mod N^2
 *   T_2 = g^r mod N^2
 * - Additive Homomorphism:
 *   [m1 + m2] = [m1] * [m2] = (T1_a * T1_b mod N^2, T2_a * T2_b mod N^2)
 *   [-m] = ([m])^{N-1} mod N^2
 *   [m1 - m2] = [m1] * [-m2] mod N^2
 * - Distributed Decryption:
 *   Each party i computes partial decryption: WT^(i) = (T_2)^{theta_i} mod N^2
 *   Aggregated WT = prod_{i=1}^M WT^(i) mod N^2
 *   Plaintext m = L(T_1 * (WT)^{-1} mod N^2) where L(u) = (u - 1) / N
 */

function modPow(base, exp, mod) {
  base = ((base % mod) + mod) % mod;
  exp = BigInt(exp);
  let res = 1n;
  while (exp > 0n) {
    if (exp & 1n) res = (res * base) % mod;
    base = (base * base) % mod;
    exp >>= 1n;
  }
  return res;
}

function modInverse(a, m) {
  a = ((a % m) + m) % m;
  let [m0, y, x] = [m, 0n, 1n];
  if (m === 1n) return 0n;
  while (a > 1n) {
    let q = a / m;
    let t = m;
    m = a % m;
    a = t;
    t = y;
    y = x - q * y;
    x = t;
  }
  if (x < 0n) x += m0;
  return x;
}

function gcd(a, b) {
  while (b !== 0n) {
    let t = b;
    b = a % b;
    a = t;
  }
  return a >= 0n ? a : -a;
}

function isProbablePrime(n, k = 16) {
  if (n <= 1n) return false;
  if (n <= 3n) return true;
  if ((n & 1n) === 0n) return false;

  let d = n - 1n;
  let s = 0n;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s += 1n;
  }

  for (let i = 0; i < k; i++) {
    // Random a in [2, n - 2]
    const byteLen = Math.ceil(n.toString(16).length / 2);
    let a;
    do {
      const buf = crypto.randomBytes(byteLen);
      a = BigInt("0x" + buf.toString("hex")) % (n - 3n) + 2n;
    } while (a < 2n || a >= n - 1n);

    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;

    let composite = true;
    for (let r = 1n; r < s; r++) {
      x = (x * x) % n;
      if (x === n - 1n) {
        composite = false;
        break;
      }
    }
    if (composite) return false;
  }
  return true;
}

function generatePrime(bits) {
  const bytes = Math.ceil(bits / 8);
  while (true) {
    const buf = crypto.randomBytes(bytes);
    // Ensure highest 2 bits and lowest bit are 1
    buf[0] |= 0xc0;
    buf[bytes - 1] |= 0x01;
    const candidate = BigInt("0x" + buf.toString("hex"));
    if (isProbablePrime(candidate)) {
      return candidate;
    }
  }
}

class DTPKC {
  /**
   * Initializes DT-PKC system with given bit length and number of assistant groups.
   * bits: default 256 for fast benchmarking & demo, or 512 for standard.
   */
  constructor(bits = 256, numGroups = 3) {
    this.bits = bits;
    this.numGroups = numGroups;
    this.setup();
  }

  setup() {
    const halfBits = Math.floor(this.bits / 2);
    this.p = generatePrime(halfBits);
    do {
      this.q = generatePrime(halfBits);
    } while (this.q === this.p);

    this.N = this.p * this.q;
    this.N2 = this.N * this.N;

    // Generator g in Z*_{N^2}: g = (1 + N) or standard Liu et al. generator g = (1 + N)^a mod N^2
    // Using g = 1 + N gives L(g^k mod N^2) = k mod N, which satisfies additive Paillier properties cleanly.
    // Or Liu et al: random a, g = -a^(2N) mod N^2.
    // We choose random a in [2, N - 1] with gcd(a, N) = 1, g = (a * a * N + 1 + N) % N2 or standard:
    let a;
    do {
      a = BigInt("0x" + crypto.randomBytes(16).toString("hex")) % this.N + 2n;
    } while (gcd(a, this.N) !== 1n);
    this.g = (1n + this.N) % this.N2; // Standard Paillier / DT-PKC generator

    // Generate weak private key theta_i for each assistant group
    this.assistantKeys = [];
    let sumTheta = 0n;
    const maxTheta = this.N / 4n;

    for (let i = 0; i < this.numGroups; i++) {
      const buf = crypto.randomBytes(Math.ceil(this.N.toString(16).length / 2));
      const theta_i = (BigInt("0x" + buf.toString("hex")) % (maxTheta - 2n)) + 2n;
      const h_i = modPow(this.g, theta_i, this.N2);
      this.assistantKeys.push({
        groupId: i,
        theta_i: theta_i,
        h_i: h_i
      });
      sumTheta += theta_i;
    }

    this.sumTheta = sumTheta;
    // Joint public key h_Sigma = g^{sum theta_i} mod N^2
    this.h_Sigma = modPow(this.g, this.sumTheta, this.N2);
  }

  getPublicParams() {
    return {
      N: this.N,
      N2: this.N2,
      g: this.g,
      h_Sigma: this.h_Sigma,
      assistantPublicKeys: this.assistantKeys.map((k) => k.h_i),
      bitLength: this.bits
    };
  }

  encrypt(m, r = null) {
    m = BigInt(m) % this.N;
    if (m < 0n) m += this.N;

    const maxR = this.N / 4n;
    if (!r) {
      const buf = crypto.randomBytes(Math.ceil(this.N.toString(16).length / 2));
      r = (BigInt("0x" + buf.toString("hex")) % (maxR - 2n)) + 2n;
    } else {
      r = BigInt(r);
    }

    // T_1 = (1 + m*N) * (h_Sigma)^r mod N^2
    const onePlusMN = (1n + m * this.N) % this.N2;
    const hPowR = modPow(this.h_Sigma, r, this.N2);
    const T1 = (onePlusMN * hPowR) % this.N2;

    // T_2 = g^r mod N^2
    const T2 = modPow(this.g, r, this.N2);

    return { T1, T2, r };
  }

  // Homomorphic addition: [m1 + m2] = [m1] * [m2]
  add(c1, c2) {
    return {
      T1: (c1.T1 * c2.T1) % this.N2,
      T2: (c1.T2 * c2.T2) % this.N2
    };
  }

  // Homomorphic negation: [-m] = [m]^{N-1} mod N^2
  negate(c) {
    const exp = this.N - 1n;
    return {
      T1: modPow(c.T1, exp, this.N2),
      T2: modPow(c.T2, exp, this.N2)
    };
  }

  // Homomorphic difference: [m1 - m2] = [m1] * [-m2] mod N^2
  subtract(c1, c2) {
    return this.add(c1, this.negate(c2));
  }

  // Partial decryption calculated by assistant party i: WT^(i) = (T_2)^{theta_i} mod N^2
  partialDecrypt(T2, theta_i) {
    return modPow(T2, theta_i, this.N2);
  }

  // Aggregates all partial decryptions: WT = prod_{i=1}^M WT^(i) mod N^2
  aggregateWT(wtArray) {
    let wt = 1n;
    for (const partial of wtArray) {
      wt = (wt * BigInt(partial)) % this.N2;
    }
    return wt;
  }

  // Final decryption: m = L(T1 * WT^{-1} mod N^2) where L(x) = (x - 1) / N
  decryptWithWT(T1, wt) {
    const wtInv = modInverse(wt, this.N2);
    const ratio = (BigInt(T1) * wtInv) % this.N2;
    // L(ratio) = (ratio - 1) / N
    const m = (ratio - 1n) / this.N;
    return m % this.N;
  }

  decrypt(c) {
    const wtArray = this.assistantKeys.map((k) => this.partialDecrypt(c.T2, k.theta_i));
    const wt = this.aggregateWT(wtArray);
    return this.decryptWithWT(c.T1, wt);
  }
}

/**
 * Helper to convert BigInt to hex string with exact byte width
 */
function toHexBytes(bn, byteLen) {
  let hex = bn.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const targetChars = byteLen * 2;
  if (hex.length < targetChars) {
    hex = "0".repeat(targetChars - hex.length) + hex;
  }
  return "0x" + hex;
}

module.exports = {
  DTPKC,
  modPow,
  modInverse,
  gcd,
  toHexBytes
};
