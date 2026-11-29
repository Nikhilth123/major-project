// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title BigIntModMath
 * @notice Arbitrary-precision modular arithmetic (modexp & mulmod) using EVM precompile 0x05.
 * @dev Used for on-chain DT-PKC homomorphic subtraction and Schnorr-like ZKP verification
 *      (Wu et al., FGCS 2023) over 512/1024-bit moduli N^2.
 */
library BigIntModMath {
    error ModExpFailed();
    error InvalidModulus();

    /**
     * @notice Computes (base ^ exp) mod modulus via EVM precompile 0x05.
     * @return result Big-endian byte array of exact length `modulus.length`.
     */
    function modExp(
        bytes memory base,
        bytes memory exp,
        bytes memory modulus
    ) internal view returns (bytes memory result) {
        uint256 baseLen = base.length;
        uint256 expLen = exp.length;
        uint256 modLen = modulus.length;
        if (modLen == 0) revert InvalidModulus();

        bytes memory input = abi.encodePacked(baseLen, expLen, modLen, base, exp, modulus);
        result = new bytes(modLen);

        bool success;
        assembly ("memory-safe") {
            success := staticcall(gas(), 0x05, add(input, 32), mload(input), add(result, 32), modLen)
        }
        if (!success) revert ModExpFailed();
    }

    /**
     * @notice Pads a big-endian byte array on the left with zeros to `targetLen`.
     */
    function padLeft(bytes memory data, uint256 targetLen) internal pure returns (bytes memory out) {
        if (data.length == targetLen) return data;
        if (data.length > targetLen) {
            // Strip leading zeros if possible; otherwise revert
            uint256 offset = data.length - targetLen;
            for (uint256 i = 0; i < offset; i++) {
                require(data[i] == 0, "BigInt: overflow");
            }
            out = new bytes(targetLen);
            for (uint256 i = 0; i < targetLen; i++) {
                out[i] = data[offset + i];
            }
            return out;
        }
        out = new bytes(targetLen);
        uint256 pad = targetLen - data.length;
        for (uint256 i = 0; i < data.length; i++) {
            out[pad + i] = data[i];
        }
    }

    function _cmp(bytes memory a, bytes memory b) private pure returns (int8) {
        uint256 len = a.length;
        for (uint256 i = 0; i < len; i++) {
            if (a[i] > b[i]) return 1;
            if (a[i] < b[i]) return -1;
        }
        return 0;
    }

    /// @dev Returns a + b in `a.length + 1` bytes (both inputs must have same length).
    function _addExtended(bytes memory a, bytes memory b) private pure returns (bytes memory out) {
        uint256 len = a.length;
        out = new bytes(len + 1);
        uint16 carry = 0;
        for (uint256 i = len; i > 0; i--) {
            uint256 idx = i - 1;
            uint16 sum = uint16(uint8(a[idx])) + uint16(uint8(b[idx])) + carry;
            out[i] = bytes1(uint8(sum & 0xff));
            carry = sum >> 8;
        }
        out[0] = bytes1(uint8(carry));
    }

    /// @dev Computes (a - b) assuming same length and a >= b.
    function _subRaw(bytes memory a, bytes memory b) private pure returns (bytes memory out) {
        uint256 len = a.length;
        out = new bytes(len);
        int16 borrow = 0;
        for (uint256 i = len; i > 0; i--) {
            uint256 idx = i - 1;
            int16 diff = int16(uint16(uint8(a[idx]))) - int16(uint16(uint8(b[idx]))) - borrow;
            if (diff < 0) {
                diff += 256;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out[idx] = bytes1(uint8(uint16(diff)));
        }
    }

    /// @dev Computes (a - b) mod m assuming a, b, m have length L and a, b < m.
    function _subMod(
        bytes memory a,
        bytes memory b,
        bytes memory m
    ) private pure returns (bytes memory) {
        if (_cmp(a, b) >= 0) {
            return _subRaw(a, b);
        }
        bytes memory aPlusM = _addExtended(a, m);
        bytes memory bExt = padLeft(b, m.length + 1);
        bytes memory diffExt = _subRaw(aPlusM, bExt);
        return padLeft(diffExt, m.length);
    }

    /// @dev Computes (d / 2) mod m assuming m is odd and d < m, both length L.
    function _halfMod(bytes memory d, bytes memory m) private pure returns (bytes memory out) {
        uint256 len = m.length;
        if ((uint8(d[len - 1]) & 1) == 0) {
            out = new bytes(len);
            uint8 carry = 0;
            for (uint256 i = 0; i < len; i++) {
                uint8 cur = uint8(d[i]);
                out[i] = bytes1((cur >> 1) | (carry << 7));
                carry = cur & 1;
            }
            return out;
        } else {
            bytes memory sumExt = _addExtended(d, m);
            bytes memory shifted = new bytes(len + 1);
            uint8 carry = 0;
            for (uint256 i = 0; i < len + 1; i++) {
                uint8 cur = uint8(sumExt[i]);
                shifted[i] = bytes1((cur >> 1) | (carry << 7));
                carry = cur & 1;
            }
            return padLeft(shifted, len);
        }
    }

    /**
     * @notice Computes (a * b) mod modulus for arbitrary-length integers where modulus is odd.
     * @dev Uses 2*a*b = (a+b)^2 - a^2 - b^2 (mod m) and division by 2 mod odd m.
     */
    function mulMod(
        bytes memory aRaw,
        bytes memory bRaw,
        bytes memory modulus
    ) internal view returns (bytes memory) {
        uint256 len = modulus.length;
        require(len > 0 && (uint8(modulus[len - 1]) & 1) == 1, "BigInt: modulus must be odd");

        bytes memory a = modExp(aRaw, hex"01", modulus);
        bytes memory b = modExp(bRaw, hex"01", modulus);

        bytes memory ab = _addExtended(a, b);
        bytes memory sAB = modExp(ab, hex"02", modulus);
        bytes memory sA = modExp(a, hex"02", modulus);
        bytes memory sB = modExp(b, hex"02", modulus);

        bytes memory d = _subMod(sAB, sA, modulus);
        d = _subMod(d, sB, modulus);
        return _halfMod(d, modulus);
    }
}
