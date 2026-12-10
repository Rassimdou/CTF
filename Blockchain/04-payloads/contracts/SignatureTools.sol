// SPDX-License-Identifier: MIT
// Signature helpers: malleate (r, s, v), recover a signer, split a 65-byte signature.
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

library SignatureTools {
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // second valid signature for the same message and signer
    function malleate(bytes32 r, bytes32 s, uint8 v) internal pure returns (bytes32, bytes32, uint8) {
        return (r, bytes32(N - uint256(s)), v == 27 ? 28 : 27);
    }

    function split(bytes memory sig) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        require(sig.length == 65, "length");
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
    }

    function ethSignedHash(bytes32 h) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
    }
}

contract SigHelper {
    function malleate(bytes calldata sig) external pure returns (bytes memory) {
        (bytes32 r, bytes32 s, uint8 v) = SignatureTools.split(sig);
        (r, s, v) = SignatureTools.malleate(r, s, v);
        return abi.encodePacked(r, s, v);
    }

    function signer(bytes32 digest, bytes calldata sig) external pure returns (address) {
        (bytes32 r, bytes32 s, uint8 v) = SignatureTools.split(sig);
        return ecrecover(digest, v, r, s);        // returns address(0) for garbage: check how the target treats 0
    }
}
// Off-chain: python3 ../../scripts/evmtool.py malleate <r> <s> <v>
