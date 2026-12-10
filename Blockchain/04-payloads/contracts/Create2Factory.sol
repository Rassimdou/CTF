// SPDX-License-Identifier: MIT
// Deploy at a chosen or predicted address: CREATE2 factory, address mining helper, redeploy-at-same-address.
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

contract Create2Factory {
    event Deployed(address addr);

    // code = creation bytecode ++ abi-encoded constructor args  (forge inspect C bytecode)
    function deploy(bytes memory code, bytes32 salt) external payable returns (address addr) {
        assembly {
            addr := create2(callvalue(), add(code, 32), mload(code), salt)
        }
        require(addr != address(0), "create2 failed");
        emit Deployed(addr);
    }

    function predict(bytes32 codeHash, bytes32 salt) external view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, codeHash)))));
    }

    // brute-force a salt whose address ends with / contains a pattern, off-chain is faster:
    //   cast create2 --deployer <factory> --init-code-hash <hash> --ends-with badc0de
}

// A plain CREATE address depends only on (deployer, nonce): to hit a known future address, burn nonces.
contract NonceBurner {
    function burn(uint256 n) external {
        for (uint256 i = 0; i < n; i++) {
            new Empty();
        }
    }
}

contract Empty {}
