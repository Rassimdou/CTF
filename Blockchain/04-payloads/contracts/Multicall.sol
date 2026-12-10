// SPDX-License-Identifier: MIT
// Several calls in ONE transaction: same block, same timestamp, atomic (HTB Eldorion, DVDF Naive receiver, anything 'N times per block').
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

contract Multicall {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    address public immutable owner = msg.sender;

    // cast send <addr> 'repeat(address,bytes,uint256)' $TARGET $(cast calldata 'attack(uint256)' 100) 3
    function repeat(address target, bytes calldata data, uint256 n) external payable {
        for (uint256 i = 0; i < n; i++) {
            (bool ok, bytes memory ret) = target.call(data);
            if (!ok) _bubble(ret);
        }
    }

    function batch(Call[] calldata calls) external payable {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) _bubble(ret);
        }
    }

    function sweepEth() external {
        (bool ok,) = owner.call{value: address(this).balance}("");
        require(ok, "payout failed");
    }

    function sweepToken(address token) external {
        (, bytes memory bal) = token.staticcall(abi.encodeWithSignature("balanceOf(address)", address(this)));
        (bool ok,) = token.call(abi.encodeWithSignature("transfer(address,uint256)", owner, abi.decode(bal, (uint256))));
        require(ok, "sweep failed");
    }

    function _bubble(bytes memory ret) private pure {
        assembly {
            revert(add(ret, 32), mload(ret))       // re-throw the inner revert reason
        }
    }

    receive() external payable {}
}
