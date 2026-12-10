// SPDX-License-Identifier: MIT
// A token you fully control, for DEXes that do not whitelist tokens (Ethernaut DEX Two) and for 'attacks using custom tokens'.
// NOT compiled on the machine that wrote it (no solc there): run `forge build` once before a CTF.
pragma solidity ^0.8.20;

contract FakeToken {
    string public name = "Fake";
    string public symbol = "FAKE";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    address public immutable owner = msg.sender;

    constructor(uint256 supply) {
        _mint(msg.sender, supply);
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == owner, "owner");
        _mint(to, amount);
    }

    function _mint(address to, uint256 amount) internal {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    // no allowance check on purpose: the DEX can always pull
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}
// DEX Two: deploy with supply 400; transfer 100 to the DEX; approve the DEX;
//   swap(fake, token1, 100)  -> takes all token1 (price = 100 * 100 / 100)
//   swap(fake, token2, 200)  -> takes all token2 (DEX now holds 200 fake)
