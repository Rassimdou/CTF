#!/usr/bin/env node
// ethers v6 solve skeleton (the library most public write-ups use besides Foundry).
//   npm init -y && npm i ethers        (do this BEFORE the CTF: it downloads)
//   RPC=http://HOST:PORT PK=0x… SETUP=0x… node solve_ethers.mjs
// Syntax-checked only: ethers is not installed on the machine that wrote this.
import { ethers } from "ethers";
import fs from "node:fs";

const { RPC, PK, SETUP } = process.env;
if (!RPC || !PK || !SETUP) throw new Error("set RPC, PK and SETUP");

const provider = new ethers.JsonRpcProvider(RPC);
const me = new ethers.Wallet(PK, provider);

// Human-readable ABI: write only the functions you call.
const setup = new ethers.Contract(SETUP, [
  "function TARGET() view returns (address)",          // rename to the real getter
  "function isSolved() view returns (bool)",
], me);

const TARGET = await setup.TARGET();
console.log("me", me.address, "balance", ethers.formatEther(await provider.getBalance(me.address)));
console.log("target", TARGET, "balance", ethers.formatEther(await provider.getBalance(TARGET)));

// --- read: storage (private variables included), code, logs
for (let i = 0; i < 6; i++) console.log("slot", i, await provider.getStorage(TARGET, i));
// const slot = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["address", "uint256"], [me.address, 3]));  // mapping at slot 3
// const logs = await provider.getLogs({ address: TARGET, fromBlock: 0 });

// --- write: call a function, wait for it to be mined
const target = new ethers.Contract(TARGET, [
  "function deposit() payable",
  "function withdraw(uint256 amount)",
], me);
async function send(txPromise) {
  const tx = await txPromise;
  const rc = await tx.wait();
  console.log(tx.hash, rc.status === 1 ? "ok" : "REVERTED", "gas", rc.gasUsed.toString());
  return rc;
}
// await send(target.deposit({ value: ethers.parseEther("0.1") }));
// await send(me.sendTransaction({ to: TARGET, data: "0xdeadbeef", value: 1n, gasLimit: 100000n }));   // raw calldata

// --- deploy an attacker compiled by Foundry (forge build -> out/<File>.sol/<Contract>.json)
async function deploy(artifactPath, args = [], value = 0n) {
  const art = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const factory = new ethers.ContractFactory(art.abi, art.bytecode.object, me);
  const c = await factory.deploy(...args, { value });
  await c.waitForDeployment();
  console.log("deployed", await c.getAddress());
  return c;
}
// const atk = await deploy("out/Reenter.sol/Reenter.json", [TARGET]);
// await send(atk.pwn({ value: ethers.parseEther("0.1") }));

// --- signatures
// const sig = await me.signMessage(ethers.getBytes(hash));                    // personal_sign of a 32-byte hash
// const raw = me.signingKey.sign(digest);                                     // raw digest -> { r, s, v }
// ethers.recoverAddress(digest, { r, s, v });

console.log("solved:", await setup.isSolved());
