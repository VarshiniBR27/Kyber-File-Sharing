
const crypto = require("node:crypto");

function deriveKey(sharedSecret, salt) {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      sharedSecret,
      salt,
      Buffer.from("KyberVault file encryption v1"),
      32
    )
  );
}

try {
  // Generate an ML-KEM-768 key pair for this test.
  const { publicKey, privateKey } =
    crypto.generateKeyPairSync("ml-kem-768");

  // Establish a shared secret.
  const { ciphertext, sharedKey } =
    crypto.encapsulate(publicKey);

  const receivedSecret = crypto.decapsulate(
    privateKey,
    ciphertext
  );

  if (!sharedKey.equals(receivedSecret)) {
    throw new Error("Shared secrets do not match.");
  }

  // Derive a 256-bit AES key.
  const salt = crypto.randomBytes(16);
  const key = deriveKey(sharedKey, salt);

  // Encrypt a sample message.
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    key,
    iv
  );

  const original = Buffer.from(
    "KyberVault: confidential file content"
  );

  const encrypted = Buffer.concat([
    cipher.update(original),
    cipher.final()
  ]);

  const authTag = cipher.getAuthTag();

  // Decrypt and verify the sample message.
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    iv
  );

  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]);

  if (!decrypted.equals(original)) {
    throw new Error("Decrypted content does not match.");
  }

  console.log("ML-KEM-768: PASS");
  console.log("HKDF-SHA-256: PASS");
  console.log("AES-256-GCM encryption: PASS");
  console.log("AES-256-GCM decryption: PASS");
  console.log("Authentication tag verification: PASS");
  console.log("All cryptography tests passed!");
} catch (error) {
  console.error("Cryptography test failed:", error.message);
  process.exitCode = 1;
}
