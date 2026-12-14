import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { randomBytes } from '@noble/ciphers/utils.js';

export function generateAsymmetricKeys() {
  const keys = ml_kem1024_p384.keygen();

  return {
    publicKey: keys.publicKey.toBase64(),
    secretKey: keys.secretKey.toBase64(),
  };
}

export async function deriveKeyFromPassword(password: string, salt: Uint8Array) {
  return argon2idAsync(password, salt, {
    m: 65536,
    dkLen: 32,
  });
}

export function deriveFileKey(sharedSecret: Uint8Array) {
  const metadata = new TextEncoder().encode('paslaptis-hpq-file-key');

  return hkdf(sha384, sharedSecret, undefined, metadata, 32);
}

export function validateRemotePublicKey(publicKeyB64: string) {
  try {
    const publicKey = Uint8Array.fromBase64(publicKeyB64.trim());
    return publicKey.length === ml_kem1024_p384.lengths.publicKey ? publicKey : undefined;
  } catch {
    return undefined;
  }
}

export function validateSecretKey(secretKeyB64: string) {
  try {
    const secretKey = Uint8Array.fromBase64(secretKeyB64.trim());
    return secretKey.length === ml_kem1024_p384.lengths.secretKey ? secretKey : undefined;
  } catch {
    return undefined;
  }
}
