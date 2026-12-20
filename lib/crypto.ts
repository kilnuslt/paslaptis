import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { extractKeyBase64 } from '@/lib/utils';
import { isValidDsSecretKeyEncoding } from './crypto-secretstream';

export function generateAsymmetricKeys() {
  const keys = ml_kem1024_p384.keygen();

  try {
    return {
      publicKey: keys.publicKey.toBase64(),
      secretKey: keys.secretKey.toBase64(),
    };
  } finally {
    keys.secretKey.fill(0);
  }
}

export async function deriveKeyFromPassword(password: string, salt: Uint8Array) {
  if (!validatePassword(password)) {
    throw new RangeError('Password must not be empty');
  }

  return argon2idAsync(password, salt, {
    m: 65536,
    dkLen: 32,
    t: 3,
    p: 1,
  });
}

export function deriveFileKey(sharedSecret: Uint8Array) {
  const metadata = new TextEncoder().encode('paslaptis-hpq-file-key');

  return hkdf(sha384, sharedSecret, undefined, metadata, 32);
}

export function validatePassword(password: unknown): password is string {
  return typeof password === 'string' && password.length > 0;
}

export function validateRemotePublicKey(publicKeyInput: string) {
  const publicKeyB64 = extractKeyBase64(publicKeyInput, 'public');
  if (!publicKeyB64) return undefined;

  try {
    const publicKey = Uint8Array.fromBase64(publicKeyB64);
    return publicKey.length === ml_kem1024_p384.lengths.publicKey ? publicKey : undefined;
  } catch {
    return undefined;
  }
}

export function validateSecretKey(secretKeyInput: string) {
  const secretKeyB64 = extractKeyBase64(secretKeyInput, 'private');
  if (!secretKeyB64) return undefined;

  try {
    const secretKey = Uint8Array.fromBase64(secretKeyB64);
    if (secretKey.length !== ml_kem1024_p384.lengths.secretKey) {
      secretKey.fill(0);
      return undefined;
    }
    return secretKey;
  } catch {
    return undefined;
  }
}

export function isValidSecretKeyFormat(secretKey: string): boolean {
  const parsed = validateSecretKey(secretKey);
  if (!parsed) return false;
  parsed.fill(0);
  return true;
}

export function generateSigningKeys() {
  const keys = ml_dsa87.keygen();

  try {
    return {
      publicKey: keys.publicKey.toBase64(),
      secretKey: keys.secretKey.toBase64(),
    };
  } finally {
    keys.secretKey.fill(0);
  }
}

export function validateSigningPublicKey(publicKeyInput: string) {
  const publicKeyB64 = extractKeyBase64(publicKeyInput, 'signingPublic');
  if (!publicKeyB64) return undefined;

  try {
    const publicKey = Uint8Array.fromBase64(publicKeyB64);
    return publicKey.length === ml_dsa87.lengths.publicKey ? publicKey : undefined;
  } catch {
    return undefined;
  }
}

export function validateSigningSecretKey(secretKeyInput: string) {
  const secretKeyB64 = extractKeyBase64(secretKeyInput, 'signingPrivate');
  if (!secretKeyB64) return undefined;

  try {
    const secretKey = Uint8Array.fromBase64(secretKeyB64);
    if (secretKey.length !== ml_dsa87.lengths.secretKey || !isValidDsSecretKeyEncoding(secretKey)) {
      secretKey.fill(0);
      return undefined;
    }
    return secretKey;
  } catch {
    return undefined;
  }
}

export function isValidSigningSecretKeyFormat(secretKey: string): boolean {
  const parsed = validateSigningSecretKey(secretKey);
  if (!parsed) return false;
  parsed.fill(0);
  return true;
}
