import { describe, expect, test } from 'bun:test';
import {
  generateAsymmetricKeys,
  generateSigningKeys,
  validateRemotePublicKey,
  validateSecretKey,
  validateSigningPublicKey,
  validateSigningSecretKey,
} from '@/lib/crypto';
import {
  extractKeyBase64,
  formatKeyToPem,
  parsePemKey,
  PEM_LABELS,
  PEM_LINE_LENGTH,
  PEM_MIME_TYPE,
} from '@/lib/utils';

const { publicKey: VALID_PUBLIC_KEY, secretKey: VALID_SECRET_KEY } = generateAsymmetricKeys();

describe('RFC 7468 PEM formatter (formatKeyToPem)', () => {
  test('exports standard RFC 7468 labels, 64-char line length, and PEM MIME type', () => {
    expect(PEM_MIME_TYPE).toBe('application/x-pem-file');
    expect(PEM_LINE_LENGTH).toBe(64);
    expect(PEM_LABELS).toEqual({
      public: 'PUBLIC KEY',
      private: 'PRIVATE KEY',
    });
  });

  test('formats public key with PUBLIC KEY boundaries and 64-character wrapped Base64 lines', () => {
    const pem = formatKeyToPem(VALID_PUBLIC_KEY, 'public');
    expect(pem.endsWith('\n')).toBe(true);

    const lines = pem.trimEnd().split('\n');
    expect(lines[0]).toBe('-----BEGIN PUBLIC KEY-----');
    expect(lines.at(-1)).toBe('-----END PUBLIC KEY-----');

    const bodyLines = lines.slice(1, -1);
    expect(bodyLines.length).toBe(Math.ceil(VALID_PUBLIC_KEY.length / 64));
    for (let i = 0; i < bodyLines.length - 1; i++) {
      expect(bodyLines[i]!.length).toBe(64);
    }
    expect(bodyLines.at(-1)!.length).toBeGreaterThan(0);
    expect(bodyLines.at(-1)!.length).toBeLessThanOrEqual(64);
    expect(bodyLines.join('')).toBe(VALID_PUBLIC_KEY);
  });

  test('formats private key with PRIVATE KEY boundaries and 64-character wrapped Base64 lines', () => {
    const pem = formatKeyToPem(VALID_SECRET_KEY, 'private');
    expect(pem).toBe(
      `-----BEGIN PRIVATE KEY-----\n${VALID_SECRET_KEY}\n-----END PRIVATE KEY-----\n`,
    );
  });

  test('normalizes surrounding and embedded whitespace in Base64 input', () => {
    const spaced = `  ${VALID_SECRET_KEY.slice(0, 20)}\r\n ${VALID_SECRET_KEY.slice(20)} \t\n`;
    expect(formatKeyToPem(spaced, 'private')).toBe(formatKeyToPem(VALID_SECRET_KEY, 'private'));
  });

  test('handles exact 64-character Base64 boundary without emitting an empty line', () => {
    const b64_64 = new Uint8Array(48).fill(0x5a).toBase64();
    expect(b64_64.length).toBe(64);
    expect(formatKeyToPem(b64_64, 'public')).toBe(
      `-----BEGIN PUBLIC KEY-----\n${b64_64}\n-----END PUBLIC KEY-----\n`,
    );
  });

  test('rejects empty and invalid Base64 strings', () => {
    const invalidInputs = ['', '   ', 'not-base64!!!', 'AAA', 'AB==', 'A===', 'AA=A'];
    for (const bad of invalidInputs) {
      expect(() => formatKeyToPem(bad, 'public')).toThrow(RangeError);
      expect(() => formatKeyToPem(bad, 'private')).toThrow(RangeError);
    }
  });
});

describe('RFC 7468 PEM parser (parsePemKey & extractKeyBase64)', () => {
  test('roundtrips formatted public and private keys', () => {
    const publicPem = formatKeyToPem(VALID_PUBLIC_KEY, 'public');
    const privatePem = formatKeyToPem(VALID_SECRET_KEY, 'private');

    expect(parsePemKey(publicPem)).toEqual({
      type: 'public',
      label: 'PUBLIC KEY',
      key: VALID_PUBLIC_KEY,
    });
    expect(parsePemKey(publicPem, 'public')?.key).toBe(VALID_PUBLIC_KEY);
    expect(parsePemKey(publicPem, 'private')).toBeUndefined();

    expect(parsePemKey(privatePem)).toEqual({
      type: 'private',
      label: 'PRIVATE KEY',
      key: VALID_SECRET_KEY,
    });
    expect(parsePemKey(privatePem, 'private')?.key).toBe(VALID_SECRET_KEY);
    expect(parsePemKey(privatePem, 'public')).toBeUndefined();
  });

  test('accepts CRLF, CR, UTF-8 BOM, surrounding whitespace, missing trailing newline, and single-line pasted PEM', () => {
    const lfPem = formatKeyToPem(VALID_PUBLIC_KEY, 'public');
    const crlfPem = lfPem.replaceAll('\n', '\r\n');
    const crPem = lfPem.replaceAll('\n', '\r');
    const bomPem = `\uFEFF\n  ${lfPem.trimEnd()}  \n`;
    const singleLinePem = lfPem.replace(/\r?\n/g, '');

    for (const variant of [crlfPem, crPem, bomPem, singleLinePem]) {
      expect(parsePemKey(variant, 'public')?.key).toBe(VALID_PUBLIC_KEY);
    }
  });

  test('rejects raw Base64, mismatched labels, unsupported labels, multiple blocks, extra text, and invalid bodies', () => {
    const publicPem = formatKeyToPem(VALID_PUBLIC_KEY, 'public');
    const privatePem = formatKeyToPem(VALID_SECRET_KEY, 'private');

    const invalidPems = [
      '',
      VALID_PUBLIC_KEY,
      VALID_SECRET_KEY,
      // mismatched BEGIN/END labels
      `-----BEGIN PUBLIC KEY-----\n${VALID_SECRET_KEY}\n-----END PRIVATE KEY-----\n`,
      `-----BEGIN PRIVATE KEY-----\n${VALID_SECRET_KEY}\n-----END PUBLIC KEY-----\n`,
      // unsupported label
      `-----BEGIN RSA PUBLIC KEY-----\n${VALID_PUBLIC_KEY}\n-----END RSA PUBLIC KEY-----\n`,
      // missing END / BEGIN
      `-----BEGIN PUBLIC KEY-----\n${VALID_PUBLIC_KEY}\n`,
      `${VALID_PUBLIC_KEY}\n-----END PUBLIC KEY-----\n`,
      // empty body
      '-----BEGIN PUBLIC KEY-----\n\n-----END PUBLIC KEY-----\n',
      // invalid base64 body
      '-----BEGIN PRIVATE KEY-----\nnot-valid-base64!!!\n-----END PRIVATE KEY-----\n',
      '-----BEGIN PRIVATE KEY-----\nAB==\n-----END PRIVATE KEY-----\n',
      // extraneous text outside boundaries
      `prefix\n${privatePem}`,
      `${privatePem}suffix`,
      // multiple PEM blocks concatenated
      `${publicPem}\n${publicPem}`,
      // legacy PEM header inside body
      `-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n${VALID_SECRET_KEY}\n-----END PRIVATE KEY-----\n`,
    ];

    for (const bad of invalidPems) {
      expect(parsePemKey(bad)).toBeUndefined();
    }
  });

  test('extractKeyBase64 accepts matching PEM and raw Base64, while rejecting mismatched or malformed PEM', () => {
    const publicPem = formatKeyToPem(VALID_PUBLIC_KEY, 'public');
    const privatePem = formatKeyToPem(VALID_SECRET_KEY, 'private');

    expect(extractKeyBase64(publicPem, 'public')).toBe(VALID_PUBLIC_KEY);
    expect(extractKeyBase64(privatePem, 'private')).toBe(VALID_SECRET_KEY);
    expect(extractKeyBase64(`  ${VALID_PUBLIC_KEY}\n`, 'public')).toBe(VALID_PUBLIC_KEY);
    expect(extractKeyBase64(`\uFEFF ${VALID_SECRET_KEY} `, 'private')).toBe(VALID_SECRET_KEY);

    expect(extractKeyBase64(privatePem, 'public')).toBeUndefined();
    expect(extractKeyBase64(publicPem, 'private')).toBeUndefined();
    expect(extractKeyBase64('-----BEGIN PUBLIC KEY-----\n', 'public')).toBeUndefined();
    expect(extractKeyBase64('   ', 'public')).toBeUndefined();
  });

  test('validateRemotePublicKey and validateSecretKey validate both PEM and raw Base64 and enforce key type labels', () => {
    const publicPem = formatKeyToPem(VALID_PUBLIC_KEY, 'public');
    const privatePem = formatKeyToPem(VALID_SECRET_KEY, 'private');

    expect(validateRemotePublicKey(publicPem)).toEqual(Uint8Array.fromBase64(VALID_PUBLIC_KEY));
    expect(validateRemotePublicKey(VALID_PUBLIC_KEY)).toEqual(
      Uint8Array.fromBase64(VALID_PUBLIC_KEY),
    );
    expect(validateRemotePublicKey(privatePem)).toBeUndefined();
    expect(validateRemotePublicKey(formatKeyToPem(VALID_PUBLIC_KEY, 'private'))).toBeUndefined();

    const parsedSecretFromPem = validateSecretKey(privatePem);
    expect(parsedSecretFromPem).toEqual(Uint8Array.fromBase64(VALID_SECRET_KEY));
    parsedSecretFromPem?.fill(0);

    const parsedSecretFromRaw = validateSecretKey(VALID_SECRET_KEY);
    expect(parsedSecretFromRaw).toEqual(Uint8Array.fromBase64(VALID_SECRET_KEY));
    parsedSecretFromRaw?.fill(0);

    expect(validateSecretKey(publicPem)).toBeUndefined();
    expect(validateSecretKey(formatKeyToPem(VALID_SECRET_KEY, 'public'))).toBeUndefined();
  });

  test('validateSigningPublicKey and validateSigningSecretKey validate ML-DSA-87 PEM and raw Base64 keys', () => {
    const signingKeys = generateSigningKeys();
    const publicPem = formatKeyToPem(signingKeys.publicKey, 'public');
    const privatePem = formatKeyToPem(signingKeys.secretKey, 'private');

    expect(validateSigningPublicKey(publicPem)).toEqual(
      Uint8Array.fromBase64(signingKeys.publicKey),
    );
    expect(validateSigningPublicKey(signingKeys.publicKey)).toEqual(
      Uint8Array.fromBase64(signingKeys.publicKey),
    );
    expect(validateSigningPublicKey(privatePem)).toBeUndefined();
    expect(
      validateSigningPublicKey(formatKeyToPem(signingKeys.publicKey, 'private')),
    ).toBeUndefined();
    expect(validateSigningPublicKey(VALID_PUBLIC_KEY)).toBeUndefined();

    const parsedSecretFromPem = validateSigningSecretKey(privatePem);
    expect(parsedSecretFromPem).toEqual(Uint8Array.fromBase64(signingKeys.secretKey));
    parsedSecretFromPem?.fill(0);

    const parsedSecretFromRaw = validateSigningSecretKey(signingKeys.secretKey);
    expect(parsedSecretFromRaw).toEqual(Uint8Array.fromBase64(signingKeys.secretKey));
    parsedSecretFromRaw?.fill(0);

    expect(validateSigningSecretKey(publicPem)).toBeUndefined();
    expect(
      validateSigningSecretKey(formatKeyToPem(signingKeys.secretKey, 'public')),
    ).toBeUndefined();
    expect(validateSigningSecretKey(VALID_SECRET_KEY)).toBeUndefined();
    expect(validateSigningSecretKey(new Uint8Array(4896).fill(0xff).toBase64())).toBeUndefined();
  });
});
