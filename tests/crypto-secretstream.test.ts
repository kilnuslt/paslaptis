import { describe, expect, spyOn, test } from 'bun:test';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { sha384, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { SIGNATURES } from '@/lib/constants';
import {
  ABYTES,
  DEFAULT_REKEY_INTERVAL,
  DS_DIGEST_BYTES,
  DS_MAX_CONTEXT_BYTES,
  DS_PUBLIC_KEY_BYTES,
  DS_SECRET_KEY_BYTES,
  DS_SIGNATURE_BYTES,
  HEADER_BYTES,
  KEY_BYTES,
  MAC_BYTES,
  MAX_COUNTER,
  MAX_REKEY_INTERVAL,
  SIGNATURE,
  TAG_BYTES,
  TAG_FINAL,
  TAG_MESSAGE,
  TAG_REKEY,
  dsDestroy,
  dsFinalSign,
  dsFinalVerify,
  dsInitSign,
  dsInitVerify,
  dsStripSignature,
  dsUpdate,
  isValidDsSecretKeyEncoding,
  ssDestroy,
  ssInitPull,
  ssInitPush,
  ssPull,
  ssPush,
  ssRekey,
  type DsSignState,
  type DsVerifyState,
  type PullState,
  type PushState,
  type StreamTag,
} from '@/lib/crypto-secretstream';

const encoder = new TextEncoder();

function flipBit(bytes: Uint8Array, byteIndex: number, mask = 0x01): Uint8Array {
  const copy = bytes.slice();
  copy[byteIndex] ^= mask;
  return copy;
}

function isAllZero(bytes: Uint8Array): boolean {
  return bytes.every((b) => b === 0);
}

function makeSubarray(payload: Uint8Array, prefixLen = 7, suffixLen = 11): Uint8Array {
  const backing = new Uint8Array(prefixLen + payload.byteLength + suffixLen);
  backing.fill(0xaa);
  backing.set(payload, prefixLen);
  return backing.subarray(prefixLen, prefixLen + payload.byteLength);
}

function buildExpectedNonce(noncePrefix: Uint8Array, epochCounter: bigint): Uint8Array {
  const nonce = new Uint8Array(24);
  nonce.set(noncePrefix, 0);
  new DataView(nonce.buffer).setBigUint64(16, epochCounter, false);
  return nonce;
}

function buildExpectedAad(
  signature: Uint8Array,
  counter: bigint,
  additionalData?: Uint8Array,
): Uint8Array {
  const extraLen = additionalData ? additionalData.byteLength : 0;
  const aad = new Uint8Array(signature.byteLength + 16 + extraLen);
  aad.set(signature, 0);
  const view = new DataView(aad.buffer);
  view.setBigUint64(signature.byteLength, counter >> 64n, false);
  view.setBigUint64(signature.byteLength + 8, counter & 0xffffffffffffffffn, false);
  if (additionalData && extraLen > 0) {
    aad.set(additionalData, signature.byteLength + 16);
  }
  return aad;
}

describe('crypto-secretstream constants and initialization', () => {
  test('exports expected byte-size and tag constants', () => {
    expect(KEY_BYTES).toBe(32);
    expect(HEADER_BYTES).toBe(16);
    expect(TAG_BYTES).toBe(1);
    expect(MAC_BYTES).toBe(16);
    expect(ABYTES).toBe(17);
    expect(TAG_MESSAGE).toBe(0);
    expect(TAG_FINAL).toBe(1);
    expect(TAG_REKEY).toBe(2);
    expect(SIGNATURE.byteLength).toBeGreaterThan(0);
    expect(DEFAULT_REKEY_INTERVAL).toBeGreaterThan(0n);
    expect(DEFAULT_REKEY_INTERVAL).toBeLessThanOrEqual(MAX_REKEY_INTERVAL);
  });

  test('rejects invalid keys and headers on ssInitPush and ssInitPull', () => {
    const validKey = randomBytes(KEY_BYTES);
    const validHeader = randomBytes(HEADER_BYTES);

    for (const badLen of [0, 1, 15, 16, 31, 33, 64]) {
      const badKey = randomBytes(badLen);
      expect(() => ssInitPush(badKey)).toThrow(RangeError);
      expect(() => ssInitPull(validHeader, badKey)).toThrow(RangeError);
    }

    for (const badLen of [0, 1, 8, 15, 17, 24, 32]) {
      const badHeader = randomBytes(badLen);
      expect(() => ssInitPull(badHeader, validKey)).toThrow(RangeError);
    }

    for (const badType of [null, undefined, 'a'.repeat(32), new Array(32).fill(0), 123, {}]) {
      expect(() => ssInitPush(badType as unknown as Uint8Array)).toThrow(TypeError);
      expect(() => ssInitPull(validHeader, badType as unknown as Uint8Array)).toThrow(TypeError);
      expect(() => ssInitPull(badType as unknown as Uint8Array, validKey)).toThrow(TypeError);
    }
  });

  test('rejects invalid StreamOptions (signature and rekeyInterval)', () => {
    const key = randomBytes(KEY_BYTES);
    const header = randomBytes(HEADER_BYTES);

    expect(() => ssInitPush(key, { signature: new Uint8Array(0) })).toThrow(RangeError);
    expect(() => ssInitPull(header, key, { signature: new Uint8Array(0) })).toThrow(RangeError);
    expect(() => ssInitPush(key, { signature: 'sig' as unknown as Uint8Array })).toThrow(TypeError);
    expect(() => ssInitPush(key, { signature: null as unknown as Uint8Array })).toThrow(TypeError);

    for (const badInterval of [-10n, -1n, 0n, MAX_REKEY_INTERVAL + 1n, 1n << 64n]) {
      expect(() => ssInitPush(key, { rekeyInterval: badInterval })).toThrow(RangeError);
      expect(() => ssInitPull(header, key, { rekeyInterval: badInterval })).toThrow(RangeError);
    }

    for (const badType of [10, '10', null, Number.NaN]) {
      expect(() => ssInitPush(key, { rekeyInterval: badType as unknown as bigint })).toThrow(
        TypeError,
      );
    }

    expect(() => ssInitPush(key, { rekeyInterval: 1n })).not.toThrow();
    expect(() => ssInitPush(key, { rekeyInterval: MAX_REKEY_INTERVAL })).not.toThrow();
  });

  test('generates unique random headers and derives stream keys distinct from master key', () => {
    const key = randomBytes(KEY_BYTES);
    const a = ssInitPush(key);
    const b = ssInitPush(key);

    expect(a.header.byteLength).toBe(HEADER_BYTES);
    expect(b.header.byteLength).toBe(HEADER_BYTES);
    expect(a.header).not.toEqual(b.header);
    expect(a.state.key).not.toEqual(key);
    expect(b.state.key).not.toEqual(key);
    expect(a.state.key).not.toEqual(b.state.key);
    expect(a.state.noncePrefix).not.toEqual(b.state.noncePrefix);

    const msg = encoder.encode('identical plaintext');
    expect(ssPush(a.state, msg, TAG_FINAL)).not.toEqual(ssPush(b.state, msg, TAG_FINAL));
  });

  test('clones key, header, and signature so caller mutation or zeroization does not corrupt state', () => {
    const key = randomBytes(KEY_BYTES);
    const keyCopy = key.slice();
    const customSig = encoder.encode(SIGNATURES.symmetric);
    const customSigCopy = customSig.slice();

    const { state: pushState, header } = ssInitPush(key, { signature: customSig });
    const headerCopy = header.slice();

    key.fill(0);
    header.fill(0xff);
    customSig.fill(0x55);

    const pullState = ssInitPull(headerCopy, keyCopy, { signature: customSigCopy });
    keyCopy.fill(0);
    headerCopy.fill(0xee);
    customSigCopy.fill(0x44);

    const msg1 = encoder.encode('still works after zeroing caller key');
    const msg2 = encoder.encode('final chunk');

    const ct1 = ssPush(pushState, msg1, TAG_MESSAGE);
    const ct2 = ssPush(pushState, msg2, TAG_FINAL);

    expect(ssPull(pullState, ct1)).toEqual({ message: msg1, tag: TAG_MESSAGE });
    expect(ssPull(pullState, ct2)).toEqual({ message: msg2, tag: TAG_FINAL });
  });

  test('mutating the exported SIGNATURE constant does not corrupt default streams', () => {
    const originalByte0 = SIGNATURE[0];
    try {
      SIGNATURE[0] ^= 0xff;
      const key = randomBytes(KEY_BYTES);
      const { state: pushState, header } = ssInitPush(key);
      const pullState = ssInitPull(header, key);

      const expectedDefaultSig = encoder.encode('paslaptis-secretstream-v1');
      expect(pushState.signature).toEqual(expectedDefaultSig);
      expect(pullState.signature).toEqual(expectedDefaultSig);

      const msg = encoder.encode('isolated default signature');
      const ct = ssPush(pushState, msg, TAG_FINAL);
      expect(ssPull(pullState, ct)).toEqual({ message: msg, tag: TAG_FINAL });
    } finally {
      SIGNATURE[0] = originalByte0;
    }
  });
});

describe('core stream encryption, decryption, and wire format', () => {
  test('roundtrips single-chunk and multi-chunk streams across diverse sizes including empty payloads', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const payloads = [
      new Uint8Array(0),
      new Uint8Array([0]),
      new Uint8Array([0xff]),
      encoder.encode('a'),
      encoder.encode('hello world'),
      randomBytes(15),
      randomBytes(16),
      randomBytes(17),
      randomBytes(63),
      randomBytes(64),
      randomBytes(65),
      randomBytes(4096),
      Uint8Array.from({ length: 70_000 }, (_, i) => (i * 31 + 17) & 0xff),
      new Uint8Array(0),
    ];

    const ciphertexts = payloads.map((msg, idx) => {
      const tag: StreamTag = idx === payloads.length - 1 ? TAG_FINAL : TAG_MESSAGE;
      const ct = ssPush(pushState, msg, tag);
      expect(ct.byteLength).toBe(msg.byteLength + ABYTES);
      return ct;
    });

    for (let i = 0; i < payloads.length; i++) {
      const res = ssPull(pullState, ciphertexts[i]);
      expect(res).not.toBeNull();
      expect(res!.message).toEqual(payloads[i]);
      expect(res!.tag).toBe(i === payloads.length - 1 ? TAG_FINAL : TAG_MESSAGE);
      expect(res!.message.byteOffset).toBe(0);
      expect(res!.message.buffer.byteLength).toBe(payloads[i].byteLength);
    }
  });

  test('defaults ssPush tag to TAG_MESSAGE when omitted', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const msg = encoder.encode('default tag message');
    const ct = ssPush(pushState, msg);
    const res = ssPull(pullState, ct);
    expect(res).toEqual({ message: msg, tag: TAG_MESSAGE });
  });

  test('produces distinct ciphertexts for repeated identical messages in the same stream', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const msg = encoder.encode('repeated identical message');
    const ct0 = ssPush(pushState, msg, TAG_MESSAGE);
    const ct1 = ssPush(pushState, msg, TAG_MESSAGE);
    const ct2 = ssPush(pushState, msg, TAG_FINAL);

    expect(ct0).not.toEqual(ct1);
    expect(ct1).not.toEqual(ct2);
    expect(ct0).not.toEqual(ct2);

    expect(ssPull(pullState, ct0)).toEqual({ message: msg, tag: TAG_MESSAGE });
    expect(ssPull(pullState, ct1)).toEqual({ message: msg, tag: TAG_MESSAGE });
    expect(ssPull(pullState, ct2)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('handles subarray views with non-zero byteOffset and does not mutate caller inputs', () => {
    const keyRaw = randomBytes(KEY_BYTES);
    const sigRaw = encoder.encode(SIGNATURES.asymmetric);
    const msgRaw = encoder.encode('payload inside larger buffer');
    const adRaw = encoder.encode('aad inside larger buffer');

    const keyView = makeSubarray(keyRaw, 5, 9);
    const sigView = makeSubarray(sigRaw, 3, 7);
    const msgView = makeSubarray(msgRaw, 13, 4);
    const adView = makeSubarray(adRaw, 6, 8);

    const { state: pushState, header } = ssInitPush(keyView, { signature: sigView });
    const headerView = makeSubarray(header, 9, 5);
    const pullState = ssInitPull(headerView, keyView, { signature: sigView });

    const ct = ssPush(pushState, msgView, TAG_FINAL, adView);
    const ctView = makeSubarray(ct, 11, 13);

    expect(msgView).toEqual(msgRaw);
    expect(adView).toEqual(adRaw);

    const res = ssPull(pullState, ctView, adView);
    expect(res).toEqual({ message: msgRaw, tag: TAG_FINAL });
    expect(ctView).toEqual(ct);
  });

  test('does not leak the encrypted tag byte inside returned message ArrayBuffer', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const msg = encoder.encode('clean buffer');
    const ct = ssPush(pushState, msg, TAG_FINAL);
    const res = ssPull(pullState, ct);
    expect(res).not.toBeNull();
    expect(res!.message.byteOffset).toBe(0);
    expect(res!.message.byteLength).toBe(msg.byteLength);
    expect(res!.message.buffer.byteLength).toBe(msg.byteLength);
  });
});

describe('AAD binding (SIGNATURE + counter + optional additionalData)', () => {
  test('authenticates SIGNATURE + 128-bit counter as XChaCha20-Poly1305 AAD and encrypts tag in payload', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const epochKey = pushState.key.slice();
    const epochNoncePrefix = pushState.noncePrefix.slice();

    const msg0 = encoder.encode('chunk zero');
    const msg1 = encoder.encode('chunk one');
    const ct0 = ssPush(pushState, msg0, TAG_MESSAGE);
    const ct1 = ssPush(pushState, msg1, TAG_FINAL);

    const nonce0 = buildExpectedNonce(epochNoncePrefix, 0n);
    const aad0 = buildExpectedAad(SIGNATURE, 0n);
    const rawPlain0 = xchacha20poly1305(epochKey, nonce0, aad0).decrypt(ct0);
    expect(rawPlain0[0]).toBe(TAG_MESSAGE);
    expect(rawPlain0.subarray(1)).toEqual(msg0);

    expect(() =>
      xchacha20poly1305(epochKey, nonce0, buildExpectedAad(SIGNATURE, 1n)).decrypt(ct0),
    ).toThrow();

    expect(() =>
      xchacha20poly1305(epochKey, nonce0, buildExpectedAad(flipBit(SIGNATURE, 0), 0n)).decrypt(ct0),
    ).toThrow();

    const nonce1 = buildExpectedNonce(epochNoncePrefix, 1n);
    const aad1 = buildExpectedAad(SIGNATURE, 1n);
    const rawPlain1 = xchacha20poly1305(epochKey, nonce1, aad1).decrypt(ct1);
    expect(rawPlain1[0]).toBe(TAG_FINAL);
    expect(rawPlain1.subarray(1)).toEqual(msg1);

    expect(ssPull(pullState, ct0)).toEqual({ message: msg0, tag: TAG_MESSAGE });
    expect(ssPull(pullState, ct1)).toEqual({ message: msg1, tag: TAG_FINAL });
  });

  test('binds custom SIGNATURE (e.g. symmetric vs asymmetric) and per-chunk additionalData', () => {
    const key = randomBytes(KEY_BYTES);
    const symSig = encoder.encode(SIGNATURES.symmetric);
    const asymSig = encoder.encode(SIGNATURES.asymmetric);

    const { state: pushState, header } = ssInitPush(key, { signature: symSig });
    const pullSym = ssInitPull(header, key, { signature: symSig });
    const pullAsym = ssInitPull(header, key, { signature: asymSig });
    const pullDefault = ssInitPull(header, key);

    const epochKey = pushState.key.slice();
    const epochNoncePrefix = pushState.noncePrefix.slice();
    const msg = encoder.encode('context-bound payload');
    const ad = encoder.encode('chunk-header-metadata');

    const ct = ssPush(pushState, msg, TAG_MESSAGE, ad);

    const directPlain = xchacha20poly1305(
      epochKey,
      buildExpectedNonce(epochNoncePrefix, 0n),
      buildExpectedAad(symSig, 0n, ad),
    ).decrypt(ct);
    expect(directPlain[0]).toBe(TAG_MESSAGE);
    expect(directPlain.subarray(1)).toEqual(msg);

    expect(ssPull(pullAsym, ct, ad)).toBeNull();
    expect(ssPull(pullDefault, ct, ad)).toBeNull();

    expect(ssPull(pullSym, ct)).toBeNull();
    expect(ssPull(pullSym, ct, new Uint8Array(0))).toBeNull();
    expect(ssPull(pullSym, ct, flipBit(ad, 0))).toBeNull();
    expect(ssPull(pullSym, ct, ad.subarray(0, ad.byteLength - 1))).toBeNull();

    expect(ssPull(pullSym, ct, ad)).toEqual({ message: msg, tag: TAG_MESSAGE });

    const ctNoAd = ssPush(pushState, msg, TAG_MESSAGE);
    expect(ssPull(pullSym, ctNoAd, encoder.encode('unexpected'))).toBeNull();
    expect(ssPull(pullSym, ctNoAd, new Uint8Array(0))).toEqual({ message: msg, tag: TAG_MESSAGE });

    const ctEmptyAd = ssPush(pushState, msg, TAG_FINAL, new Uint8Array(0));
    expect(ssPull(pullSym, ctEmptyAd)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('rejects mismatched rekeyInterval immediately on chunk 0', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval: 5n });
    const pullWrongInterval = ssInitPull(header, key, { rekeyInterval: 6n });

    const ct0 = ssPush(pushState, encoder.encode('first chunk'), TAG_MESSAGE);
    expect(ssPull(pullWrongInterval, ct0)).toBeNull();
  });
});

describe('authentication, tampering, reordering, and error recovery', () => {
  test('fails with wrong key or any single-bit flip in header', () => {
    const key = randomBytes(KEY_BYTES);
    const wrongKey = flipBit(key, 0);
    const { state: pushState, header } = ssInitPush(key);
    const ct = ssPush(pushState, encoder.encode('secret'), TAG_FINAL);

    expect(ssPull(ssInitPull(header, wrongKey), ct)).toBeNull();

    for (let byteIdx = 0; byteIdx < HEADER_BYTES; byteIdx++) {
      for (const bitMask of [0x01, 0x80]) {
        const badHeader = flipBit(header, byteIdx, bitMask);
        expect(ssPull(ssInitPull(badHeader, key), ct)).toBeNull();
      }
    }
  });

  test('detects flipping every byte position of ciphertext (tag byte, payload, and Poly1305 MAC)', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const msg = encoder.encode('authenticate every single byte');
    const ct = ssPush(pushState, msg, TAG_FINAL);
    const pullState = ssInitPull(header, key);

    for (let i = 0; i < ct.byteLength; i++) {
      const tampered = flipBit(ct, i);
      expect(ssPull(pullState, tampered)).toBeNull();
      expect(pullState.counter).toBe(0n);
      expect(pullState.epochCounter).toBe(0n);
      expect(pullState.finalized).toBe(false);
    }

    expect(ssPull(pullState, ct)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('rejects truncated, oversized, empty, and non-Uint8Array ciphertexts without mutating state', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const msg = encoder.encode('valid chunk');
    const ct = ssPush(pushState, msg, TAG_FINAL);

    for (const shortLen of [0, 1, 8, ABYTES - 1]) {
      expect(ssPull(pullState, ct.subarray(0, shortLen))).toBeNull();
    }
    expect(ssPull(pullState, ct.subarray(0, ct.byteLength - 1))).toBeNull();

    const extended = new Uint8Array(ct.byteLength + 1);
    extended.set(ct, 0);
    expect(ssPull(pullState, extended)).toBeNull();

    expect(ssPull(pullState, 'not-bytes' as unknown as Uint8Array)).toBeNull();
    expect(ssPull(pullState, null as unknown as Uint8Array)).toBeNull();

    expect(pullState.counter).toBe(0n);
    expect(pullState.finalized).toBe(false);
    expect(ssPull(pullState, ct)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('detects chunk reordering, replay, omission, duplication, and cross-stream injection', () => {
    const key = randomBytes(KEY_BYTES);
    const streamA = ssInitPush(key);
    const streamB = ssInitPush(key);

    const m0 = encoder.encode('chunk-0');
    const m1 = encoder.encode('chunk-1');
    const m2 = encoder.encode('chunk-2');

    const a0 = ssPush(streamA.state, m0, TAG_MESSAGE);
    const a1 = ssPush(streamA.state, m1, TAG_MESSAGE);
    const a2 = ssPush(streamA.state, m2, TAG_FINAL);
    const b0 = ssPush(streamB.state, m0, TAG_MESSAGE);

    const pullReorder = ssInitPull(streamA.header, key);
    expect(ssPull(pullReorder, a1)).toBeNull();
    expect(ssPull(pullReorder, a2)).toBeNull();
    expect(ssPull(pullReorder, b0)).toBeNull();

    expect(ssPull(pullReorder, a0)).toEqual({ message: m0, tag: TAG_MESSAGE });

    expect(ssPull(pullReorder, a0)).toBeNull();
    expect(ssPull(pullReorder, a2)).toBeNull();

    expect(ssPull(pullReorder, a1)).toEqual({ message: m1, tag: TAG_MESSAGE });
    expect(ssPull(pullReorder, a2)).toEqual({ message: m2, tag: TAG_FINAL });
  });
});

describe('tag validation, confidentiality, and single-pass pull security', () => {
  test('rejects invalid tags on ssPush including values that would silently truncate mod 256', () => {
    const key = randomBytes(KEY_BYTES);
    const { state } = ssInitPush(key);
    const msg = encoder.encode('test');

    for (const badTag of [-1, 3, 4, 128, 255, 256, 257, 258, 1.5, Number.NaN, Infinity]) {
      expect(() => ssPush(state, msg, badTag as unknown as StreamTag)).toThrow(RangeError);
    }

    expect(state.counter).toBe(0n);
    expect(state.epochCounter).toBe(0n);
    expect(state.finalized).toBe(false);
  });

  test('rejects a peer-forged ciphertext containing an unknown tag byte without advancing state', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const bogusPlain = new Uint8Array([99, 1, 2, 3, 4]);
    const nonce = buildExpectedNonce(pullState.noncePrefix, 0n);
    const aad = buildExpectedAad(pullState.signature, 0n);
    const forgedUnknownTagCt = xchacha20poly1305(pullState.key, nonce, aad).encrypt(bogusPlain);

    expect(ssPull(pullState, forgedUnknownTagCt)).toBeNull();
    expect(pullState.counter).toBe(0n);
    expect(pullState.epochCounter).toBe(0n);
    expect(pullState.finalized).toBe(false);

    const validMsg = encoder.encode('real chunk');
    const validCt = ssPush(pushState, validMsg, TAG_FINAL);
    expect(ssPull(pullState, validCt)).toEqual({ message: validMsg, tag: TAG_FINAL });
  });

  test('handles all valid tags (TAG_MESSAGE, TAG_REKEY, TAG_FINAL) with identical overhead', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const payload = encoder.encode('same-length payload');
    const ctMsg = ssPush(pushState, payload, TAG_MESSAGE);
    const ctRekey = ssPush(pushState, payload, TAG_REKEY);
    const ctFinal = ssPush(pushState, payload, TAG_FINAL);

    expect(ctMsg.byteLength).toBe(payload.byteLength + ABYTES);
    expect(ctRekey.byteLength).toBe(payload.byteLength + ABYTES);
    expect(ctFinal.byteLength).toBe(payload.byteLength + ABYTES);

    expect(ssPull(pullState, ctMsg)).toEqual({ message: payload, tag: TAG_MESSAGE });
    expect(ssPull(pullState, ctRekey)).toEqual({ message: payload, tag: TAG_REKEY });
    expect(ssPull(pullState, ctFinal)).toEqual({ message: payload, tag: TAG_FINAL });
  });
});

describe('automatic rekeying, explicit rekeying, and forward secrecy', () => {
  test('automatically rekeys at exact rekeyInterval boundaries across many epochs', () => {
    const key = randomBytes(KEY_BYTES);
    const rekeyInterval = 3n;
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval });
    const pullState = ssInitPull(header, key, { rekeyInterval });

    const seenKeys = new Set<string>([Buffer.from(pushState.key).toString('hex')]);
    const seenPrefixes = new Set<string>([Buffer.from(pushState.noncePrefix).toString('hex')]);

    const totalMessages = 14;
    for (let i = 0; i < totalMessages; i++) {
      const msg = encoder.encode(`epoch-message-${i}`);
      const isLast = i === totalMessages - 1;
      const tag: StreamTag = isLast ? TAG_FINAL : TAG_MESSAGE;

      const prevKeyRef = pushState.key;
      const prevPrefixRef = pushState.noncePrefix;

      const ct = ssPush(pushState, msg, tag);
      const res = ssPull(pullState, ct);
      expect(res).toEqual({ message: msg, tag });

      const expectedCounter = BigInt(i + 1);
      expect(pushState.counter).toBe(expectedCounter);
      expect(pullState.counter).toBe(expectedCounter);

      if (!isLast) {
        const expectedRekeys = expectedCounter / rekeyInterval;
        const expectedEpochCounter = expectedCounter % rekeyInterval;
        expect(pushState.rekeyCount).toBe(expectedRekeys);
        expect(pullState.rekeyCount).toBe(expectedRekeys);
        expect(pushState.epochCounter).toBe(expectedEpochCounter);
        expect(pullState.epochCounter).toBe(expectedEpochCounter);

        if (expectedEpochCounter === 0n) {
          expect(isAllZero(prevKeyRef)).toBe(true);
          expect(isAllZero(prevPrefixRef)).toBe(true);
          expect(pushState.key).toEqual(pullState.key);
          expect(pushState.noncePrefix).toEqual(pullState.noncePrefix);
          seenKeys.add(Buffer.from(pushState.key).toString('hex'));
          seenPrefixes.add(Buffer.from(pushState.noncePrefix).toString('hex'));
        }
      }
    }

    expect(seenKeys.size).toBe(5);
    expect(seenPrefixes.size).toBe(5);
  });

  test('supports rekeyInterval = 1n (rekey after every single chunk)', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval: 1n });
    const pullState = ssInitPull(header, key, { rekeyInterval: 1n });

    for (let i = 0; i < 6; i++) {
      const msg = encoder.encode(`per-chunk-rekey-${i}`);
      const tag: StreamTag = i === 5 ? TAG_FINAL : TAG_MESSAGE;
      const ct = ssPush(pushState, msg, tag);
      expect(ssPull(pullState, ct)).toEqual({ message: msg, tag });
      if (tag !== TAG_FINAL) {
        expect(pushState.epochCounter).toBe(0n);
        expect(pushState.rekeyCount).toBe(BigInt(i + 1));
      }
    }
  });

  test('supports in-band TAG_REKEY and avoids double-rekey when TAG_REKEY lands on rekeyInterval boundary', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval: 2n });
    const pullState = ssInitPull(header, key, { rekeyInterval: 2n });

    const ct0 = ssPush(pushState, encoder.encode('rekey early'), TAG_REKEY);
    expect(pushState.rekeyCount).toBe(1n);
    expect(pushState.epochCounter).toBe(0n);
    expect(ssPull(pullState, ct0)).toEqual({
      message: encoder.encode('rekey early'),
      tag: TAG_REKEY,
    });
    expect(pullState.rekeyCount).toBe(1n);
    expect(pullState.epochCounter).toBe(0n);

    const ct1 = ssPush(pushState, encoder.encode('normal'), TAG_MESSAGE);
    const ct2 = ssPush(pushState, encoder.encode('rekey on boundary'), TAG_REKEY);
    expect(pushState.rekeyCount).toBe(2n);
    expect(pushState.epochCounter).toBe(0n);

    expect(ssPull(pullState, ct1)).toEqual({ message: encoder.encode('normal'), tag: TAG_MESSAGE });
    expect(ssPull(pullState, ct2)).toEqual({
      message: encoder.encode('rekey on boundary'),
      tag: TAG_REKEY,
    });
    expect(pullState.rekeyCount).toBe(2n);
    expect(pullState.epochCounter).toBe(0n);

    const ct3 = ssPush(pushState, encoder.encode('after boundary'), TAG_FINAL);
    expect(ssPull(pullState, ct3)).toEqual({
      message: encoder.encode('after boundary'),
      tag: TAG_FINAL,
    });
  });

  test('supports explicit out-of-band ssRekey() and rejects desynchronized streams (libsodium pattern)', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const msg0 = encoder.encode('before manual rekey');
    const ct0 = ssPush(pushState, msg0, TAG_MESSAGE);
    expect(ssPull(pullState, ct0)).toEqual({ message: msg0, tag: TAG_MESSAGE });

    const oldPushKeyRef = pushState.key;
    ssRekey(pushState);
    expect(isAllZero(oldPushKeyRef)).toBe(true);
    expect(pushState.rekeyCount).toBe(1n);
    expect(pushState.epochCounter).toBe(0n);

    const msg1 = encoder.encode('after manual rekey');
    const ct1 = ssPush(pushState, msg1, TAG_MESSAGE);

    expect(ssPull(pullState, ct1)).toBeNull();
    expect(pullState.counter).toBe(1n);

    ssRekey(pullState);
    expect(ssPull(pullState, ct1)).toEqual({ message: msg1, tag: TAG_MESSAGE });

    const keyBeforeDouble = pushState.key.slice();
    ssRekey(pushState);
    const keyAfterFirst = pushState.key.slice();
    ssRekey(pushState);
    const keyAfterSecond = pushState.key.slice();
    expect(keyAfterFirst).not.toEqual(keyBeforeDouble);
    expect(keyAfterSecond).not.toEqual(keyAfterFirst);
    expect(keyAfterSecond).not.toEqual(keyBeforeDouble);

    ssRekey(pullState);
    ssRekey(pullState);

    const msg2 = encoder.encode('after double manual rekey');
    const ct2 = ssPush(pushState, msg2, TAG_FINAL);
    expect(ssPull(pullState, ct2)).toEqual({ message: msg2, tag: TAG_FINAL });
  });

  test('provides forward secrecy: post-rekey state cannot decrypt earlier-epoch ciphertexts', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval: 2n });
    const pullState = ssInitPull(header, key, { rekeyInterval: 2n });

    const secret0 = encoder.encode('past secret chunk 0');
    const secret1 = encoder.encode('past secret chunk 1');
    const ct0 = ssPush(pushState, secret0, TAG_MESSAGE);
    const ct1 = ssPush(pushState, secret1, TAG_MESSAGE);

    expect(pushState.rekeyCount).toBe(1n);

    const compromisedKey = pushState.key.slice();
    const compromisedPrefix = pushState.noncePrefix.slice();

    for (const [ct, idx] of [
      [ct0, 0n],
      [ct1, 1n],
    ] as const) {
      expect(() =>
        xchacha20poly1305(
          compromisedKey,
          buildExpectedNonce(compromisedPrefix, idx),
          buildExpectedAad(SIGNATURE, idx),
        ).decrypt(ct),
      ).toThrow();
    }

    expect(ssPull(pullState, ct0)).toEqual({ message: secret0, tag: TAG_MESSAGE });
    expect(ssPull(pullState, ct1)).toEqual({ message: secret1, tag: TAG_MESSAGE });
  });
});

describe('large counters (crossing 2^32, 2^64, and MAX_COUNTER = 2^128 - 1)', () => {
  test('handles global counter crossing 2^32 and 2^64 cleanly without wrapping AAD counter', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval: 3n });
    const pullState = ssInitPull(header, key, { rekeyInterval: 3n });

    const startCounter = (1n << 64n) - 2n;
    pushState.counter = startCounter;
    pullState.counter = startCounter;

    const epochKey0 = pushState.key.slice();
    const epochPrefix0 = pushState.noncePrefix.slice();

    const cts: Uint8Array[] = [];
    const msgs: Uint8Array<ArrayBuffer>[] = [];

    for (let i = 0; i < 5; i++) {
      const msg = encoder.encode(`high-counter-${i}`);
      msgs.push(msg);
      const tag: StreamTag = i === 4 ? TAG_FINAL : TAG_MESSAGE;
      cts.push(ssPush(pushState, msg, tag));
    }

    const counter2Pow64 = 1n << 64n;
    const nonceAt2 = buildExpectedNonce(epochPrefix0, 2n);
    const direct = xchacha20poly1305(
      epochKey0,
      nonceAt2,
      buildExpectedAad(SIGNATURE, counter2Pow64),
    ).decrypt(cts[2]);
    expect(direct[0]).toBe(TAG_MESSAGE);
    expect(direct.subarray(1)).toEqual(msgs[2]);

    expect(() =>
      xchacha20poly1305(epochKey0, nonceAt2, buildExpectedAad(SIGNATURE, 0n)).decrypt(cts[2]),
    ).toThrow();

    for (let i = 0; i < 5; i++) {
      const res = ssPull(pullState, cts[i]);
      expect(res).toEqual({ message: msgs[i], tag: i === 4 ? TAG_FINAL : TAG_MESSAGE });
    }
    expect(pullState.counter).toBe(startCounter + 5n);
  });

  test('processes final allowed chunk at MAX_COUNTER (2^128 - 1) and refuses further messages without wrapping', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key, { rekeyInterval: 1n });
    const pullState = ssInitPull(header, key, { rekeyInterval: 1n });

    pushState.counter = MAX_COUNTER;
    pullState.counter = MAX_COUNTER;

    const lastAllowed = encoder.encode('chunk at 2^128 - 1');

    const ct = ssPush(pushState, lastAllowed, TAG_MESSAGE);
    expect(pushState.finalized).toBe(true);
    expect(isAllZero(pushState.key)).toBe(true);
    expect(isAllZero(pushState.noncePrefix)).toBe(true);

    expect(() => ssPush(pushState, encoder.encode('overflow'), TAG_MESSAGE)).toThrow();
    expect(() => ssRekey(pushState)).toThrow();

    const pulled = ssPull(pullState, ct);
    expect(pulled).toEqual({ message: lastAllowed, tag: TAG_MESSAGE });
    expect(pullState.finalized).toBe(true);
    expect(isAllZero(pullState.key)).toBe(true);
    expect(isAllZero(pullState.noncePrefix)).toBe(true);

    expect(ssPull(pullState, ct)).toBeNull();
    expect(() => ssRekey(pullState)).toThrow();
  });

  test('rejects pushing, pulling, or rekeying if counter is already past MAX_COUNTER', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    pushState.counter = MAX_COUNTER + 1n;
    pullState.counter = MAX_COUNTER + 1n;

    expect(() => ssPush(pushState, encoder.encode('too far'), TAG_MESSAGE)).toThrow(RangeError);
    expect(() => ssRekey(pushState)).toThrow(RangeError);
    expect(ssPull(pullState, new Uint8Array(ABYTES))).toBeNull();
  });
});

describe('finalization, ssDestroy(), direction enforcement, and corrupted state guards', () => {
  test('zeroizes key material on TAG_FINAL and rejects any subsequent ssPush, ssPull, or ssRekey', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const ct = ssPush(pushState, encoder.encode('goodbye'), TAG_FINAL);
    expect(pushState.finalized).toBe(true);
    expect(isAllZero(pushState.key)).toBe(true);
    expect(isAllZero(pushState.noncePrefix)).toBe(true);

    expect(() => ssPush(pushState, encoder.encode('after final'), TAG_MESSAGE)).toThrow();
    expect(() => ssRekey(pushState)).toThrow();

    expect(ssPull(pullState, ct)).toEqual({ message: encoder.encode('goodbye'), tag: TAG_FINAL });
    expect(pullState.finalized).toBe(true);
    expect(isAllZero(pullState.key)).toBe(true);
    expect(isAllZero(pullState.noncePrefix)).toBe(true);

    expect(ssPull(pullState, ct)).toBeNull();
    expect(() => ssRekey(pullState)).toThrow();
  });

  test('ssDestroy() immediately wipes secrets, finalizes state, and is idempotent', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const ct = ssPush(pushState, encoder.encode('in-flight'), TAG_MESSAGE);

    ssDestroy(pushState);
    ssDestroy(pushState);
    expect(pushState.finalized).toBe(true);
    expect(isAllZero(pushState.key)).toBe(true);
    expect(isAllZero(pushState.noncePrefix)).toBe(true);
    expect(() => ssPush(pushState, encoder.encode('after destroy'), TAG_MESSAGE)).toThrow();
    expect(() => ssRekey(pushState)).toThrow();

    ssDestroy(pullState);
    ssDestroy(pullState);
    expect(pullState.finalized).toBe(true);
    expect(isAllZero(pullState.key)).toBe(true);
    expect(isAllZero(pullState.noncePrefix)).toBe(true);
    expect(ssPull(pullState, ct)).toBeNull();
    expect(() => ssRekey(pullState)).toThrow();
  });

  test('enforces stream direction: rejects pullState passed to ssPush() and pushState passed to ssPull()', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    expect(() => ssPush(pullState as unknown as PushState, encoder.encode('wrong dir'))).toThrow(
      TypeError,
    );
    expect(() => ssPull(pushState as unknown as PullState, new Uint8Array(ABYTES))).toThrow(
      TypeError,
    );
  });

  test('rejects corrupted or tampered StreamState fields instead of silently wrapping', () => {
    const key = randomBytes(KEY_BYTES);
    const makePush = () => ssInitPush(key).state;

    const negCounter = makePush();
    negCounter.counter = -1n;
    expect(() => ssPush(negCounter, new Uint8Array(4))).toThrow(RangeError);

    const negEpoch = makePush();
    negEpoch.epochCounter = -1n;
    expect(() => ssPush(negEpoch, new Uint8Array(4))).toThrow(RangeError);

    const overEpoch = makePush();
    overEpoch.epochCounter = overEpoch.rekeyInterval;
    expect(() => ssPush(overEpoch, new Uint8Array(4))).toThrow(RangeError);

    const badKeyLen = makePush();
    badKeyLen.key = new Uint8Array(16);
    expect(() => ssPush(badKeyLen, new Uint8Array(4))).toThrow(RangeError);

    const badPrefixLen = makePush();
    badPrefixLen.noncePrefix = new Uint8Array(8);
    expect(() => ssPush(badPrefixLen, new Uint8Array(4))).toThrow(RangeError);

    expect(() => ssPush(null as unknown as PushState, new Uint8Array(4))).toThrow(TypeError);
    expect(() => ssDestroy(null as unknown as PushState)).toThrow(TypeError);
  });

  test('rejects non-Uint8Array message or additionalData on ssPush and ssPull', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    expect(() => ssPush(pushState, 'hello' as unknown as Uint8Array)).toThrow(TypeError);
    expect(() =>
      ssPush(pushState, encoder.encode('hi'), TAG_MESSAGE, 'aad' as unknown as Uint8Array),
    ).toThrow(TypeError);

    const ct = ssPush(pushState, encoder.encode('hi'), TAG_FINAL);
    expect(() => ssPull(pullState, ct, 'aad' as unknown as Uint8Array)).toThrow(TypeError);
  });

  test('wipes temporary buffers when buildAad or hkdf throws', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const pullState = ssInitPull(header, key);

    const validCt = ssPush(pushState, encoder.encode('seed'), TAG_MESSAGE);

    const badAd = new Uint8Array(0);
    Object.defineProperty(badAd, 'byteLength', { value: Number.MAX_SAFE_INTEGER });

    const origSetBigUint64 = DataView.prototype.setBigUint64;
    const seenBuffers: Uint8Array[] = [];
    const dvSpy = spyOn(DataView.prototype, 'setBigUint64').mockImplementation(function (
      this: DataView,
      byteOffset: number,
      value: bigint,
      littleEndian?: boolean,
    ) {
      seenBuffers.push(new Uint8Array(this.buffer, this.byteOffset, this.byteLength));
      return origSetBigUint64.call(this, byteOffset, value, littleEndian);
    });

    try {
      expect(() => ssPush(pushState, encoder.encode('secret'), TAG_MESSAGE, badAd)).toThrow(
        RangeError,
      );
      expect(() => ssPull(pullState, validCt, badAd)).toThrow(RangeError);
      expect(seenBuffers.every((buf) => isAllZero(buf))).toBe(true);
    } finally {
      dvSpy.mockRestore();
    }

    let capturedSalt: Uint8Array | undefined;
    const saltSpy = spyOn(DataView.prototype, 'setBigUint64').mockImplementation(function (
      this: DataView,
      byteOffset: number,
      value: bigint,
      littleEndian?: boolean,
    ) {
      if (this.byteLength === HEADER_BYTES + 16 + 8) {
        capturedSalt = new Uint8Array(this.buffer, this.byteOffset, this.byteLength);
      }
      return origSetBigUint64.call(this, byteOffset, value, littleEndian);
    });
    const shaSpy = spyOn(sha384, 'create').mockImplementation(() => {
      throw new Error('injected hkdf failure');
    });

    try {
      const prefixBefore = pushState.noncePrefix.slice();
      expect(() => ssRekey(pushState)).toThrow('injected hkdf failure');
      expect(capturedSalt).toBeDefined();
      expect(isAllZero(capturedSalt!)).toBe(true);
      expect(pushState.noncePrefix).toEqual(prefixBefore);
    } finally {
      shaSpy.mockRestore();
      saltSpy.mockRestore();
    }
  });
});

describe('FIPS 204 HashML-DSA-87 (SHA-512) streaming digital signatures', () => {
  const dsContext = encoder.encode(SIGNATURES.ds);
  const { publicKey: dsPk, secretKey: dsSk } = ml_dsa87.keygen();
  const { publicKey: otherPk } = ml_dsa87.keygen();

  test('exports expected ML-DSA-87 and SHA-512 byte-size constants', () => {
    expect(DS_PUBLIC_KEY_BYTES).toBe(2592);
    expect(DS_SECRET_KEY_BYTES).toBe(4896);
    expect(DS_SIGNATURE_BYTES).toBe(4627);
    expect(DS_DIGEST_BYTES).toBe(64);
    expect(DS_MAX_CONTEXT_BYTES).toBe(255);
    expect(dsContext.byteLength).toBe(64);
  });

  test('rejects invalid keys, malformed ETA secret key encodings, and invalid context options', () => {
    for (const badLen of [0, 1, 32, DS_SECRET_KEY_BYTES - 1, DS_SECRET_KEY_BYTES + 1]) {
      expect(() => dsInitSign(new Uint8Array(badLen))).toThrow(RangeError);
    }
    for (const badLen of [0, 1, 32, DS_PUBLIC_KEY_BYTES - 1, DS_PUBLIC_KEY_BYTES + 1]) {
      expect(() => dsInitVerify(new Uint8Array(badLen))).toThrow(RangeError);
    }
    for (const badType of [null, undefined, 'key', 123, {}]) {
      expect(() => dsInitSign(badType as unknown as Uint8Array)).toThrow(TypeError);
      expect(() => dsInitVerify(badType as unknown as Uint8Array)).toThrow(TypeError);
    }

    const badEtaSk = new Uint8Array(DS_SECRET_KEY_BYTES).fill(0xff);
    expect(isValidDsSecretKeyEncoding(badEtaSk)).toBe(false);
    expect(() => dsInitSign(badEtaSk)).toThrow(RangeError);
    expect(isValidDsSecretKeyEncoding(dsSk)).toBe(true);

    expect(() => dsInitSign(dsSk, { context: new Uint8Array(DS_MAX_CONTEXT_BYTES + 1) })).toThrow(
      RangeError,
    );
    expect(() => dsInitVerify(dsPk, { context: new Uint8Array(DS_MAX_CONTEXT_BYTES + 1) })).toThrow(
      RangeError,
    );
    expect(() => dsInitSign(dsSk, { context: 'ctx' as unknown as Uint8Array })).toThrow(TypeError);
    expect(() => dsInitVerify(dsPk, { context: null as unknown as Uint8Array })).toThrow(TypeError);

    const maxCtx = new Uint8Array(DS_MAX_CONTEXT_BYTES).fill(0x42);
    const s0 = dsInitSign(dsSk, { context: new Uint8Array(0) });
    const s255 = dsInitSign(dsSk, { context: maxCtx });
    dsDestroy(s0);
    dsDestroy(s255);
  });

  test('is bit-for-bit interoperable with noble ml_dsa87.prehash(sha512) for empty and SIGNATURES.ds contexts', () => {
    const prehash = ml_dsa87.prehash(sha512);
    const chunks = [
      new Uint8Array(0),
      encoder.encode('header-bytes-'),
      randomBytes(127),
      randomBytes(128),
      randomBytes(129),
      randomBytes(4096),
      encoder.encode('-tail'),
    ];
    const fullMessage = new Uint8Array(chunks.reduce((sum, c) => sum + c.byteLength, 0));
    let off = 0;
    for (const c of chunks) {
      fullMessage.set(c, off);
      off += c.byteLength;
    }

    const signDefault = dsInitSign(dsSk);
    for (const c of chunks) dsUpdate(signDefault, c);
    const sigDefault = dsFinalSign(signDefault, { extraEntropy: false });
    expect(sigDefault.byteLength).toBe(DS_SIGNATURE_BYTES);
    expect(sigDefault).toEqual(prehash.sign(fullMessage, dsSk, { extraEntropy: false }));
    expect(prehash.verify(sigDefault, fullMessage, dsPk)).toBe(true);

    const signDs = dsInitSign(dsSk, { context: dsContext });
    for (const c of chunks) dsUpdate(signDs, c);
    const sigDs = dsFinalSign(signDs, { extraEntropy: false });
    expect(sigDs).toEqual(
      prehash.sign(fullMessage, dsSk, { context: dsContext, extraEntropy: false }),
    );
    expect(prehash.verify(sigDs, fullMessage, dsPk, { context: dsContext })).toBe(true);

    const nobleSig = prehash.sign(fullMessage, dsSk, { context: dsContext });
    const verifyState = dsInitVerify(dsPk, { context: dsContext });
    for (let i = 0; i < fullMessage.byteLength; i += 37) {
      dsUpdate(verifyState, fullMessage.subarray(i, Math.min(i + 37, fullMessage.byteLength)));
    }
    expect(dsFinalVerify(verifyState, nobleSig)).toBe(true);

    const signEmpty = dsInitSign(dsSk, { context: dsContext });
    const sigEmpty = dsFinalSign(signEmpty);
    const verifyEmpty = dsInitVerify(dsPk, { context: dsContext });
    expect(dsFinalVerify(verifyEmpty, sigEmpty)).toBe(true);
    expect(prehash.verify(sigEmpty, new Uint8Array(0), dsPk, { context: dsContext })).toBe(true);
  });

  test('enforces domain separation (context mismatch fails verification) and isolates caller buffers', () => {
    const msg = encoder.encode('domain separated payload');
    const skCopy = dsSk.slice();
    const pkCopy = dsPk.slice();
    const ctxCopy = dsContext.slice();

    const signer = dsInitSign(skCopy, { context: ctxCopy });
    const verifier = dsInitVerify(pkCopy, { context: ctxCopy });

    skCopy.fill(0);
    pkCopy.fill(0xff);
    ctxCopy.fill(0xaa);

    dsUpdate(signer, makeSubarray(msg, 5, 9));
    const sig = dsFinalSign(signer);

    dsUpdate(verifier, makeSubarray(msg, 11, 3));
    expect(dsFinalVerify(verifier, makeSubarray(sig, 4, 6))).toBe(true);

    for (const wrongCtx of [
      undefined,
      new Uint8Array(0),
      encoder.encode(SIGNATURES.symmetric),
      encoder.encode(SIGNATURES.asymmetric),
      flipBit(dsContext, 0),
      dsContext.subarray(0, dsContext.byteLength - 1),
    ]) {
      const v = dsInitVerify(dsPk, wrongCtx ? { context: wrongCtx } : undefined);
      dsUpdate(v, msg);
      expect(dsFinalVerify(v, sig)).toBe(false);
    }
  });

  test('rejects tampered payloads, tampered signatures, wrong keys, and malformed signature lengths', () => {
    const payload = encoder.encode('authenticate every byte of this stream');
    const signer = dsInitSign(dsSk, { context: dsContext });
    dsUpdate(signer, payload);
    const sig = dsFinalSign(signer);

    for (const idx of [0, Math.floor(payload.byteLength / 2), payload.byteLength - 1]) {
      const v = dsInitVerify(dsPk, { context: dsContext });
      dsUpdate(v, flipBit(payload, idx));
      expect(dsFinalVerify(v, sig)).toBe(false);
    }

    for (const idx of [0, Math.floor(sig.byteLength / 2), sig.byteLength - 1]) {
      const v = dsInitVerify(dsPk, { context: dsContext });
      dsUpdate(v, payload);
      expect(dsFinalVerify(v, flipBit(sig, idx))).toBe(false);
    }

    const vWrongKey = dsInitVerify(otherPk, { context: dsContext });
    dsUpdate(vWrongKey, payload);
    expect(dsFinalVerify(vWrongKey, sig)).toBe(false);

    for (const badSig of [
      new Uint8Array(0),
      sig.subarray(0, DS_SIGNATURE_BYTES - 1),
      new Uint8Array(DS_SIGNATURE_BYTES + 1),
      'not-a-sig' as unknown as Uint8Array,
    ]) {
      const v = dsInitVerify(dsPk, { context: dsContext });
      dsUpdate(v, payload);
      expect(dsFinalVerify(v, badSig)).toBe(false);
      expect(v.finalized).toBe(true);
    }
  });

  test('wipes secretKey on finalization/dsDestroy, enforces direction, and blocks reuse after finalize', () => {
    const signer = dsInitSign(dsSk, { context: dsContext });
    const verifier = dsInitVerify(dsPk, { context: dsContext });

    expect(() => dsFinalSign(verifier as unknown as DsSignState)).toThrow(TypeError);
    expect(() =>
      dsFinalVerify(signer as unknown as DsVerifyState, new Uint8Array(DS_SIGNATURE_BYTES)),
    ).toThrow(TypeError);

    dsUpdate(signer, encoder.encode('once'));
    const sig = dsFinalSign(signer);
    expect(signer.finalized).toBe(true);
    expect(isAllZero(signer.secretKey)).toBe(true);
    expect(() => signer.hasher.update(new Uint8Array(1))).toThrow();
    expect(() => dsUpdate(signer, encoder.encode('again'))).toThrow();
    expect(() => dsFinalSign(signer)).toThrow();

    dsUpdate(verifier, encoder.encode('once'));
    expect(dsFinalVerify(verifier, sig)).toBe(true);
    expect(verifier.finalized).toBe(true);
    expect(() => verifier.hasher.update(new Uint8Array(1))).toThrow();
    expect(() => dsUpdate(verifier, encoder.encode('again'))).toThrow();
    expect(() => dsFinalVerify(verifier, sig)).toThrow();

    const aborted = dsInitSign(dsSk, { context: dsContext });
    dsUpdate(aborted, encoder.encode('partial stream before cancel'));
    expect(isAllZero(aborted.secretKey)).toBe(false);
    expect(() => aborted.hasher.update(new Uint8Array(0))).not.toThrow();
    dsDestroy(aborted);
    dsDestroy(aborted);
    expect(aborted.finalized).toBe(true);
    expect(isAllZero(aborted.secretKey)).toBe(true);
    expect(() => aborted.hasher.update(new Uint8Array(1))).toThrow();
    expect(() => dsUpdate(aborted, new Uint8Array(1))).toThrow();
    expect(() => dsFinalSign(aborted)).toThrow();

    const abortedVerify = dsInitVerify(dsPk, { context: dsContext });
    dsUpdate(abortedVerify, encoder.encode('partial verify stream'));
    expect(() => abortedVerify.hasher.update(new Uint8Array(0))).not.toThrow();
    dsDestroy(abortedVerify);
    dsDestroy(abortedVerify);
    expect(abortedVerify.finalized).toBe(true);
    expect(() => abortedVerify.hasher.update(new Uint8Array(1))).toThrow();
    expect(() => dsUpdate(abortedVerify, new Uint8Array(1))).toThrow();
    expect(() => dsFinalVerify(abortedVerify, sig)).toThrow();
  });

  test('dsStripSignature extracts trailing signature cleanly and Encrypt-then-Sign roundtrips with secretstream', () => {
    expect(dsStripSignature(new Uint8Array(0))).toBeNull();
    expect(dsStripSignature(new Uint8Array(DS_SIGNATURE_BYTES - 1))).toBeNull();

    const exact = randomBytes(DS_SIGNATURE_BYTES);
    const exactStripped = dsStripSignature(exact);
    expect(exactStripped).not.toBeNull();
    expect(exactStripped!.payload.byteLength).toBe(0);
    expect(exactStripped!.signature).toEqual(exact);

    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = ssInitPush(key);
    const signer = dsInitSign(dsSk, { context: dsContext });
    dsUpdate(signer, header);

    const plainChunks = [encoder.encode('chunk-A'), encoder.encode('chunk-B')];
    const ct0 = ssPush(pushState, plainChunks[0], TAG_MESSAGE);
    const ct1 = ssPush(pushState, plainChunks[1], TAG_FINAL);
    dsUpdate(signer, ct0);
    dsUpdate(signer, ct1);
    const signature = dsFinalSign(signer);

    const wire = new Uint8Array(
      header.byteLength + ct0.byteLength + ct1.byteLength + signature.byteLength,
    );
    let offset = 0;
    for (const part of [header, ct0, ct1, signature]) {
      wire.set(part, offset);
      offset += part.byteLength;
    }

    const stripped = dsStripSignature(makeSubarray(wire, 3, 5));
    expect(stripped).not.toBeNull();
    const verifier = dsInitVerify(dsPk, { context: dsContext });
    dsUpdate(verifier, stripped!.payload);
    expect(dsFinalVerify(verifier, stripped!.signature)).toBe(true);

    const strippedHeader = stripped!.payload.subarray(0, HEADER_BYTES);
    const strippedCt0 = stripped!.payload.subarray(HEADER_BYTES, HEADER_BYTES + ct0.byteLength);
    const strippedCt1 = stripped!.payload.subarray(HEADER_BYTES + ct0.byteLength);

    const pullState = ssInitPull(strippedHeader, key);
    expect(ssPull(pullState, strippedCt0)).toEqual({ message: plainChunks[0], tag: TAG_MESSAGE });
    expect(ssPull(pullState, strippedCt1)).toEqual({ message: plainChunks[1], tag: TAG_FINAL });
  });
});
