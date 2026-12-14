import { describe, expect, test } from 'bun:test';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { SIGNATURES } from '@/lib/constants';
import {
  ABYTES,
  DEFAULT_REKEY_INTERVAL,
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
  destroy,
  initPull,
  initPush,
  pull,
  push,
  rekey,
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

  test('rejects invalid keys and headers on initPush and initPull', () => {
    const validKey = randomBytes(KEY_BYTES);
    const validHeader = randomBytes(HEADER_BYTES);

    for (const badLen of [0, 1, 15, 16, 31, 33, 64]) {
      const badKey = randomBytes(badLen);
      expect(() => initPush(badKey)).toThrow(RangeError);
      expect(() => initPull(validHeader, badKey)).toThrow(RangeError);
    }

    for (const badLen of [0, 1, 8, 15, 17, 24, 32]) {
      const badHeader = randomBytes(badLen);
      expect(() => initPull(badHeader, validKey)).toThrow(RangeError);
    }

    for (const badType of [null, undefined, 'a'.repeat(32), new Array(32).fill(0), 123, {}]) {
      expect(() => initPush(badType as unknown as Uint8Array)).toThrow(TypeError);
      expect(() => initPull(validHeader, badType as unknown as Uint8Array)).toThrow(TypeError);
      expect(() => initPull(badType as unknown as Uint8Array, validKey)).toThrow(TypeError);
    }
  });

  test('rejects invalid StreamOptions (signature and rekeyInterval)', () => {
    const key = randomBytes(KEY_BYTES);
    const header = randomBytes(HEADER_BYTES);

    expect(() => initPush(key, { signature: new Uint8Array(0) })).toThrow(RangeError);
    expect(() => initPull(header, key, { signature: new Uint8Array(0) })).toThrow(RangeError);
    expect(() => initPush(key, { signature: 'sig' as unknown as Uint8Array })).toThrow(TypeError);
    expect(() => initPush(key, { signature: null as unknown as Uint8Array })).toThrow(TypeError);

    for (const badInterval of [-10n, -1n, 0n, MAX_REKEY_INTERVAL + 1n, 1n << 64n]) {
      expect(() => initPush(key, { rekeyInterval: badInterval })).toThrow(RangeError);
      expect(() => initPull(header, key, { rekeyInterval: badInterval })).toThrow(RangeError);
    }

    for (const badType of [10, '10', null, Number.NaN]) {
      expect(() => initPush(key, { rekeyInterval: badType as unknown as bigint })).toThrow(
        TypeError,
      );
    }

    expect(() => initPush(key, { rekeyInterval: 1n })).not.toThrow();
    expect(() => initPush(key, { rekeyInterval: MAX_REKEY_INTERVAL })).not.toThrow();
  });

  test('generates unique random headers and derives stream keys distinct from master key', () => {
    const key = randomBytes(KEY_BYTES);
    const a = initPush(key);
    const b = initPush(key);

    expect(a.header.byteLength).toBe(HEADER_BYTES);
    expect(b.header.byteLength).toBe(HEADER_BYTES);
    expect(a.header).not.toEqual(b.header);
    expect(a.state.key).not.toEqual(key);
    expect(b.state.key).not.toEqual(key);
    expect(a.state.key).not.toEqual(b.state.key);
    expect(a.state.noncePrefix).not.toEqual(b.state.noncePrefix);

    const msg = encoder.encode('identical plaintext');
    expect(push(a.state, msg, TAG_FINAL)).not.toEqual(push(b.state, msg, TAG_FINAL));
  });

  test('clones key, header, and signature so caller mutation or zeroization does not corrupt state', () => {
    const key = randomBytes(KEY_BYTES);
    const keyCopy = key.slice();
    const customSig = encoder.encode(SIGNATURES.symmetric);
    const customSigCopy = customSig.slice();

    const { state: pushState, header } = initPush(key, { signature: customSig });
    const headerCopy = header.slice();

    key.fill(0);
    header.fill(0xff);
    customSig.fill(0x55);

    const pullState = initPull(headerCopy, keyCopy, { signature: customSigCopy });
    keyCopy.fill(0);
    headerCopy.fill(0xee);
    customSigCopy.fill(0x44);

    const msg1 = encoder.encode('still works after zeroing caller key');
    const msg2 = encoder.encode('final chunk');

    const ct1 = push(pushState, msg1, TAG_MESSAGE);
    const ct2 = push(pushState, msg2, TAG_FINAL);

    expect(pull(pullState, ct1)).toEqual({ message: msg1, tag: TAG_MESSAGE });
    expect(pull(pullState, ct2)).toEqual({ message: msg2, tag: TAG_FINAL });
  });

  test('mutating the exported SIGNATURE constant does not corrupt default streams', () => {
    const originalByte0 = SIGNATURE[0];
    try {
      SIGNATURE[0] ^= 0xff;
      const key = randomBytes(KEY_BYTES);
      const { state: pushState, header } = initPush(key);
      const pullState = initPull(header, key);

      const expectedDefaultSig = encoder.encode('paslaptis-secretstream-v1');
      expect(pushState.signature).toEqual(expectedDefaultSig);
      expect(pullState.signature).toEqual(expectedDefaultSig);

      const msg = encoder.encode('isolated default signature');
      const ct = push(pushState, msg, TAG_FINAL);
      expect(pull(pullState, ct)).toEqual({ message: msg, tag: TAG_FINAL });
    } finally {
      SIGNATURE[0] = originalByte0;
    }
  });
});

describe('core stream encryption, decryption, and wire format', () => {
  test('roundtrips single-chunk and multi-chunk streams across diverse sizes including empty payloads', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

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
      const ct = push(pushState, msg, tag);
      expect(ct.byteLength).toBe(msg.byteLength + ABYTES);
      return ct;
    });

    for (let i = 0; i < payloads.length; i++) {
      const res = pull(pullState, ciphertexts[i]);
      expect(res).not.toBeNull();
      expect(res!.message).toEqual(payloads[i]);
      expect(res!.tag).toBe(i === payloads.length - 1 ? TAG_FINAL : TAG_MESSAGE);
      expect(res!.message.byteOffset).toBe(0);
      expect(res!.message.buffer.byteLength).toBe(payloads[i].byteLength);
    }
  });

  test('defaults push tag to TAG_MESSAGE when omitted', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const msg = encoder.encode('default tag message');
    const ct = push(pushState, msg);
    const res = pull(pullState, ct);
    expect(res).toEqual({ message: msg, tag: TAG_MESSAGE });
  });

  test('produces distinct ciphertexts for repeated identical messages in the same stream', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const msg = encoder.encode('repeated identical message');
    const ct0 = push(pushState, msg, TAG_MESSAGE);
    const ct1 = push(pushState, msg, TAG_MESSAGE);
    const ct2 = push(pushState, msg, TAG_FINAL);

    expect(ct0).not.toEqual(ct1);
    expect(ct1).not.toEqual(ct2);
    expect(ct0).not.toEqual(ct2);

    expect(pull(pullState, ct0)).toEqual({ message: msg, tag: TAG_MESSAGE });
    expect(pull(pullState, ct1)).toEqual({ message: msg, tag: TAG_MESSAGE });
    expect(pull(pullState, ct2)).toEqual({ message: msg, tag: TAG_FINAL });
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

    const { state: pushState, header } = initPush(keyView, { signature: sigView });
    const headerView = makeSubarray(header, 9, 5);
    const pullState = initPull(headerView, keyView, { signature: sigView });

    const ct = push(pushState, msgView, TAG_FINAL, adView);
    const ctView = makeSubarray(ct, 11, 13);

    expect(msgView).toEqual(msgRaw);
    expect(adView).toEqual(adRaw);

    const res = pull(pullState, ctView, adView);
    expect(res).toEqual({ message: msgRaw, tag: TAG_FINAL });
    expect(ctView).toEqual(ct);
  });

  test('does not leak the encrypted tag byte inside returned message ArrayBuffer', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const msg = encoder.encode('clean buffer');
    const ct = push(pushState, msg, TAG_FINAL);
    const res = pull(pullState, ct);
    expect(res).not.toBeNull();
    expect(res!.message.byteOffset).toBe(0);
    expect(res!.message.byteLength).toBe(msg.byteLength);
    expect(res!.message.buffer.byteLength).toBe(msg.byteLength);
  });
});

describe('AAD binding (SIGNATURE + counter + optional additionalData)', () => {
  test('authenticates SIGNATURE + 128-bit counter as XChaCha20-Poly1305 AAD and encrypts tag in payload', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const epochKey = pushState.key.slice();
    const epochNoncePrefix = pushState.noncePrefix.slice();

    const msg0 = encoder.encode('chunk zero');
    const msg1 = encoder.encode('chunk one');
    const ct0 = push(pushState, msg0, TAG_MESSAGE);
    const ct1 = push(pushState, msg1, TAG_FINAL);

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

    expect(pull(pullState, ct0)).toEqual({ message: msg0, tag: TAG_MESSAGE });
    expect(pull(pullState, ct1)).toEqual({ message: msg1, tag: TAG_FINAL });
  });

  test('binds custom SIGNATURE (e.g. symmetric vs asymmetric) and per-chunk additionalData', () => {
    const key = randomBytes(KEY_BYTES);
    const symSig = encoder.encode(SIGNATURES.symmetric);
    const asymSig = encoder.encode(SIGNATURES.asymmetric);

    const { state: pushState, header } = initPush(key, { signature: symSig });
    const pullSym = initPull(header, key, { signature: symSig });
    const pullAsym = initPull(header, key, { signature: asymSig });
    const pullDefault = initPull(header, key);

    const epochKey = pushState.key.slice();
    const epochNoncePrefix = pushState.noncePrefix.slice();
    const msg = encoder.encode('context-bound payload');
    const ad = encoder.encode('chunk-header-metadata');

    const ct = push(pushState, msg, TAG_MESSAGE, ad);

    const directPlain = xchacha20poly1305(
      epochKey,
      buildExpectedNonce(epochNoncePrefix, 0n),
      buildExpectedAad(symSig, 0n, ad),
    ).decrypt(ct);
    expect(directPlain[0]).toBe(TAG_MESSAGE);
    expect(directPlain.subarray(1)).toEqual(msg);

    expect(pull(pullAsym, ct, ad)).toBeNull();
    expect(pull(pullDefault, ct, ad)).toBeNull();

    expect(pull(pullSym, ct)).toBeNull();
    expect(pull(pullSym, ct, new Uint8Array(0))).toBeNull();
    expect(pull(pullSym, ct, flipBit(ad, 0))).toBeNull();
    expect(pull(pullSym, ct, ad.subarray(0, ad.byteLength - 1))).toBeNull();

    expect(pull(pullSym, ct, ad)).toEqual({ message: msg, tag: TAG_MESSAGE });

    const ctNoAd = push(pushState, msg, TAG_MESSAGE);
    expect(pull(pullSym, ctNoAd, encoder.encode('unexpected'))).toBeNull();
    expect(pull(pullSym, ctNoAd, new Uint8Array(0))).toEqual({ message: msg, tag: TAG_MESSAGE });

    const ctEmptyAd = push(pushState, msg, TAG_FINAL, new Uint8Array(0));
    expect(pull(pullSym, ctEmptyAd)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('rejects mismatched rekeyInterval immediately on chunk 0', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key, { rekeyInterval: 5n });
    const pullWrongInterval = initPull(header, key, { rekeyInterval: 6n });

    const ct0 = push(pushState, encoder.encode('first chunk'), TAG_MESSAGE);
    expect(pull(pullWrongInterval, ct0)).toBeNull();
  });
});

describe('authentication, tampering, reordering, and error recovery', () => {
  test('fails with wrong key or any single-bit flip in header', () => {
    const key = randomBytes(KEY_BYTES);
    const wrongKey = flipBit(key, 0);
    const { state: pushState, header } = initPush(key);
    const ct = push(pushState, encoder.encode('secret'), TAG_FINAL);

    expect(pull(initPull(header, wrongKey), ct)).toBeNull();

    for (let byteIdx = 0; byteIdx < HEADER_BYTES; byteIdx++) {
      for (const bitMask of [0x01, 0x80]) {
        const badHeader = flipBit(header, byteIdx, bitMask);
        expect(pull(initPull(badHeader, key), ct)).toBeNull();
      }
    }
  });

  test('detects flipping every byte position of ciphertext (tag byte, payload, and Poly1305 MAC)', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const msg = encoder.encode('authenticate every single byte');
    const ct = push(pushState, msg, TAG_FINAL);
    const pullState = initPull(header, key);

    for (let i = 0; i < ct.byteLength; i++) {
      const tampered = flipBit(ct, i);
      expect(pull(pullState, tampered)).toBeNull();
      expect(pullState.counter).toBe(0n);
      expect(pullState.epochCounter).toBe(0n);
      expect(pullState.finalized).toBe(false);
    }

    expect(pull(pullState, ct)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('rejects truncated, oversized, empty, and non-Uint8Array ciphertexts without mutating state', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const msg = encoder.encode('valid chunk');
    const ct = push(pushState, msg, TAG_FINAL);

    for (const shortLen of [0, 1, 8, ABYTES - 1]) {
      expect(pull(pullState, ct.subarray(0, shortLen))).toBeNull();
    }
    expect(pull(pullState, ct.subarray(0, ct.byteLength - 1))).toBeNull();

    const extended = new Uint8Array(ct.byteLength + 1);
    extended.set(ct, 0);
    expect(pull(pullState, extended)).toBeNull();

    expect(pull(pullState, 'not-bytes' as unknown as Uint8Array)).toBeNull();
    expect(pull(pullState, null as unknown as Uint8Array)).toBeNull();

    expect(pullState.counter).toBe(0n);
    expect(pullState.finalized).toBe(false);
    expect(pull(pullState, ct)).toEqual({ message: msg, tag: TAG_FINAL });
  });

  test('detects chunk reordering, replay, omission, duplication, and cross-stream injection', () => {
    const key = randomBytes(KEY_BYTES);
    const streamA = initPush(key);
    const streamB = initPush(key);

    const m0 = encoder.encode('chunk-0');
    const m1 = encoder.encode('chunk-1');
    const m2 = encoder.encode('chunk-2');

    const a0 = push(streamA.state, m0, TAG_MESSAGE);
    const a1 = push(streamA.state, m1, TAG_MESSAGE);
    const a2 = push(streamA.state, m2, TAG_FINAL);
    const b0 = push(streamB.state, m0, TAG_MESSAGE);

    const pullReorder = initPull(streamA.header, key);
    expect(pull(pullReorder, a1)).toBeNull();
    expect(pull(pullReorder, a2)).toBeNull();
    expect(pull(pullReorder, b0)).toBeNull();

    expect(pull(pullReorder, a0)).toEqual({ message: m0, tag: TAG_MESSAGE });

    expect(pull(pullReorder, a0)).toBeNull();
    expect(pull(pullReorder, a2)).toBeNull();

    expect(pull(pullReorder, a1)).toEqual({ message: m1, tag: TAG_MESSAGE });
    expect(pull(pullReorder, a2)).toEqual({ message: m2, tag: TAG_FINAL });
  });
});

describe('tag validation, confidentiality, and single-pass pull security', () => {
  test('rejects invalid tags on push including values that would silently truncate mod 256', () => {
    const key = randomBytes(KEY_BYTES);
    const { state } = initPush(key);
    const msg = encoder.encode('test');

    for (const badTag of [-1, 3, 4, 128, 255, 256, 257, 258, 1.5, Number.NaN, Infinity]) {
      expect(() => push(state, msg, badTag as unknown as StreamTag)).toThrow(RangeError);
    }

    expect(state.counter).toBe(0n);
    expect(state.epochCounter).toBe(0n);
    expect(state.finalized).toBe(false);
  });

  test('rejects a peer-forged ciphertext containing an unknown tag byte without advancing state', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const bogusPlain = new Uint8Array([99, 1, 2, 3, 4]);
    const nonce = buildExpectedNonce(pullState.noncePrefix, 0n);
    const aad = buildExpectedAad(pullState.signature, 0n);
    const forgedUnknownTagCt = xchacha20poly1305(pullState.key, nonce, aad).encrypt(bogusPlain);

    expect(pull(pullState, forgedUnknownTagCt)).toBeNull();
    expect(pullState.counter).toBe(0n);
    expect(pullState.epochCounter).toBe(0n);
    expect(pullState.finalized).toBe(false);

    const validMsg = encoder.encode('real chunk');
    const validCt = push(pushState, validMsg, TAG_FINAL);
    expect(pull(pullState, validCt)).toEqual({ message: validMsg, tag: TAG_FINAL });
  });

  test('handles all valid tags (TAG_MESSAGE, TAG_REKEY, TAG_FINAL) with identical overhead', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const payload = encoder.encode('same-length payload');
    const ctMsg = push(pushState, payload, TAG_MESSAGE);
    const ctRekey = push(pushState, payload, TAG_REKEY);
    const ctFinal = push(pushState, payload, TAG_FINAL);

    expect(ctMsg.byteLength).toBe(payload.byteLength + ABYTES);
    expect(ctRekey.byteLength).toBe(payload.byteLength + ABYTES);
    expect(ctFinal.byteLength).toBe(payload.byteLength + ABYTES);

    expect(pull(pullState, ctMsg)).toEqual({ message: payload, tag: TAG_MESSAGE });
    expect(pull(pullState, ctRekey)).toEqual({ message: payload, tag: TAG_REKEY });
    expect(pull(pullState, ctFinal)).toEqual({ message: payload, tag: TAG_FINAL });
  });
});

describe('automatic rekeying, explicit rekeying, and forward secrecy', () => {
  test('automatically rekeys at exact rekeyInterval boundaries across many epochs', () => {
    const key = randomBytes(KEY_BYTES);
    const rekeyInterval = 3n;
    const { state: pushState, header } = initPush(key, { rekeyInterval });
    const pullState = initPull(header, key, { rekeyInterval });

    const seenKeys = new Set<string>([Buffer.from(pushState.key).toString('hex')]);
    const seenPrefixes = new Set<string>([Buffer.from(pushState.noncePrefix).toString('hex')]);

    const totalMessages = 14;
    for (let i = 0; i < totalMessages; i++) {
      const msg = encoder.encode(`epoch-message-${i}`);
      const isLast = i === totalMessages - 1;
      const tag: StreamTag = isLast ? TAG_FINAL : TAG_MESSAGE;

      const prevKeyRef = pushState.key;
      const prevPrefixRef = pushState.noncePrefix;

      const ct = push(pushState, msg, tag);
      const res = pull(pullState, ct);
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
    const { state: pushState, header } = initPush(key, { rekeyInterval: 1n });
    const pullState = initPull(header, key, { rekeyInterval: 1n });

    for (let i = 0; i < 6; i++) {
      const msg = encoder.encode(`per-chunk-rekey-${i}`);
      const tag: StreamTag = i === 5 ? TAG_FINAL : TAG_MESSAGE;
      const ct = push(pushState, msg, tag);
      expect(pull(pullState, ct)).toEqual({ message: msg, tag });
      if (tag !== TAG_FINAL) {
        expect(pushState.epochCounter).toBe(0n);
        expect(pushState.rekeyCount).toBe(BigInt(i + 1));
      }
    }
  });

  test('supports in-band TAG_REKEY and avoids double-rekey when TAG_REKEY lands on rekeyInterval boundary', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key, { rekeyInterval: 2n });
    const pullState = initPull(header, key, { rekeyInterval: 2n });

    const ct0 = push(pushState, encoder.encode('rekey early'), TAG_REKEY);
    expect(pushState.rekeyCount).toBe(1n);
    expect(pushState.epochCounter).toBe(0n);
    expect(pull(pullState, ct0)).toEqual({
      message: encoder.encode('rekey early'),
      tag: TAG_REKEY,
    });
    expect(pullState.rekeyCount).toBe(1n);
    expect(pullState.epochCounter).toBe(0n);

    const ct1 = push(pushState, encoder.encode('normal'), TAG_MESSAGE);
    const ct2 = push(pushState, encoder.encode('rekey on boundary'), TAG_REKEY);
    expect(pushState.rekeyCount).toBe(2n);
    expect(pushState.epochCounter).toBe(0n);

    expect(pull(pullState, ct1)).toEqual({ message: encoder.encode('normal'), tag: TAG_MESSAGE });
    expect(pull(pullState, ct2)).toEqual({
      message: encoder.encode('rekey on boundary'),
      tag: TAG_REKEY,
    });
    expect(pullState.rekeyCount).toBe(2n);
    expect(pullState.epochCounter).toBe(0n);

    const ct3 = push(pushState, encoder.encode('after boundary'), TAG_FINAL);
    expect(pull(pullState, ct3)).toEqual({
      message: encoder.encode('after boundary'),
      tag: TAG_FINAL,
    });
  });

  test('supports explicit out-of-band rekey() and rejects desynchronized streams (libsodium pattern)', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const msg0 = encoder.encode('before manual rekey');
    const ct0 = push(pushState, msg0, TAG_MESSAGE);
    expect(pull(pullState, ct0)).toEqual({ message: msg0, tag: TAG_MESSAGE });

    const oldPushKeyRef = pushState.key;
    rekey(pushState);
    expect(isAllZero(oldPushKeyRef)).toBe(true);
    expect(pushState.rekeyCount).toBe(1n);
    expect(pushState.epochCounter).toBe(0n);

    const msg1 = encoder.encode('after manual rekey');
    const ct1 = push(pushState, msg1, TAG_MESSAGE);

    expect(pull(pullState, ct1)).toBeNull();
    expect(pullState.counter).toBe(1n);

    rekey(pullState);
    expect(pull(pullState, ct1)).toEqual({ message: msg1, tag: TAG_MESSAGE });

    const keyBeforeDouble = pushState.key.slice();
    rekey(pushState);
    const keyAfterFirst = pushState.key.slice();
    rekey(pushState);
    const keyAfterSecond = pushState.key.slice();
    expect(keyAfterFirst).not.toEqual(keyBeforeDouble);
    expect(keyAfterSecond).not.toEqual(keyAfterFirst);
    expect(keyAfterSecond).not.toEqual(keyBeforeDouble);

    rekey(pullState);
    rekey(pullState);

    const msg2 = encoder.encode('after double manual rekey');
    const ct2 = push(pushState, msg2, TAG_FINAL);
    expect(pull(pullState, ct2)).toEqual({ message: msg2, tag: TAG_FINAL });
  });

  test('provides forward secrecy: post-rekey state cannot decrypt earlier-epoch ciphertexts', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key, { rekeyInterval: 2n });
    const pullState = initPull(header, key, { rekeyInterval: 2n });

    const secret0 = encoder.encode('past secret chunk 0');
    const secret1 = encoder.encode('past secret chunk 1');
    const ct0 = push(pushState, secret0, TAG_MESSAGE);
    const ct1 = push(pushState, secret1, TAG_MESSAGE);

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

    expect(pull(pullState, ct0)).toEqual({ message: secret0, tag: TAG_MESSAGE });
    expect(pull(pullState, ct1)).toEqual({ message: secret1, tag: TAG_MESSAGE });
  });
});

describe('large counters (crossing 2^32, 2^64, and MAX_COUNTER = 2^128 - 1)', () => {
  test('handles global counter crossing 2^32 and 2^64 cleanly without wrapping AAD counter', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key, { rekeyInterval: 3n });
    const pullState = initPull(header, key, { rekeyInterval: 3n });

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
      cts.push(push(pushState, msg, tag));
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
      const res = pull(pullState, cts[i]);
      expect(res).toEqual({ message: msgs[i], tag: i === 4 ? TAG_FINAL : TAG_MESSAGE });
    }
    expect(pullState.counter).toBe(startCounter + 5n);
  });

  test('processes final allowed chunk at MAX_COUNTER (2^128 - 1) and refuses further messages without wrapping', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key, { rekeyInterval: 1n });
    const pullState = initPull(header, key, { rekeyInterval: 1n });

    pushState.counter = MAX_COUNTER;
    pullState.counter = MAX_COUNTER;

    const lastAllowed = encoder.encode('chunk at 2^128 - 1');

    const ct = push(pushState, lastAllowed, TAG_MESSAGE);
    expect(pushState.finalized).toBe(true);
    expect(isAllZero(pushState.key)).toBe(true);
    expect(isAllZero(pushState.noncePrefix)).toBe(true);

    expect(() => push(pushState, encoder.encode('overflow'), TAG_MESSAGE)).toThrow();
    expect(() => rekey(pushState)).toThrow();

    const pulled = pull(pullState, ct);
    expect(pulled).toEqual({ message: lastAllowed, tag: TAG_MESSAGE });
    expect(pullState.finalized).toBe(true);
    expect(isAllZero(pullState.key)).toBe(true);
    expect(isAllZero(pullState.noncePrefix)).toBe(true);

    expect(pull(pullState, ct)).toBeNull();
    expect(() => rekey(pullState)).toThrow();
  });

  test('rejects pushing, pulling, or rekeying if counter is already past MAX_COUNTER', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    pushState.counter = MAX_COUNTER + 1n;
    pullState.counter = MAX_COUNTER + 1n;

    expect(() => push(pushState, encoder.encode('too far'), TAG_MESSAGE)).toThrow(RangeError);
    expect(() => rekey(pushState)).toThrow(RangeError);
    expect(pull(pullState, new Uint8Array(ABYTES))).toBeNull();
  });
});

describe('finalization, destroy(), direction enforcement, and corrupted state guards', () => {
  test('zeroizes key material on TAG_FINAL and rejects any subsequent push, pull, or rekey', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const ct = push(pushState, encoder.encode('goodbye'), TAG_FINAL);
    expect(pushState.finalized).toBe(true);
    expect(isAllZero(pushState.key)).toBe(true);
    expect(isAllZero(pushState.noncePrefix)).toBe(true);

    expect(() => push(pushState, encoder.encode('after final'), TAG_MESSAGE)).toThrow();
    expect(() => rekey(pushState)).toThrow();

    expect(pull(pullState, ct)).toEqual({ message: encoder.encode('goodbye'), tag: TAG_FINAL });
    expect(pullState.finalized).toBe(true);
    expect(isAllZero(pullState.key)).toBe(true);
    expect(isAllZero(pullState.noncePrefix)).toBe(true);

    expect(pull(pullState, ct)).toBeNull();
    expect(() => rekey(pullState)).toThrow();
  });

  test('destroy() immediately wipes secrets, finalizes state, and is idempotent', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    const ct = push(pushState, encoder.encode('in-flight'), TAG_MESSAGE);

    destroy(pushState);
    destroy(pushState);
    expect(pushState.finalized).toBe(true);
    expect(isAllZero(pushState.key)).toBe(true);
    expect(isAllZero(pushState.noncePrefix)).toBe(true);
    expect(() => push(pushState, encoder.encode('after destroy'), TAG_MESSAGE)).toThrow();
    expect(() => rekey(pushState)).toThrow();

    destroy(pullState);
    destroy(pullState);
    expect(pullState.finalized).toBe(true);
    expect(isAllZero(pullState.key)).toBe(true);
    expect(isAllZero(pullState.noncePrefix)).toBe(true);
    expect(pull(pullState, ct)).toBeNull();
    expect(() => rekey(pullState)).toThrow();
  });

  test('enforces stream direction: rejects pullState passed to push() and pushState passed to pull()', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    expect(() => push(pullState as unknown as PushState, encoder.encode('wrong dir'))).toThrow(
      TypeError,
    );
    expect(() => pull(pushState as unknown as PullState, new Uint8Array(ABYTES))).toThrow(
      TypeError,
    );
  });

  test('rejects corrupted or tampered StreamState fields instead of silently wrapping', () => {
    const key = randomBytes(KEY_BYTES);
    const makePush = () => initPush(key).state;

    const negCounter = makePush();
    negCounter.counter = -1n;
    expect(() => push(negCounter, new Uint8Array(4))).toThrow(RangeError);

    const negEpoch = makePush();
    negEpoch.epochCounter = -1n;
    expect(() => push(negEpoch, new Uint8Array(4))).toThrow(RangeError);

    const overEpoch = makePush();
    overEpoch.epochCounter = overEpoch.rekeyInterval;
    expect(() => push(overEpoch, new Uint8Array(4))).toThrow(RangeError);

    const badKeyLen = makePush();
    badKeyLen.key = new Uint8Array(16);
    expect(() => push(badKeyLen, new Uint8Array(4))).toThrow(RangeError);

    const badPrefixLen = makePush();
    badPrefixLen.noncePrefix = new Uint8Array(8);
    expect(() => push(badPrefixLen, new Uint8Array(4))).toThrow(RangeError);

    expect(() => push(null as unknown as PushState, new Uint8Array(4))).toThrow(TypeError);
    expect(() => destroy(null as unknown as PushState)).toThrow(TypeError);
  });

  test('rejects non-Uint8Array message or additionalData on push and pull', () => {
    const key = randomBytes(KEY_BYTES);
    const { state: pushState, header } = initPush(key);
    const pullState = initPull(header, key);

    expect(() => push(pushState, 'hello' as unknown as Uint8Array)).toThrow(TypeError);
    expect(() =>
      push(pushState, encoder.encode('hi'), TAG_MESSAGE, 'aad' as unknown as Uint8Array),
    ).toThrow(TypeError);

    const ct = push(pushState, encoder.encode('hi'), TAG_FINAL);
    expect(() => pull(pullState, ct, 'aad' as unknown as Uint8Array)).toThrow(TypeError);
  });
});
