import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { clean, randomBytes } from '@noble/ciphers/utils.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384, sha512, type _SHA512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

export const KEY_BYTES = 32;
export const HEADER_BYTES = 16;
export const TAG_BYTES = 1;
export const MAC_BYTES = 16;
export const ABYTES = TAG_BYTES + MAC_BYTES;

export const TAG_MESSAGE = 0;
export const TAG_FINAL = 1;
export const TAG_REKEY = 2;

export type StreamTag = typeof TAG_MESSAGE | typeof TAG_FINAL | typeof TAG_REKEY;
export type StreamDirection = 'push' | 'pull';

const encoder = new TextEncoder();
const DEFAULT_SIGNATURE_BYTES = encoder.encode('paslaptis-secretstream-v1');
export const SIGNATURE: Uint8Array = DEFAULT_SIGNATURE_BYTES.slice();
export const DEFAULT_REKEY_INTERVAL = 1n << 20n;
export const MAX_REKEY_INTERVAL = 1n << 32n;
export const MAX_COUNTER = (1n << 128n) - 1n;

const NONCE_BYTES = 24;
const COUNTER_BYTES = 16;
const MASK_U64 = 0xffffffffffffffffn;
const INIT_DOMAIN = encoder.encode('paslaptis-secretstream-init-v1\0');
const REKEY_DOMAIN = encoder.encode('paslaptis-secretstream-rekey-v1\0');

// ML-DSA-87 (FIPS 204 §5.4 HashML-DSA with SHA-512) constants
export const DS_PUBLIC_KEY_BYTES = ml_dsa87.lengths.publicKey!;
export const DS_SECRET_KEY_BYTES = ml_dsa87.lengths.secretKey!;
export const DS_SIGNATURE_BYTES = ml_dsa87.lengths.signature!;
export const DS_DIGEST_BYTES = sha512.outputLen;
export const DS_MAX_CONTEXT_BYTES = 255;

const DS_EXTRA_ENTROPY_BYTES = 32;
const DS_SK_ETA_OFFSET = 128; // rho (32) + K (32) + tr (64)
const DS_SK_ETA_BYTES = 1440; // (L=7 + K=8) * 96 bytes for ETA=2
const EMPTY_DS_CONTEXT = new Uint8Array(0);
const SHA512_OID: Uint8Array = (() => {
  if (!sha512.oid) {
    throw new Error('SHA-512 DER OID is unavailable');
  }
  return sha512.oid;
})();

export type DsDirection = 'sign' | 'verify';

export type DsOptions = {
  context?: Uint8Array;
};

export type DsSignFinalOptions = {
  extraEntropy?: Uint8Array | false;
};

export type DsSignState = {
  readonly direction: 'sign';
  secretKey: Uint8Array;
  readonly context: Uint8Array;
  hasher: _SHA512;
  finalized: boolean;
};

export type DsVerifyState = {
  readonly direction: 'verify';
  publicKey: Uint8Array;
  readonly context: Uint8Array;
  hasher: _SHA512;
  finalized: boolean;
};

export type DsState = DsSignState | DsVerifyState;

export type StreamOptions = {
  signature?: Uint8Array;
  rekeyInterval?: bigint;
};

export type StreamState<D extends StreamDirection = StreamDirection> = {
  readonly direction: D;
  key: Uint8Array;
  noncePrefix: Uint8Array;
  readonly signature: Uint8Array;
  counter: bigint;
  epochCounter: bigint;
  readonly rekeyInterval: bigint;
  rekeyCount: bigint;
  finalized: boolean;
};

export type PushState = StreamState<'push'>;
export type PullState = StreamState<'pull'>;

export function ssInitPush(
  key: Uint8Array,
  options?: StreamOptions,
): { state: PushState; header: Uint8Array } {
  assertBytes(key, 'key', KEY_BYTES);
  const { signature, rekeyInterval } = parseOptions(options);

  const header = randomBytes(HEADER_BYTES);
  const state = createState('push', key, header, signature, rekeyInterval);

  return {
    state,
    header: header.slice(),
  };
}

export function ssInitPull(
  header: Uint8Array,
  key: Uint8Array,
  options?: StreamOptions,
): PullState {
  assertBytes(key, 'key', KEY_BYTES);
  assertBytes(header, 'header', HEADER_BYTES);
  const { signature, rekeyInterval } = parseOptions(options);

  return createState('pull', key, header, signature, rekeyInterval);
}

export function ssPush(
  state: PushState,
  message: Uint8Array,
  tag: StreamTag = TAG_MESSAGE,
  additionalData?: Uint8Array,
): Uint8Array {
  assertValidState(state, 'push');
  if (state.finalized) {
    throw new Error('stream is already finalized');
  }
  if (state.counter > MAX_COUNTER) {
    throw new RangeError('stream counter exhausted');
  }
  assertBytes(message, 'message');
  if (additionalData !== undefined) {
    assertBytes(additionalData, 'additionalData');
  }
  if (!isValidTag(tag)) {
    throw new RangeError(`invalid stream tag: ${String(tag)}`);
  }

  const aad = buildAad(state.signature, state.counter, additionalData);
  const plain = new Uint8Array(TAG_BYTES + message.byteLength);
  let nonce: Uint8Array | undefined;
  let ciphertext: Uint8Array;
  try {
    plain[0] = tag;
    plain.set(message, TAG_BYTES);
    nonce = buildNonce(state.noncePrefix, state.epochCounter);
    ciphertext = xchacha20poly1305(state.key, nonce, aad).encrypt(plain);
  } finally {
    clean(plain);
    if (nonce) clean(nonce);
  }

  advanceState(state, tag);
  return ciphertext;
}

export function ssPull(
  state: PullState,
  ciphertext: Uint8Array,
  additionalData?: Uint8Array,
): { message: Uint8Array; tag: StreamTag } | null {
  assertValidState(state, 'pull');
  if (additionalData !== undefined) {
    assertBytes(additionalData, 'additionalData');
  }
  if (state.finalized || state.counter > MAX_COUNTER) {
    return null;
  }
  if (!(ciphertext instanceof Uint8Array) || ciphertext.byteLength < ABYTES) {
    return null;
  }

  const aad = buildAad(state.signature, state.counter, additionalData);
  const nonce = buildNonce(state.noncePrefix, state.epochCounter);

  let plain: Uint8Array;
  try {
    plain = xchacha20poly1305(state.key, nonce, aad).decrypt(ciphertext);
  } catch {
    return null;
  } finally {
    clean(nonce);
  }

  try {
    const tag = plain[0];
    if (!isValidTag(tag)) {
      return null;
    }

    const message = plain.slice(TAG_BYTES);
    try {
      advanceState(state, tag);
    } catch (err) {
      clean(message);
      throw err;
    }
    return { message, tag };
  } finally {
    clean(plain);
  }
}

export function ssRekey(state: StreamState): void {
  assertValidState(state);
  if (state.finalized) {
    throw new Error('cannot rekey a finalized stream');
  }
  if (state.counter > MAX_COUNTER) {
    throw new RangeError('stream counter exhausted');
  }
  rekeyInternal(state);
}

export function ssDestroy(state: StreamState): void {
  if (!state || typeof state !== 'object') {
    throw new TypeError('invalid stream state');
  }
  if (state.key instanceof Uint8Array) {
    clean(state.key);
  }
  if (state.noncePrefix instanceof Uint8Array) {
    clean(state.noncePrefix);
  }
  state.finalized = true;
}

function createState<D extends StreamDirection>(
  direction: D,
  masterKey: Uint8Array,
  header: Uint8Array,
  signature: Uint8Array,
  rekeyInterval: bigint,
): StreamState<D> {
  const info = buildInitInfo(rekeyInterval, signature);
  const derived = hkdf(sha384, masterKey, header, info, KEY_BYTES + HEADER_BYTES);
  try {
    return {
      direction,
      key: derived.slice(0, KEY_BYTES),
      noncePrefix: derived.slice(KEY_BYTES, KEY_BYTES + HEADER_BYTES),
      signature,
      counter: 0n,
      epochCounter: 0n,
      rekeyInterval,
      rekeyCount: 0n,
      finalized: false,
    };
  } finally {
    clean(derived);
  }
}

function advanceState(state: StreamState, tag: StreamTag): void {
  state.counter += 1n;
  state.epochCounter += 1n;

  if (tag === TAG_FINAL || state.counter > MAX_COUNTER) {
    ssDestroy(state);
    return;
  }

  if (tag === TAG_REKEY || state.epochCounter >= state.rekeyInterval) {
    rekeyInternal(state);
  }
}

function rekeyInternal(state: StreamState): void {
  const info = new Uint8Array(REKEY_DOMAIN.byteLength + state.signature.byteLength);
  info.set(REKEY_DOMAIN, 0);
  info.set(state.signature, REKEY_DOMAIN.byteLength);

  const salt = new Uint8Array(HEADER_BYTES + COUNTER_BYTES + 8);
  let derived: Uint8Array | undefined;
  try {
    salt.set(state.noncePrefix, 0);
    const view = new DataView(salt.buffer, salt.byteOffset, salt.byteLength);
    writeBigUint128(view, HEADER_BYTES, state.counter);
    view.setBigUint64(HEADER_BYTES + COUNTER_BYTES, state.epochCounter, false);

    derived = hkdf(sha384, state.key, salt, info, KEY_BYTES + HEADER_BYTES);
    const nextKey = derived.slice(0, KEY_BYTES);
    let nextNoncePrefix: Uint8Array;
    try {
      nextNoncePrefix = derived.slice(KEY_BYTES, KEY_BYTES + HEADER_BYTES);
    } catch (err) {
      clean(nextKey);
      throw err;
    }
    clean(state.key, state.noncePrefix);
    state.key = nextKey;
    state.noncePrefix = nextNoncePrefix;
    state.epochCounter = 0n;
    state.rekeyCount += 1n;
  } finally {
    clean(salt);
    if (derived) clean(derived);
  }
}

function buildInitInfo(rekeyInterval: bigint, signature: Uint8Array): Uint8Array {
  const info = new Uint8Array(INIT_DOMAIN.byteLength + 8 + signature.byteLength);
  info.set(INIT_DOMAIN, 0);
  const view = new DataView(info.buffer, info.byteOffset, info.byteLength);
  view.setBigUint64(INIT_DOMAIN.byteLength, rekeyInterval, false);
  info.set(signature, INIT_DOMAIN.byteLength + 8);
  return info;
}

function buildNonce(noncePrefix: Uint8Array, epochCounter: bigint): Uint8Array {
  const nonce = new Uint8Array(NONCE_BYTES);
  const view = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  view.setBigUint64(HEADER_BYTES, epochCounter, false);
  nonce.set(noncePrefix, 0);
  return nonce;
}

function buildAad(signature: Uint8Array, counter: bigint, additionalData?: Uint8Array): Uint8Array {
  const extraLen = additionalData ? additionalData.byteLength : 0;
  const aad = new Uint8Array(signature.byteLength + COUNTER_BYTES + extraLen);
  aad.set(signature, 0);
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  writeBigUint128(view, signature.byteLength, counter);
  if (additionalData && extraLen > 0) {
    aad.set(additionalData, signature.byteLength + COUNTER_BYTES);
  }
  return aad;
}

function writeBigUint128(view: DataView, byteOffset: number, value: bigint): void {
  view.setBigUint64(byteOffset, value >> 64n, false);
  view.setBigUint64(byteOffset + 8, value & MASK_U64, false);
}

function isValidTag(tag: number): tag is StreamTag {
  return tag === TAG_MESSAGE || tag === TAG_FINAL || tag === TAG_REKEY;
}

function parseOptions(options?: StreamOptions): { signature: Uint8Array; rekeyInterval: bigint } {
  const rawSignature =
    options?.signature !== undefined ? options.signature : DEFAULT_SIGNATURE_BYTES;
  assertBytes(rawSignature, 'signature');
  if (rawSignature.byteLength === 0) {
    throw new RangeError('signature must not be empty');
  }

  const rekeyInterval =
    options?.rekeyInterval !== undefined ? options.rekeyInterval : DEFAULT_REKEY_INTERVAL;
  if (typeof rekeyInterval !== 'bigint') {
    throw new TypeError('rekeyInterval must be a bigint');
  }
  if (rekeyInterval < 1n || rekeyInterval > MAX_REKEY_INTERVAL) {
    throw new RangeError(`rekeyInterval must be between 1n and ${MAX_REKEY_INTERVAL.toString()}n`);
  }

  return {
    signature: rawSignature.slice(),
    rekeyInterval,
  };
}

function assertBytes(
  value: unknown,
  name: string,
  expectedLength?: number,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  if (expectedLength !== undefined && value.byteLength !== expectedLength) {
    throw new RangeError(`${name} must be ${expectedLength} bytes`);
  }
}

function assertValidState(state: StreamState, expectedDirection?: StreamDirection): void {
  if (!state || typeof state !== 'object') {
    throw new TypeError('invalid stream state');
  }
  if (expectedDirection !== undefined && state.direction !== expectedDirection) {
    throw new TypeError(`expected ${expectedDirection} stream state`);
  }
  if (state.direction !== 'push' && state.direction !== 'pull') {
    throw new TypeError('invalid stream direction');
  }
  if (state.finalized) {
    return;
  }
  assertBytes(state.key, 'state.key', KEY_BYTES);
  assertBytes(state.noncePrefix, 'state.noncePrefix', HEADER_BYTES);
  assertBytes(state.signature, 'state.signature');
  if (state.signature.byteLength === 0) {
    throw new RangeError('state.signature must not be empty');
  }
  if (
    typeof state.rekeyInterval !== 'bigint' ||
    state.rekeyInterval < 1n ||
    state.rekeyInterval > MAX_REKEY_INTERVAL
  ) {
    throw new RangeError('invalid state.rekeyInterval');
  }
  if (typeof state.counter !== 'bigint' || state.counter < 0n) {
    throw new RangeError('invalid state.counter');
  }
  if (
    typeof state.epochCounter !== 'bigint' ||
    state.epochCounter < 0n ||
    state.epochCounter >= state.rekeyInterval
  ) {
    throw new RangeError('invalid state.epochCounter');
  }
  if (typeof state.rekeyCount !== 'bigint' || state.rekeyCount < 0n) {
    throw new RangeError('invalid state.rekeyCount');
  }
}

// digital signature utils

export function isValidDsSecretKeyEncoding(secretKey: Uint8Array): boolean {
  if (!(secretKey instanceof Uint8Array) || secretKey.byteLength !== DS_SECRET_KEY_BYTES) {
    return false;
  }
  const end = DS_SK_ETA_OFFSET + DS_SK_ETA_BYTES;
  for (let o = DS_SK_ETA_OFFSET; o < end; o += 3) {
    const b0 = secretKey[o];
    const b1 = secretKey[o + 1];
    const b2 = secretKey[o + 2];
    const t0 = b0 & 0x7;
    const t1 = (b0 >> 3) & 0x7;
    const t2 = (b0 >> 6) | ((b1 & 0x1) << 2);
    const t3 = (b1 >> 1) & 0x7;
    const t4 = (b1 >> 4) & 0x7;
    const t5 = (b1 >> 7) | ((b2 & 0x3) << 1);
    const t6 = (b2 >> 2) & 0x7;
    const t7 = b2 >> 5;
    if (
      (t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 &&
      (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4)
    ) {
      return false;
    }
  }
  return true;
}

export function dsInitSign(secretKey: Uint8Array, options?: DsOptions): DsSignState {
  assertBytes(secretKey, 'secretKey', DS_SECRET_KEY_BYTES);
  if (!isValidDsSecretKeyEncoding(secretKey)) {
    throw new RangeError('malformed ML-DSA-87 secretKey');
  }
  const context = parseDsContext(options);

  return {
    direction: 'sign',
    secretKey: secretKey.slice(),
    context,
    hasher: sha512.create(),
    finalized: false,
  };
}

export function dsInitVerify(publicKey: Uint8Array, options?: DsOptions): DsVerifyState {
  assertBytes(publicKey, 'publicKey', DS_PUBLIC_KEY_BYTES);
  const context = parseDsContext(options);

  return {
    direction: 'verify',
    publicKey: publicKey.slice(),
    context,
    hasher: sha512.create(),
    finalized: false,
  };
}

export function dsUpdate(state: DsState, data: Uint8Array): void {
  assertValidDsState(state);
  if (state.finalized) {
    throw new Error('digital signature state is already finalized');
  }
  assertBytes(data, 'data');
  state.hasher.update(data);
}

export function dsFinalSign(state: DsSignState, options?: DsSignFinalOptions): Uint8Array {
  assertValidDsState(state, 'sign');
  if (state.finalized) {
    throw new Error('digital signature state is already finalized');
  }

  let extraEntropy: Uint8Array | false | undefined;
  if (options !== undefined) {
    if (!options || typeof options !== 'object') {
      throw new TypeError('options must be an object');
    }
    if (options.extraEntropy !== undefined && options.extraEntropy !== false) {
      assertBytes(options.extraEntropy, 'extraEntropy', DS_EXTRA_ENTROPY_BYTES);
    }
    extraEntropy = options.extraEntropy;
  }

  let digest: Uint8Array | undefined;
  let formatted: Uint8Array | undefined;
  try {
    digest = state.hasher.digest();
    formatted = buildPrehashMessage(state.context, digest);
    return ml_dsa87.internal.sign(
      formatted,
      state.secretKey,
      extraEntropy !== undefined ? { extraEntropy, externalMu: false } : { externalMu: false },
    );
  } finally {
    if (digest) clean(digest);
    if (formatted) clean(formatted);
    dsDestroy(state);
  }
}

export function dsFinalVerify(state: DsVerifyState, signature: Uint8Array): boolean {
  assertValidDsState(state, 'verify');
  if (state.finalized) {
    throw new Error('digital signature state is already finalized');
  }

  let digest: Uint8Array | undefined;
  let formatted: Uint8Array | undefined;
  try {
    if (!(signature instanceof Uint8Array) || signature.byteLength !== DS_SIGNATURE_BYTES) {
      return false;
    }
    digest = state.hasher.digest();
    formatted = buildPrehashMessage(state.context, digest);
    return ml_dsa87.internal.verify(signature, formatted, state.publicKey, { externalMu: false });
  } finally {
    if (digest) clean(digest);
    if (formatted) clean(formatted);
    dsDestroy(state);
  }
}

export function dsDestroy(state: DsState): void {
  if (!state || typeof state !== 'object') {
    throw new TypeError('invalid digital signature state');
  }
  if (state.direction === 'sign' && state.secretKey instanceof Uint8Array) {
    clean(state.secretKey);
  }
  if (state.hasher && typeof state.hasher.destroy === 'function') {
    state.hasher.destroy();
  }
  state.finalized = true;
}

export function dsStripSignature(
  data: Uint8Array,
): { payload: Uint8Array; signature: Uint8Array } | null {
  assertBytes(data, 'data');
  if (data.byteLength < DS_SIGNATURE_BYTES) {
    return null;
  }
  const splitAt = data.byteLength - DS_SIGNATURE_BYTES;
  return {
    payload: data.subarray(0, splitAt),
    signature: data.subarray(splitAt),
  };
}

function buildPrehashMessage(context: Uint8Array, digest: Uint8Array): Uint8Array {
  const formatted = new Uint8Array(
    2 + context.byteLength + SHA512_OID.byteLength + digest.byteLength,
  );
  formatted[0] = 1; // FIPS 204 §5.4 HashML-DSA pre-hash domain separator
  formatted[1] = context.byteLength;
  formatted.set(context, 2);
  formatted.set(SHA512_OID, 2 + context.byteLength);
  formatted.set(digest, 2 + context.byteLength + SHA512_OID.byteLength);
  return formatted;
}

function parseDsContext(options?: DsOptions): Uint8Array {
  if (options === undefined) {
    return EMPTY_DS_CONTEXT;
  }
  if (!options || typeof options !== 'object') {
    throw new TypeError('options must be an object');
  }
  if (options.context === undefined) {
    return EMPTY_DS_CONTEXT;
  }
  assertBytes(options.context, 'context');
  if (options.context.byteLength > DS_MAX_CONTEXT_BYTES) {
    throw new RangeError(`context must be at most ${DS_MAX_CONTEXT_BYTES} bytes`);
  }
  return options.context.slice();
}

function assertValidDsState(state: DsState, expectedDirection?: DsDirection): void {
  if (!state || typeof state !== 'object') {
    throw new TypeError('invalid digital signature state');
  }
  if (expectedDirection !== undefined && state.direction !== expectedDirection) {
    throw new TypeError(`expected ${expectedDirection} digital signature state`);
  }
  if (state.direction !== 'sign' && state.direction !== 'verify') {
    throw new TypeError('invalid digital signature direction');
  }
  if (state.finalized) {
    return;
  }
  if (state.direction === 'sign') {
    assertBytes(state.secretKey, 'state.secretKey', DS_SECRET_KEY_BYTES);
  } else {
    assertBytes(state.publicKey, 'state.publicKey', DS_PUBLIC_KEY_BYTES);
  }
  assertBytes(state.context, 'state.context');
  if (state.context.byteLength > DS_MAX_CONTEXT_BYTES) {
    throw new RangeError('invalid state.context');
  }
  if (
    !state.hasher ||
    typeof state.hasher.update !== 'function' ||
    typeof state.hasher.digest !== 'function' ||
    typeof state.hasher.destroy !== 'function'
  ) {
    throw new TypeError('invalid state.hasher');
  }
}
