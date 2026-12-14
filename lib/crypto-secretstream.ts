import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { clean, randomBytes } from '@noble/ciphers/utils.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';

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
