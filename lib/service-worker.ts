/// <reference lib="WebWorker" />

import sodium, { type StateAddress } from 'libsodium-wrappers-sumo';
import { after, toBytes } from './utils';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  FILE_FORMAT_VERSION,
  SALTBYTES,
  SIGNATURE_BYTES,
  SIGNATURES,
  STREAM_HEADER_BYTES,
  SYMMETRIC_FILE_HEADER_BYTES,
} from './constants';
import { Session, SwCommand, Binary, SwReply, FileKind } from '../types/sw.types';
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import {
  deriveFileKey,
  deriveKeyFromPassword,
  validatePassword,
  validateRemotePublicKey,
  validateSecretKey,
} from './crypto';

const scope = globalThis as unknown as ServiceWorkerGlobalScope;

const downloadPrefix = `${scope.location.origin}/file`;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const CHUNK_DELAY_MS = 500;

const session: Session = {};

// Sodium init
let isSodiumReady = false;
const sodiumReady = sodium.ready.then(() => {
  isSodiumReady = true;
});
void sodiumReady.catch(() => {});

// WS init
scope.addEventListener('install', (event) => {
  event.waitUntil(scope.skipWaiting());
});
scope.addEventListener('activate', (event) => {
  event.waitUntil(scope.clients.claim());
});

scope.addEventListener('fetch', (event) => {
  if (!event.request.url.startsWith(downloadPrefix)) return;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      session.controller = controller;
    },
  });

  const res = new Response(stream, {
    headers: {
      'Content-Disposition': contentDisposition(session.filename),
    },
  });

  event.respondWith(res);
});

scope.addEventListener('message', (event) => {
  if (isSodiumReady) {
    const pending = handleMessage(event);
    if (pending) event.waitUntil(pending);
    return;
  }

  event.waitUntil(sodiumReady.then(() => handleMessage(event)));
});

function handleMessage(event: ExtendableMessageEvent): Promise<void> | undefined {
  const client = clientFrom(event);
  if (!client || !isCommand(event.data)) return;

  const command = event.data;

  switch (command.cmd) {
    case 'INIT_ASYMMETRIC_ENCRYPTION':
      return after(CHUNK_DELAY_MS, () => {
        initAsymetricEncryption(client, command.remotePublicKey, command.chunk, command.last);
      });
    case 'INIT_SYMMETRIC_ENCRYPTION':
      return after(CHUNK_DELAY_MS, () =>
        initSymmetricEncryption(client, command.password, command.chunk, command.last),
      );
    case 'PROCEED_ENCRYPTION':
      proceedEncryption(client, command.chunk, command.last);
      return;
    case 'PREPARE_FILE_NAME_ENCRYPTION':
      assignFilename(client, command.filename, 'ENCRYPTION_FILE_PREPARED');
      return;
    case 'PREPARE_FILE_NAME_DECRYPTION':
      assignFilename(client, command.filename, 'DECRYPTION_FILE_PREPARED');
      return;
    case 'CHECK_FILE':
      checkFile(client, command.prefix);
      return;
    case 'TEST_SYMMETRIC_DECRYPTION':
      return testSymmetricDecryption(
        client,
        command.password,
        command.fileHeader,
        command.chunk,
        command.last,
      );
    case 'TEST_ASYMMETRIC_DECRYPTION':
      testAsymmetricDecryption(
        client,
        command.secretKey,
        command.fileHeader,
        command.chunk,
        command.last,
      );
      return;
    case 'INIT_SYMMETRIC_DECRYPTION':
      return initSymmetricDecryption(
        client,
        command.password,
        command.fileHeader,
        command.chunk,
        command.last,
      );
    case 'INIT_ASYMMETRIC_DECRYPTION':
      return after(CHUNK_DELAY_MS, () => {
        initAsymmetricDecryption(
          client,
          command.secretKey,
          command.fileHeader,
          command.chunk,
          command.last,
        );
      });
    case 'PROCEED_DECRYPTION':
      writePlainChunk(client, command.chunk, command.last);
      return;
    case 'PING':
      return;
  }
}

function streamController(): ReadableStreamDefaultController<Uint8Array> {
  const controller = session.controller;
  if (controller) return controller;

  throw new TypeError('stream does not exist');
}

function streamState(): StateAddress {
  const state = session.state;
  if (!state) throw new Error('Secret stream is not initialized');
  return state;
}

function assignFilename(
  client: Client,
  filename: string,
  reply: 'ENCRYPTION_FILE_PREPARED' | 'DECRYPTION_FILE_PREPARED',
): void {
  session.filename = filename;
  post(client, reply);
}

function streamTag(last: boolean): number {
  return last
    ? sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
    : sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE;
}

function sealChunk(chunk: Binary, last: boolean): Uint8Array {
  return sodium.crypto_secretstream_xchacha20poly1305_push(
    streamState(),
    toBytes(chunk),
    null,
    streamTag(last),
  );
}

function writeCipherChunk(client: Client, chunk: Binary, last: boolean, copy: boolean): void {
  const ciphertext = sealChunk(chunk, last);
  const controller = streamController();
  controller.enqueue(copy ? new Uint8Array(ciphertext) : ciphertext);

  if (last) {
    controller.close();
    session.controller = undefined;
    session.state = undefined;
    post(client, 'ENCRYPTION_FINISHED');
    return;
  }

  post(client, 'ENCRYPTION_CONTINUE');
}
function initAsymetricEncryption(
  client: Client,
  remotePublicKeyBY64: string,
  chunk: Binary,
  last: boolean,
): void {
  const remotePublicKey = validateRemotePublicKey(remotePublicKeyBY64);

  if (!remotePublicKey) {
    failEncryption(client, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }

  let encapsulated: { cipherText: Uint8Array; sharedSecret: Uint8Array };
  try {
    encapsulated = ml_kem1024_p384.encapsulate(remotePublicKey);
  } catch {
    failEncryption(client, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }

  const { cipherText, sharedSecret } = encapsulated;
  const fileKey = deriveFileKey(sharedSecret);

  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(fileKey);
  session.state = state;

  const controller = streamController();
  controller.enqueue(encoder.encode(SIGNATURES.asymmetric)); // 64B magic bytes
  controller.enqueue(new Uint8Array([1])); // 1B file format version
  controller.enqueue(cipherText); // 1665B ciphertext
  controller.enqueue(header); // 24B nonce
  writeCipherChunk(client, chunk, last, true);
}

async function initSymmetricEncryption(
  client: Client,
  password: string,
  chunk: Binary,
  last: boolean,
) {
  if (!validatePassword(password)) {
    failEncryption(client, 'INVALID_PASSWORD');
    return;
  }

  const salt = randomBytes(SALTBYTES);
  const passwordKey = await deriveKeyFromPassword(password, salt);

  const fileKey = deriveFileKey(passwordKey);

  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(fileKey);
  session.state = state;

  const controller = streamController();
  controller.enqueue(encoder.encode(SIGNATURES.symmetric)); // 64B magic bytes
  controller.enqueue(new Uint8Array([1])); // 1B file format version
  controller.enqueue(salt); // 16B Argon salt
  controller.enqueue(header); // 24B nonce
  writeCipherChunk(client, chunk, last, true);
}

function proceedEncryption(client: Client, chunk: Binary, last: boolean): void {
  writeCipherChunk(client, chunk, last, false);
}

function failEncryption(client: Client, reply: SwReply): void {
  session.controller?.error(new Error('Encryption failed'));
  session.controller = undefined;
  session.state = undefined;
  post(client, reply);
}

type StreamOpening = { state: StateAddress; error?: never } | { state?: never; error: SwReply };

function checkFile(client: Client, prefix: Binary): void {
  const data = toBytes(prefix);

  const kind = fileKindOf(data.subarray(0, SIGNATURE_BYTES));
  if (!kind) {
    post(client, 'INVALID_FILE');
    return;
  }

  if (data[SIGNATURE_BYTES] !== FILE_FORMAT_VERSION) {
    post(client, 'UNSUPPORTED_FILE_VERSION');
    return;
  }

  post(client, kind === 'symmetric' ? 'SYMMETRIC_FILE' : 'ASYMMETRIC_FILE');
}

function readFileHeader(
  fileHeader: Binary,
  kind: FileKind,
): { keyMaterial: Uint8Array; streamHeader: Uint8Array } | undefined {
  const data = toBytes(fileHeader);
  const size = kind === 'symmetric' ? SYMMETRIC_FILE_HEADER_BYTES : ASYMMETRIC_FILE_HEADER_BYTES;

  if (data.length !== size) return;
  if (fileKindOf(data.subarray(0, SIGNATURE_BYTES)) !== kind) return;
  if (data[SIGNATURE_BYTES] !== FILE_FORMAT_VERSION) return;

  const streamHeaderStart = size - STREAM_HEADER_BYTES;
  return {
    keyMaterial: data.subarray(SIGNATURE_BYTES + 1, streamHeaderStart),
    streamHeader: data.subarray(streamHeaderStart),
  };
}

function initPull(fileKey: Uint8Array, streamHeader: Uint8Array): StreamOpening {
  return { state: sodium.crypto_secretstream_xchacha20poly1305_init_pull(streamHeader, fileKey) };
}

async function openSymmetricStream(password: string, fileHeader: Binary): Promise<StreamOpening> {
  if (!validatePassword(password)) return { error: 'INVALID_PASSWORD' };

  const parsed = readFileHeader(fileHeader, 'symmetric');
  if (!parsed) return { error: 'INVALID_FILE' };

  const passwordKey = await deriveKeyFromPassword(password, parsed.keyMaterial);
  return initPull(deriveFileKey(passwordKey), parsed.streamHeader);
}

function openAsymmetricStream(secretKeyB64: string, fileHeader: Binary): StreamOpening {
  const secretKey = validateSecretKey(secretKeyB64);
  if (!secretKey) return { error: 'INVALID_SECRET_KEY' };

  const parsed = readFileHeader(fileHeader, 'asymmetric');
  if (!parsed) return { error: 'INVALID_FILE' };

  let sharedSecret: Uint8Array;
  try {
    sharedSecret = ml_kem1024_p384.decapsulate(parsed.keyMaterial, secretKey);
  } catch {
    return { error: 'INVALID_FILE' };
  }

  return initPull(deriveFileKey(sharedSecret), parsed.streamHeader);
}

function openChunk(state: StateAddress, chunk: Binary, last: boolean): Uint8Array | undefined {
  let result: { message: Uint8Array; tag: number } | false;
  try {
    result = sodium.crypto_secretstream_xchacha20poly1305_pull(state, toBytes(chunk), null);
  } catch {
    return;
  }
  if (!result) return;

  const isFinal = result.tag === sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL;
  if (isFinal !== last) return;

  return result.message;
}

function replyToTest(
  client: Client,
  opening: StreamOpening,
  chunk: Binary,
  last: boolean,
  wrongKeyReply: SwReply,
): void {
  if (opening.error) {
    post(client, opening.error);
    return;
  }

  post(client, openChunk(opening.state, chunk, last) ? 'DECRYPTION_TEST_PASSED' : wrongKeyReply);
}

async function testSymmetricDecryption(
  client: Client,
  password: string,
  fileHeader: Binary,
  chunk: Binary,
  last: boolean,
): Promise<void> {
  const opening = await openSymmetricStream(password, fileHeader);
  replyToTest(client, opening, chunk, last, 'WRONG_PASSWORD');
}

function testAsymmetricDecryption(
  client: Client,
  secretKey: string,
  fileHeader: Binary,
  chunk: Binary,
  last: boolean,
): void {
  const opening = openAsymmetricStream(secretKey, fileHeader);
  replyToTest(client, opening, chunk, last, 'WRONG_SECRET_KEY');
}

function startDecryption(
  client: Client,
  opening: StreamOpening,
  chunk: Binary,
  last: boolean,
): void {
  if (opening.error) {
    failDecryption(client, opening.error);
    return;
  }

  session.state = opening.state;
  writePlainChunk(client, chunk, last);
}

async function initSymmetricDecryption(
  client: Client,
  password: string,
  fileHeader: Binary,
  chunk: Binary,
  last: boolean,
): Promise<void> {
  const opening = await openSymmetricStream(password, fileHeader);
  startDecryption(client, opening, chunk, last);
}

function initAsymmetricDecryption(
  client: Client,
  secretKey: string,
  fileHeader: Binary,
  chunk: Binary,
  last: boolean,
): void {
  const opening = openAsymmetricStream(secretKey, fileHeader);
  startDecryption(client, opening, chunk, last);
}

function writePlainChunk(client: Client, chunk: Binary, last: boolean): void {
  const message = openChunk(streamState(), chunk, last);

  if (!message) {
    failDecryption(client, 'DECRYPTION_FAILED');
    return;
  }

  const controller = streamController();
  controller.enqueue(message);

  if (last) {
    controller.close();
    session.controller = undefined;
    session.state = undefined;
    post(client, 'DECRYPTION_FINISHED');
    return;
  }

  post(client, 'DECRYPTION_CONTINUE');
}

function failDecryption(client: Client, reply: SwReply): void {
  session.controller?.error(new Error('Decryption failed'));
  session.controller = undefined;
  session.state = undefined;
  post(client, reply);
}

// Utils

function post(client: Client, reply: SwReply): void {
  client.postMessage({ reply });
}

function isCommand(data: unknown): data is SwCommand {
  return typeof data === 'object' && data !== null && 'cmd' in data && typeof data.cmd === 'string';
}

function clientFrom(event: ExtendableMessageEvent): Client | null {
  const source = event.source;
  if (source && 'id' in source && 'postMessage' in source) return source;
  return null;
}

function fileKindOf(signature: Uint8Array): FileKind | undefined {
  const decoded = decoder.decode(signature);
  if (decoded === SIGNATURES.symmetric) return 'symmetric';
  if (decoded === SIGNATURES.asymmetric) return 'asymmetric';
  return undefined;
}

function isControlChar(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

function sanitizeFilename(raw: unknown): string {
  if (typeof raw !== 'string' || !raw) return 'download';

  let withoutControls = '';
  for (const ch of raw) {
    if (!isControlChar(ch.charCodeAt(0))) withoutControls += ch;
  }

  const base =
    withoutControls
      .split(/[/\\]+/)
      .filter(Boolean)
      .at(-1)
      ?.trim() ?? '';
  if (!base || base === '.' || base === '..') return 'download';
  return base;
}

function encodeRFC5987(value: string): string {
  const RFC5987_ATTR_CHAR = /^[A-Za-z0-9!#$&+\-.^_`|~]$/;

  let out = '';
  for (const byte of encoder.encode(value)) {
    const ch = String.fromCharCode(byte);
    out += RFC5987_ATTR_CHAR.test(ch) ? ch : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
  }
  return out;
}

function contentDisposition(raw: unknown): string {
  const safeName = sanitizeFilename(raw);
  let asciiFallback = '';
  for (const ch of safeName) {
    const code = ch.charCodeAt(0);
    const isSafeQuotedAscii =
      code >= 0x20 && code <= 0x7e && ch !== '"' && ch !== '\\' && ch !== ';';
    asciiFallback += isSafeQuotedAscii ? ch : '_';
  }

  if (asciiFallback === safeName) {
    return `attachment; filename="${asciiFallback}"`;
  }

  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodeRFC5987(safeName)}`;
}
