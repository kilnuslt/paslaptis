/// <reference lib="WebWorker" />

import { clean, randomBytes } from '@noble/ciphers/utils.js';
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  DIGITAL_SIGNATURE_BYTES,
  ENCRYPTED_FILE_EXTENSION,
  FILE_DS_BYTES,
  FILE_EXTENSION_BYTES,
  FILE_FORMAT_VERSION,
  FILE_FORMAT_VERSION_BYTES,
  FILE_PREFIX_BYTES,
  SALTBYTES,
  SIGNATURE_BYTES,
  SIGNATURES,
  STREAM_HEADER_BYTES,
  STREAM_WAIT_TIMEOUT_MS,
  SYMMETRIC_FILE_HEADER_BYTES,
} from './constants';
import {
  deriveFileKey,
  deriveKeyFromPassword,
  validatePassword,
  validateRemotePublicKey,
  validateSecretKey,
  validateSigningPublicKey,
  validateSigningSecretKey,
} from './crypto';
import {
  DsSignState,
  PullState,
  PushState,
  dsDestroy,
  dsFinalSign,
  dsFinalVerify,
  dsInitSign,
  dsInitVerify,
  dsUpdate,
  ssDestroy,
  ssInitPull,
  ssInitPush,
  ssPull,
  ssPush,
  StreamState,
  StreamTag,
  TAG_FINAL,
  TAG_MESSAGE,
} from './crypto-secretstream';
import { isValidExtension, sanitizeFilename, splitFilename, toBytes } from './utils';

import { Session, SwCommand, Binary, SwReply, FileKind } from '../types/sw.types';

const scope = globalThis as unknown as ServiceWorkerGlobalScope;

const downloadPrefix = `${scope.location.origin}/file`;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true });
const FILE_DS_INDEX = SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES;
const FILE_EXTENSION_START = FILE_DS_INDEX + FILE_DS_BYTES;
const DS_CONTEXT = encoder.encode(SIGNATURES.ds);

const session: Session = {};

interface StreamWaiter {
  resolve: (controller: ReadableStreamDefaultController<Uint8Array>) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

let pendingStreamWaiter: StreamWaiter | undefined;
let streamCancelled = false;

function resolveStreamWaiter(controller: ReadableStreamDefaultController<Uint8Array>): void {
  const waiter = pendingStreamWaiter;
  if (!waiter) return;
  pendingStreamWaiter = undefined;
  clearTimeout(waiter.timer);
  waiter.resolve(controller);
}

function rejectStreamWaiter(error: Error): void {
  const waiter = pendingStreamWaiter;
  if (!waiter) return;
  pendingStreamWaiter = undefined;
  clearTimeout(waiter.timer);
  waiter.reject(error);
}

function waitForStreamController(
  timeoutMs = STREAM_WAIT_TIMEOUT_MS,
): Promise<ReadableStreamDefaultController<Uint8Array>> {
  if (session.controller) return Promise.resolve(session.controller);
  if (streamCancelled) {
    return Promise.reject(new TypeError('stream was cancelled'));
  }

  rejectStreamWaiter(new Error('Superseded by a newer stream request'));

  return new Promise<ReadableStreamDefaultController<Uint8Array>>((resolve, reject) => {
    const timer = setTimeout(() => {
      if (pendingStreamWaiter?.timer === timer) {
        pendingStreamWaiter = undefined;
      }
      reject(new TypeError('stream does not exist'));
    }, timeoutMs);
    pendingStreamWaiter = { resolve, reject, timer };
  });
}

// WS init
scope.addEventListener('install', (event) => {
  event.waitUntil(scope.skipWaiting());
});
scope.addEventListener('activate', (event) => {
  event.waitUntil(scope.clients.claim());
});

scope.addEventListener('fetch', (event) => {
  if (!event.request.url.startsWith(downloadPrefix)) return;

  let streamControllerRef: ReadableStreamDefaultController<Uint8Array> | undefined;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      clearStreamCryptoState();
      streamCancelled = false;
      streamControllerRef = controller;
      session.controller = controller;
      resolveStreamWaiter(controller);
    },
    cancel() {
      if (session.controller === streamControllerRef) {
        session.controller = undefined;
        streamCancelled = true;
        clearSessionState();
        rejectStreamWaiter(new TypeError('stream was cancelled'));
      }
    },
  });

  const res = new Response(stream, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': contentDisposition(session.filename),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });

  event.respondWith(res);
});

scope.addEventListener('message', (event) => {
  const pending = handleMessage(event);
  if (pending) event.waitUntil(pending);
  return;
});

function handleMessage(event: ExtendableMessageEvent): Promise<void> | undefined {
  const client = clientFrom(event);
  if (!client || !isCommand(event.data)) return;

  const command = event.data;

  switch (command.cmd) {
    case 'INIT_ASYMMETRIC_ENCRYPTION':
      return initAsymmetricEncryption(
        client,
        command.remotePublicKey,
        command.chunk,
        command.last,
        command.signingSecretKey,
      );
    case 'INIT_SYMMETRIC_ENCRYPTION':
      return initSymmetricEncryption(
        client,
        command.password,
        command.chunk,
        command.last,
        command.signingSecretKey,
      );
    case 'PROCEED_ENCRYPTION':
      proceedEncryption(client, command.chunk, command.last);
      return;
    case 'PREPARE_FILE_NAME_ENCRYPTION':
      prepareEncryptionFileName(client, command.filename);
      return;
    case 'PREPARE_FILE_NAME_DECRYPTION':
      prepareDecryptionFileName(client, command.filename, command.prefix);
      return;
    case 'CHECK_FILE':
      checkFile(client, command.prefix);
      return;
    case 'INIT_SIGNATURE_VERIFICATION':
      initSignatureVerification(
        client,
        command.signingPublicKey,
        command.signature,
        command.chunk,
        command.last,
      );
      return;
    case 'PROCEED_SIGNATURE_VERIFICATION':
      proceedSignatureVerification(client, command.chunk, command.last);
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
      return initAsymmetricDecryption(
        client,
        command.secretKey,
        command.fileHeader,
        command.chunk,
        command.last,
      );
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

function streamState<D extends 'push' | 'pull'>(
  expected: D,
): Extract<StreamState, { direction: D }> {
  const state = session.state;
  if (!state) throw new Error('Secret stream is not initialized');
  if (state.direction !== expected) throw new Error('Incorrect stream state');
  return state as Extract<StreamState, { direction: D }>;
}

function prepareEncryptionFileName(client: Client, filename: string): void {
  const { stem, extension } = splitFilename(filename);
  streamCancelled = false;
  rejectStreamWaiter(new Error('Superseded by a new file preparation'));
  session.filename = `${stem}${ENCRYPTED_FILE_EXTENSION}`;
  session.extension = extension;
  post(client, 'FILE_PREPARED_ENCRYPTION');
}

function prepareDecryptionFileName(client: Client, filename: string, prefix: Binary): void {
  const parsed = parseFilePrefix(prefix);
  if (parsed.error) {
    session.filename = undefined;
    post(client, parsed.error);
    return;
  }

  streamCancelled = false;
  rejectStreamWaiter(new Error('Superseded by a new file preparation'));
  session.filename = buildDecryptedFilename(filename, parsed.extension);
  post(client, 'FILE_PREPARED_DECRYPTION');
}

function streamTag(last: boolean): StreamTag {
  return last ? TAG_FINAL : TAG_MESSAGE;
}

function replaceSessionState(
  next: PushState | PullState,
  aad: Uint8Array,
  dsSignState?: DsSignState,
): void {
  if (session.state) ssDestroy(session.state);
  if (session.dsSignState) dsDestroy(session.dsSignState);
  session.state = next;
  session.aad = aad;
  session.dsSignState = dsSignState;
}

function clearStreamCryptoState(): void {
  if (session.state) {
    ssDestroy(session.state);
    session.state = undefined;
  }
  if (session.dsSignState) {
    dsDestroy(session.dsSignState);
    session.dsSignState = undefined;
  }
  session.aad = undefined;
}

function clearSessionState(): void {
  clearStreamCryptoState();
  session.extension = undefined;
}

function clearVerificationState(): void {
  if (session.dsVerifyState) {
    dsDestroy(session.dsVerifyState);
    session.dsVerifyState = undefined;
  }
  session.dsSignature = undefined;
}

function writeCipherChunk(
  client: Client,
  chunk: Binary,
  last: boolean,
  notifyOnError = true,
): void {
  const state = streamState('push');
  try {
    const controller = streamController();
    const ciphertext = ssPush(state, toBytes(chunk), streamTag(last), session.aad);
    controller.enqueue(ciphertext);

    if (session.dsSignState) {
      dsUpdate(session.dsSignState, ciphertext);
      if (last) {
        const signature = dsFinalSign(session.dsSignState);
        session.dsSignState = undefined;
        controller.enqueue(signature);
      }
    }

    if (last) {
      controller.close();
      session.controller = undefined;
      clearSessionState();
    }
  } catch (err) {
    session.controller = undefined;
    clearSessionState();
    if (notifyOnError) {
      post(client, 'DOWNLOAD_STREAM_ERROR');
    }
    throw err;
  }

  post(client, last ? 'ENCRYPTION_FINISHED' : 'ENCRYPTION_CONTINUE');
}

async function initAsymmetricEncryption(
  client: Client,
  remotePublicKeyBY64: string,
  chunk: Binary,
  last: boolean,
  signingSecretKeyInput?: string,
): Promise<void> {
  const remotePublicKey = validateRemotePublicKey(remotePublicKeyBY64);

  if (!remotePublicKey) {
    failEncryption(client, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }

  let signingSecretKey: Uint8Array | undefined;
  if (signingSecretKeyInput !== undefined) {
    signingSecretKey = validateSigningSecretKey(signingSecretKeyInput);
    if (!signingSecretKey) {
      failEncryption(client, 'INVALID_SIGNING_SECRET_KEY');
      return;
    }
  }

  let encapsulated: { cipherText: Uint8Array; sharedSecret: Uint8Array };
  try {
    encapsulated = ml_kem1024_p384.encapsulate(remotePublicKey);
  } catch {
    if (signingSecretKey) clean(signingSecretKey);
    failEncryption(client, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }

  const { cipherText, sharedSecret } = encapsulated;
  let fileKey: Uint8Array | undefined;
  let pushState: PushState | undefined;
  let dsSignState: DsSignState | undefined;
  let stateInstalled = false;
  let succeeded = false;
  try {
    fileKey = deriveFileKey(sharedSecret);
    const controller = await waitForStreamController();
    const signed = signingSecretKey !== undefined;
    const filePrefix = buildFilePrefix('asymmetric', session.extension ?? '', signed);
    const { state, header } = ssInitPush(fileKey);
    pushState = state;
    if (signingSecretKey) {
      dsSignState = dsInitSign(signingSecretKey, { context: DS_CONTEXT });
    }
    replaceSessionState(state, filePrefix.slice(), dsSignState);
    stateInstalled = true;

    controller.enqueue(filePrefix); // 64B magic bytes + 1B version + 1B ds flag + 16B extension
    controller.enqueue(cipherText); // 1665B ciphertext
    controller.enqueue(header); // 16B stream header
    if (dsSignState) {
      dsUpdate(dsSignState, filePrefix);
      dsUpdate(dsSignState, cipherText);
      dsUpdate(dsSignState, header);
    }
    writeCipherChunk(client, chunk, last, false);
    succeeded = true;
  } catch {
    failEncryption(client, 'DOWNLOAD_STREAM_ERROR');
  } finally {
    if (!succeeded) {
      if (stateInstalled) {
        session.controller = undefined;
        clearSessionState();
      } else {
        if (pushState) ssDestroy(pushState);
        if (dsSignState) dsDestroy(dsSignState);
      }
    }
    if (signingSecretKey) clean(signingSecretKey);
    clean(sharedSecret);
    if (fileKey) clean(fileKey);
  }
}

async function initSymmetricEncryption(
  client: Client,
  password: string,
  chunk: Binary,
  last: boolean,
  signingSecretKeyInput?: string,
): Promise<void> {
  if (!validatePassword(password)) {
    failEncryption(client, 'INVALID_PASSWORD');
    return;
  }

  let signingSecretKey: Uint8Array | undefined;
  if (signingSecretKeyInput !== undefined) {
    signingSecretKey = validateSigningSecretKey(signingSecretKeyInput);
    if (!signingSecretKey) {
      failEncryption(client, 'INVALID_SIGNING_SECRET_KEY');
      return;
    }
  }

  const salt = randomBytes(SALTBYTES);
  let passwordKey: Uint8Array | undefined;
  let fileKey: Uint8Array | undefined;
  let pushState: PushState | undefined;
  let dsSignState: DsSignState | undefined;
  let stateInstalled = false;
  let succeeded = false;
  try {
    passwordKey = await deriveKeyFromPassword(password, salt);
    fileKey = deriveFileKey(passwordKey);
    const controller = await waitForStreamController();
    const signed = signingSecretKey !== undefined;
    const filePrefix = buildFilePrefix('symmetric', session.extension ?? '', signed);
    const { state, header } = ssInitPush(fileKey);
    pushState = state;
    if (signingSecretKey) {
      dsSignState = dsInitSign(signingSecretKey, { context: DS_CONTEXT });
    }
    replaceSessionState(state, filePrefix.slice(), dsSignState);
    stateInstalled = true;

    controller.enqueue(filePrefix); // 64B magic bytes + 1B version + 1B ds flag + 16B extension
    controller.enqueue(salt); // 16B Argon2id salt
    controller.enqueue(header); // 16B stream header
    if (dsSignState) {
      dsUpdate(dsSignState, filePrefix);
      dsUpdate(dsSignState, salt);
      dsUpdate(dsSignState, header);
    }
    writeCipherChunk(client, chunk, last, false);
    succeeded = true;
  } catch {
    failEncryption(client, 'DOWNLOAD_STREAM_ERROR');
  } finally {
    if (!succeeded) {
      if (stateInstalled) {
        session.controller = undefined;
        clearSessionState();
      } else {
        if (pushState) ssDestroy(pushState);
        if (dsSignState) dsDestroy(dsSignState);
      }
    }
    if (signingSecretKey) clean(signingSecretKey);
    if (passwordKey) clean(passwordKey);
    if (fileKey) clean(fileKey);
  }
}

function proceedEncryption(client: Client, chunk: Binary, last: boolean): void {
  writeCipherChunk(client, chunk, last);
}

function failEncryption(client: Client, reply: SwReply): void {
  session.controller?.error(new Error('Encryption failed'));
  session.controller = undefined;
  clearSessionState();
  post(client, reply);
}

type StreamOpening =
  | { state: PullState; aad: Uint8Array; error?: never }
  | { state?: never; aad?: never; error: SwReply };

type ParsedFilePrefix =
  | { kind: FileKind; signed: boolean; extension: string; prefixBytes: Uint8Array; error?: never }
  | {
      kind?: never;
      signed?: never;
      extension?: never;
      prefixBytes?: never;
      error: 'INVALID_FILE' | 'UNSUPPORTED_FILE_VERSION';
    };

function encodeExtension(extension: string): Uint8Array {
  const slot = new Uint8Array(FILE_EXTENSION_BYTES);
  if (!extension) return slot;
  if (!isValidExtension(extension)) {
    throw new RangeError('Invalid file extension');
  }
  slot.set(encoder.encode(extension), 0);
  return slot;
}

function decodeExtension(slot: Uint8Array): string | undefined {
  if (slot.byteLength !== FILE_EXTENSION_BYTES) return undefined;

  const nullIndex = slot.indexOf(0);
  if (nullIndex !== -1) {
    for (let i = nullIndex + 1; i < slot.byteLength; i++) {
      if (slot[i] !== 0) return undefined;
    }
  }

  const raw = nullIndex === -1 ? slot : slot.subarray(0, nullIndex);
  if (raw.byteLength === 0) return '';

  let decoded: string;
  try {
    decoded = strictUtf8Decoder.decode(raw);
  } catch {
    return undefined;
  }

  return isValidExtension(decoded) ? decoded : undefined;
}

function buildFilePrefix(kind: FileKind, extension = '', signed = false): Uint8Array {
  const prefix = new Uint8Array(FILE_PREFIX_BYTES);
  prefix.set(encoder.encode(SIGNATURES[kind]), 0);
  prefix[SIGNATURE_BYTES] = FILE_FORMAT_VERSION;
  prefix[FILE_DS_INDEX] = signed ? 1 : 0;
  prefix.set(encodeExtension(extension), FILE_EXTENSION_START);
  return prefix;
}

function parseFilePrefix(prefix: unknown): ParsedFilePrefix {
  if (!isBinary(prefix)) return { error: 'INVALID_FILE' };
  const data = toBytes(prefix);

  const kind = fileKindOf(data.subarray(0, SIGNATURE_BYTES));
  if (!kind) return { error: 'INVALID_FILE' };

  if (data[SIGNATURE_BYTES] !== FILE_FORMAT_VERSION) {
    return { error: 'UNSUPPORTED_FILE_VERSION' };
  }

  if (data.byteLength < FILE_PREFIX_BYTES) {
    return { error: 'INVALID_FILE' };
  }

  const dsFlag = data[FILE_DS_INDEX];
  if (dsFlag !== 0 && dsFlag !== 1) {
    return { error: 'INVALID_FILE' };
  }

  const extension = decodeExtension(data.subarray(FILE_EXTENSION_START, FILE_PREFIX_BYTES));
  if (extension === undefined) {
    return { error: 'INVALID_FILE' };
  }

  return {
    kind,
    signed: dsFlag === 1,
    extension,
    prefixBytes: data.subarray(0, FILE_PREFIX_BYTES),
  };
}

function checkFile(client: Client, prefix: Binary): void {
  const parsed = parseFilePrefix(prefix);
  if (parsed.error) {
    post(client, parsed.error);
    return;
  }

  if (parsed.kind === 'symmetric') {
    post(client, parsed.signed ? 'SIGNED_SYMMETRIC_FILE' : 'SYMMETRIC_FILE');
    return;
  }

  post(client, parsed.signed ? 'SIGNED_ASYMMETRIC_FILE' : 'ASYMMETRIC_FILE');
}

function initSignatureVerification(
  client: Client,
  signingPublicKeyInput: string,
  signature: Binary,
  chunk: Binary,
  last: boolean,
): void {
  clearVerificationState();

  const signingPublicKey = validateSigningPublicKey(signingPublicKeyInput);
  if (!signingPublicKey) {
    post(client, 'INVALID_SIGNING_PUBLIC_KEY');
    return;
  }

  if (!isBinary(signature)) {
    post(client, 'SIGNATURE_INVALID');
    return;
  }
  const signatureBytes = toBytes(signature);
  if (signatureBytes.byteLength !== DIGITAL_SIGNATURE_BYTES) {
    post(client, 'SIGNATURE_INVALID');
    return;
  }

  if (!isBinary(chunk)) {
    post(client, 'INVALID_FILE');
    return;
  }

  session.dsVerifyState = dsInitVerify(signingPublicKey, { context: DS_CONTEXT });
  session.dsSignature = signatureBytes.slice();
  processVerificationChunk(client, chunk, last);
}

function proceedSignatureVerification(client: Client, chunk: Binary, last: boolean): void {
  if (!session.dsVerifyState || !session.dsSignature) {
    throw new Error('Signature verification is not initialized');
  }
  if (!isBinary(chunk)) {
    clearVerificationState();
    post(client, 'INVALID_FILE');
    return;
  }
  processVerificationChunk(client, chunk, last);
}

function processVerificationChunk(client: Client, chunk: Binary, last: boolean): void {
  const state = session.dsVerifyState;
  const signature = session.dsSignature;
  if (!state || !signature) {
    throw new Error('Signature verification is not initialized');
  }

  dsUpdate(state, toBytes(chunk));

  if (last) {
    let valid = false;
    try {
      valid = dsFinalVerify(state, signature);
    } finally {
      clearVerificationState();
    }
    post(client, valid ? 'SIGNATURE_VERIFIED' : 'SIGNATURE_INVALID');
    return;
  }

  post(client, 'VERIFICATION_CONTINUE');
}

function readFileHeader(
  fileHeader: Binary,
  kind: FileKind,
): { keyMaterial: Uint8Array; streamHeader: Uint8Array; aad: Uint8Array } | undefined {
  if (!isBinary(fileHeader)) return;
  const data = toBytes(fileHeader);
  const size = kind === 'symmetric' ? SYMMETRIC_FILE_HEADER_BYTES : ASYMMETRIC_FILE_HEADER_BYTES;

  if (data.length !== size) return;

  const parsedPrefix = parseFilePrefix(data);
  if (parsedPrefix.error || parsedPrefix.kind !== kind) return;

  const streamHeaderStart = size - STREAM_HEADER_BYTES;
  return {
    keyMaterial: data.subarray(FILE_PREFIX_BYTES, streamHeaderStart),
    streamHeader: data.subarray(streamHeaderStart),
    aad: parsedPrefix.prefixBytes.slice(),
  };
}

function initPull(fileKey: Uint8Array, streamHeader: Uint8Array, aad: Uint8Array): StreamOpening {
  return { state: ssInitPull(streamHeader, fileKey), aad };
}

async function openSymmetricStream(password: string, fileHeader: Binary): Promise<StreamOpening> {
  if (!validatePassword(password)) return { error: 'INVALID_PASSWORD' };

  const parsed = readFileHeader(fileHeader, 'symmetric');
  if (!parsed) return { error: 'INVALID_FILE' };

  const passwordKey = await deriveKeyFromPassword(password, parsed.keyMaterial);
  let fileKey: Uint8Array | undefined;
  try {
    fileKey = deriveFileKey(passwordKey);
    return initPull(fileKey, parsed.streamHeader, parsed.aad);
  } finally {
    clean(passwordKey);
    if (fileKey) clean(fileKey);
  }
}

function openAsymmetricStream(secretKeyB64: string, fileHeader: Binary): StreamOpening {
  const secretKey = validateSecretKey(secretKeyB64);
  if (!secretKey) return { error: 'INVALID_SECRET_KEY' };

  let sharedSecret: Uint8Array | undefined;
  let fileKey: Uint8Array | undefined;
  try {
    const parsed = readFileHeader(fileHeader, 'asymmetric');
    if (!parsed) return { error: 'INVALID_FILE' };

    try {
      sharedSecret = ml_kem1024_p384.decapsulate(parsed.keyMaterial, secretKey);
    } catch {
      return { error: 'INVALID_FILE' };
    }

    fileKey = deriveFileKey(sharedSecret);
    return initPull(fileKey, parsed.streamHeader, parsed.aad);
  } finally {
    clean(secretKey);
    if (sharedSecret) clean(sharedSecret);
    if (fileKey) clean(fileKey);
  }
}

function openChunk(
  state: PullState,
  chunk: Binary,
  last: boolean,
  aad?: Uint8Array,
): Uint8Array | undefined {
  let result: { message: Uint8Array; tag: StreamTag } | null;
  try {
    result = ssPull(state, toBytes(chunk), aad);
  } catch {
    return;
  }
  if (!result) return;

  const isFinal = result.tag === TAG_FINAL;
  if (isFinal !== last) {
    clean(result.message);
    return;
  }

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

  let message: Uint8Array | undefined;
  try {
    message = openChunk(opening.state, chunk, last, opening.aad);
    post(client, message ? 'DECRYPTION_TEST_PASSED' : wrongKeyReply);
  } finally {
    if (message) clean(message);
    ssDestroy(opening.state);
  }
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

async function startDecryption(
  client: Client,
  opening: StreamOpening,
  chunk: Binary,
  last: boolean,
): Promise<void> {
  if (opening.error) {
    failDecryption(client, opening.error);
    return;
  }

  let stateInstalled = false;
  try {
    await waitForStreamController();
    replaceSessionState(opening.state, opening.aad);
    stateInstalled = true;
    writePlainChunk(client, chunk, last, false);
  } catch {
    if (!stateInstalled) {
      ssDestroy(opening.state);
    }
    failDecryption(client, 'DOWNLOAD_STREAM_ERROR');
  }
}

async function initSymmetricDecryption(
  client: Client,
  password: string,
  fileHeader: Binary,
  chunk: Binary,
  last: boolean,
): Promise<void> {
  const opening = await openSymmetricStream(password, fileHeader);
  await startDecryption(client, opening, chunk, last);
}

async function initAsymmetricDecryption(
  client: Client,
  secretKey: string,
  fileHeader: Binary,
  chunk: Binary,
  last: boolean,
): Promise<void> {
  const opening = openAsymmetricStream(secretKey, fileHeader);
  await startDecryption(client, opening, chunk, last);
}

function writePlainChunk(
  client: Client,
  chunk: Binary,
  last: boolean,
  notifyOnError = true,
): void {
  const state = streamState('pull');
  let message: Uint8Array | undefined;
  try {
    message = openChunk(state, chunk, last, session.aad);

    if (!message) {
      failDecryption(client, 'DECRYPTION_FAILED');
      return;
    }

    const controller = streamController();
    controller.enqueue(message);
    message = undefined;

    if (last) {
      controller.close();
      session.controller = undefined;
      clearSessionState();
    }
  } catch (err) {
    if (message) clean(message);
    session.controller = undefined;
    clearSessionState();
    if (notifyOnError) {
      post(client, 'DOWNLOAD_STREAM_ERROR');
    }
    throw err;
  }

  post(client, last ? 'DECRYPTION_FINISHED' : 'DECRYPTION_CONTINUE');
}

function failDecryption(client: Client, reply: SwReply): void {
  session.controller?.error(new Error('Decryption failed'));
  session.controller = undefined;
  clearSessionState();
  post(client, reply);
}

// utils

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

function isBinary(data: unknown): data is Binary {
  return data instanceof ArrayBuffer || ArrayBuffer.isView(data);
}

function fileKindOf(signature: Uint8Array): FileKind | undefined {
  const decoded = decoder.decode(signature);
  if (decoded === SIGNATURES.symmetric) return 'symmetric';
  if (decoded === SIGNATURES.asymmetric) return 'asymmetric';
  return undefined;
}

const RFC8187_ATTR_CHARS = new Set(
  Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~', (ch) =>
    ch.charCodeAt(0),
  ),
);

function encodeRFC8187(value: string): string {
  let out = "UTF-8''";
  for (const byte of encoder.encode(value)) {
    out += RFC8187_ATTR_CHARS.has(byte)
      ? String.fromCharCode(byte)
      : `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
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

  return `attachment; filename="${asciiFallback}"; filename*=${encodeRFC8187(safeName)}`;
}

function buildDecryptedFilename(raw: unknown, extension: string): string {
  const safeName = sanitizeFilename(raw);
  const stripped = safeName.toLowerCase().endsWith(ENCRYPTED_FILE_EXTENSION)
    ? safeName.slice(0, -ENCRYPTED_FILE_EXTENSION.length)
    : safeName;
  const stem =
    !stripped || !stripped.trim() || stripped === '.' || stripped === '..' ? 'download' : stripped;
  return extension ? `${stem}.${extension}` : stem;
}
