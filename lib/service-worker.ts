/// <reference lib="WebWorker" />
import sodium, { type StateAddress } from 'libsodium-wrappers-sumo';
import { after } from './utils';
import { SALTBYTES, SIGNATURES } from './constants';
import { Session, SwCommand, Binary, SwReply } from '../types/sw.types';
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { randomBytes } from '@noble/ciphers/utils.js';
import { deriveFileKey, deriveKeyFromPassword, validateRemotePublicKey } from './crypto';
import { compareAppPaths } from 'next/dist/shared/lib/router/utils/app-paths';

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
      'Content-Disposition': `attachment; filename="${session.fileName}"`,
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
        initAssymetricEncryption(client, command.remotePublicKey, command.chunk, command.last);
      });
    case 'INIT_SYMMETRIC_ENCRYPTION':
      void initSymmetricEncryption(client, command.password, command.chunk, command.last);
      return;
    case 'prepareFileNameEnc':
      assignFileName(client, command.fileName, 'filePreparedEnc');
      return;
    case 'prepareFileNameDec':
      assignFileName(client, command.fileName, 'filePreparedDec');
      return;
    case 'PROCEED_ENCRYPTION':
      proceedEncryption(client, command.chunk, command.last);
      return;
    case 'checkFile':
      checkFile(client, command.signature);
      return;
    case 'requestTestDecryption':
      testDecryption(
        client,
        command.password,
        command.signature,
        command.salt,
        command.header,
        command.decFileBuff,
      );
      return;
    case 'requestDecKeyPair':
      requestDecKeyPair(
        client,
        command.privateKey,
        command.publicKey,
        command.header,
        command.decFileBuff,
        command.mode,
      );
      return;
    case 'requestDecryption':
      decKeyGenerator(client, command.password, command.signature, command.salt, command.header);
      return;
    case 'decryptFirstChunk':
    case 'decryptRestOfChunks':
      return after(CHUNK_DELAY_MS, () => {
        decryptChunk(client, command.chunk, command.last);
      });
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

function assignFileName(
  client: Client,
  fileName: string,
  reply: 'filePreparedEnc' | 'filePreparedDec',
): void {
  session.fileName = fileName;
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
    bytes(chunk),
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
    post(client, 'ENCRYPTION_FINISHED');
    return;
  }

  post(client, 'ENCRYPTION_CONTINUE');
}
function initAssymetricEncryption(
  client: Client,
  remotePublicKeyBY64: string,
  chunk: Binary,
  last: boolean,
): void {
  if (!validateRemotePublicKey(remotePublicKeyBY64)) {
    post(client, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }

  const remotePublicKey = Uint8Array.fromBase64(remotePublicKeyBY64);

  const { cipherText, sharedSecret } = ml_kem1024_p384.encapsulate(remotePublicKey);
  const fileKey = deriveFileKey(sharedSecret);

  const { state, header } = sodium.crypto_secretstream_xchacha20poly1305_init_push(fileKey);
  session.state = state;

  const controller = streamController();
  controller.enqueue(encoder.encode(SIGNATURES.asymmetric)); // 64-bit magic bytes
  controller.enqueue(new Uint8Array([1])); // 1-bit file format version
  controller.enqueue(cipherText); // 1665-bit ciphertext
  controller.enqueue(header); // 24-bit nonce
  writeCipherChunk(client, chunk, last, true);
}

async function initSymmetricEncryption(
  client: Client,
  password: string,
  chunk: Binary,
  last: boolean,
): Promise<void> {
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

function checkFile(client: Client, signature: Binary): void {
  const decoded = decoder.decode(signature);

  if (decoded === SIGNATURES.symmetric) {
    post(client, 'secretKeyEncryption');
    return;
  }

  if (decoded === SIGNATURES.asymmetric) {
    post(client, 'publicKeyEncryption');
    return;
  }

  post(client, 'badFile');
}

function requestDecKeyPair(
  client: Client,
  secretKey: string,
  remotePublicKey: string,
  header: Binary,
  decFileBuff: Binary,
  mode: string,
): void {
  try {
    // @ts-ignore
    const material = readKeyMaterial(client, secretKey, remotePublicKey, {
      pair: 'wrongDecKeyPair',
      privateKey: 'wrongDecPrivateKey',
      publicKey: 'wrongDecPublicKey',
    });
    if (!material) return;

    const keys = sodium.crypto_kx_server_session_keys(
      material.ownPublic,
      material.secret,
      material.remotePublic,
    );
    if (!keys) return;

    session.decRx = keys.sharedRx;
    session.decTx = keys.sharedTx;
    if (!session.decRx || !session.decTx) return;

    if (mode === 'test') {
      const stateIn = sodium.crypto_secretstream_xchacha20poly1305_init_pull(
        bytes(header),
        session.decRx,
      );

      if (stateIn) {
        const result = sodium.crypto_secretstream_xchacha20poly1305_pull(
          stateIn,
          bytes(decFileBuff),
          null,
        );
        post(client, result ? 'readyToDecrypt' : 'wrongDecKeys');
      }
    }

    if (mode === 'derive') {
      session.state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(
        bytes(header),
        session.decRx,
      );

      if (session.state) post(client, 'decKeyPairGenerated');
    }
  } catch {
    post(client, 'wrongDecKeyInput');
  }
}

function testDecryption(
  client: Client,
  password: string,
  signature: Binary,
  salt: Binary,
  header: Binary,
  decFileBuff: Binary,
): void {
  if (decoder.decode(signature) !== SIGNATURES.symmetric) return;

  const key = deriveKey(password, bytes(salt));
  const stateIn = sodium.crypto_secretstream_xchacha20poly1305_init_pull(bytes(header), key);
  if (!stateIn) return;

  const result = sodium.crypto_secretstream_xchacha20poly1305_pull(
    stateIn,
    bytes(decFileBuff),
    null,
  );
  post(client, result ? 'readyToDecrypt' : 'wrongPassword');
}

function decKeyGenerator(
  client: Client,
  password: string,
  signature: Binary,
  salt: Binary,
  header: Binary,
): void {
  if (decoder.decode(signature) !== SIGNATURES.symmetric) return;

  session.key = deriveKey(password, bytes(salt));
  session.state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(
    bytes(header),
    session.key,
  );

  if (session.state) post(client, 'decKeysGenerated');
}

function decryptChunk(client: Client, chunk: Binary, last: boolean): void {
  const result = sodium.crypto_secretstream_xchacha20poly1305_pull(
    streamState(),
    bytes(chunk),
    null,
  );

  if (!result) {
    post(client, 'wrongPassword');
    return;
  }

  const controller = streamController();
  controller.enqueue(new Uint8Array(result.message));

  if (last) {
    controller.close();
    session.controller = undefined;
    session.state = undefined;
    post(client, 'decryptionFinished');
    return;
  }

  post(client, 'continueDecryption');
}

// Utils

function isCommand(data: unknown): data is SwCommand {
  return typeof data === 'object' && data !== null && 'cmd' in data && typeof data.cmd === 'string';
}

function clientFrom(event: ExtendableMessageEvent): Client | null {
  const source = event.source;
  if (source && 'id' in source && 'postMessage' in source) return source;
  return null;
}

function post(client: Client, reply: SwReply): void {
  client.postMessage({ reply });
}

function bytes(data: Binary): Uint8Array {
  return new Uint8Array(data);
}
