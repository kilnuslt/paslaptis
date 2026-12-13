/// <reference lib="WebWorker" />
import sodium, { type StateAddress } from 'libsodium-wrappers-sumo';
import { after } from './utils';
import { SIGNATURES } from './constants';
import { Session, WorkerCommand, Binary, KeyReplies, Reply } from '../types/sw.types';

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
    case 'prepareFileNameEnc':
      assignFileName(client, command.fileName, 'filePreparedEnc');
      return;
    case 'prepareFileNameDec':
      assignFileName(client, command.fileName, 'filePreparedDec');
      return;
    case 'requestEncryption':
      encKeyGenerator(client, command.password);
      return;
    case 'requestEncKeyPair':
      encKeyPair(client, command.privateKey, command.publicKey, command.mode);
      return;
    case 'asymmetricEncryptFirstChunk':
      return after(CHUNK_DELAY_MS, () => {
        asymmetricEncryptFirstChunk(client, command.chunk, command.last);
      });
    case 'encryptFirstChunk':
      encryptFirstChunk(client, command.chunk, command.last);
      return;
    case 'encryptRestOfChunks':
      encryptRestOfChunks(client, command.chunk, command.last);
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
    case 'pingSW':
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

function deriveKey(password: string, salt: Uint8Array): Uint8Array {
  return sodium.crypto_pwhash(
    sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES,
    password,
    salt,
    sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    sodium.crypto_pwhash_ALG_ARGON2ID13,
  );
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
    post(client, 'encryptionFinished');
    return;
  }

  post(client, 'continueEncryption');
}

function readKeyMaterial(
  client: Client,
  secretKey: string,
  remotePublicKey: string,
  replies: KeyReplies,
): { ownPublic: Uint8Array; secret: Uint8Array; remotePublic: Uint8Array } | undefined {
  if (secretKey === remotePublicKey) {
    post(client, replies.pair);
    return;
  }

  const secret = sodium.from_base64(secretKey);
  const ownPublic = sodium.crypto_scalarmult_base(secret);
  if (remotePublicKey === sodium.to_base64(ownPublic)) {
    post(client, replies.pair);
    return;
  }

  if (secret.length !== sodium.crypto_kx_SECRETKEYBYTES) {
    post(client, replies.privateKey);
    return;
  }

  const remotePublic = sodium.from_base64(remotePublicKey);
  if (remotePublic.length !== sodium.crypto_kx_PUBLICKEYBYTES) {
    post(client, replies.publicKey);
    return;
  }

  return { ownPublic, secret, remotePublic };
}

function encKeyPair(
  client: Client,
  secretKey: string,
  remotePublicKey: string,
  mode: string,
): void {
  try {
    const material = readKeyMaterial(client, secretKey, remotePublicKey, {
      pair: 'wrongKeyPair',
      privateKey: 'wrongPrivateKey',
      publicKey: 'wrongPublicKey',
    });
    if (!material) return;

    const keys = sodium.crypto_kx_client_session_keys(
      material.ownPublic,
      material.secret,
      material.remotePublic,
    );

    if (!keys) {
      post(client, 'wrongKeyPair');
      return;
    }

    session.encRx = keys.sharedRx;
    session.encTx = keys.sharedTx;

    if (mode === 'test' && session.encRx && session.encTx) {
      post(client, 'goodKeyPair');
    }

    if (mode === 'derive' && session.encRx && session.encTx) {
      const started = sodium.crypto_secretstream_xchacha20poly1305_init_push(session.encTx);
      session.state = started.state;
      session.header = started.header;
      post(client, 'keyPairReady');
    }
  } catch {
    post(client, 'wrongKeyInput');
  }
}

function asymmetricEncryptFirstChunk(client: Client, chunk: Binary, last: boolean): void {
  const controller = streamController();
  controller.enqueue(encoder.encode(SIGNATURES.asymmetric));
  controller.enqueue(session.header!);
  writeCipherChunk(client, chunk, last, true);
}

function encKeyGenerator(client: Client, password: string): void {
  session.salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
  session.key = deriveKey(password, session.salt);

  const started = sodium.crypto_secretstream_xchacha20poly1305_init_push(session.key);
  session.state = started.state;
  session.header = started.header;
  post(client, 'keysGenerated');
}

function encryptFirstChunk(client: Client, chunk: Binary, last: boolean): void {
  const controller = streamController();
  controller.enqueue(encoder.encode(SIGNATURES.symmetric));
  controller.enqueue(session.salt!);
  controller.enqueue(session.header!);
  writeCipherChunk(client, chunk, last, true);
}

function encryptRestOfChunks(client: Client, chunk: Binary, last: boolean): void {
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
    post(client, 'decryptionFinished');
    return;
  }

  post(client, 'continueDecryption');
}

// Utils

function isCommand(data: unknown): data is WorkerCommand {
  return typeof data === 'object' && data !== null && 'cmd' in data && typeof data.cmd === 'string';
}

function clientFrom(event: ExtendableMessageEvent): Client | null {
  const source = event.source;
  if (source && 'id' in source && 'postMessage' in source) return source;
  return null;
}

function post(client: Client, reply: Reply): void {
  client.postMessage({ reply });
}

function bytes(data: Binary): Uint8Array {
  return new Uint8Array(data);
}
