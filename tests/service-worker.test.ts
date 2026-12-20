import { afterAll, beforeAll, describe, expect, mock, spyOn, test } from 'bun:test';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384, sha512 } from '@noble/hashes/sha2.js';
import { ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  DIGITAL_SIGNATURE_BYTES,
  ENCRYPTED_FILE_EXTENSION,
  FILE_DS_BYTES,
  FILE_EXTENSION_BYTES,
  FILE_FORMAT_VERSION,
  FILE_FORMAT_VERSION_BYTES,
  FILE_PREFIX_BYTES,
  KEM_CIPHERTEXT_BYTES,
  SALTBYTES,
  SIGNATURE_BYTES,
  SIGNATURES,
  STREAM_ABYTES,
  STREAM_HEADER_BYTES,
  SYMMETRIC_FILE_HEADER_BYTES,
} from '@/lib/constants';
import { generateAsymmetricKeys, generateSigningKeys } from '@/lib/crypto';
import {
  ABYTES,
  DEFAULT_REKEY_INTERVAL,
  DS_SECRET_KEY_BYTES,
  DS_SIGNATURE_BYTES,
  HEADER_BYTES,
  KEY_BYTES,
  SIGNATURE,
  TAG_FINAL,
  TAG_MESSAGE,
  dsStripSignature,
  ssDestroy,
  ssInitPull,
  ssPull,
} from '@/lib/crypto-secretstream';
import { formatKeyToPem } from '@/lib/utils';

import type { SwCommand, SwReply } from '@/types/sw.types';

const ORIGIN = 'https://paslaptis.test';
const FILE_URL = `${ORIGIN}/file`;
const ML_KEM_1024_CT_BYTES = 1568;
const FILE_DS_INDEX = SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES;
const FILE_EXTENSION_START = FILE_DS_INDEX + FILE_DS_BYTES;
const encoder = new TextEncoder();
const decoder = new TextDecoder();
const DS_CONTEXT = encoder.encode(SIGNATURES.ds);

type ListenerMap = Map<string, Set<(event: unknown) => void>>;

interface MockClient {
  id: string;
  postMessage: (message: unknown) => void;
  replies: SwReply[];
  waitForReply: (timeoutMs?: number) => Promise<SwReply>;
  clearReplies: () => void;
}

interface StreamResult {
  ok: boolean;
  data: Uint8Array;
  error?: unknown;
}

interface EncryptedArtifact {
  bytes: Uint8Array;
  signedPayload: Uint8Array;
  signature?: Uint8Array;
  header: Uint8Array;
  cipherChunks: Uint8Array[];
  response: Response;
  replies: SwReply[];
}

const listeners: ListenerMap = new Map();
const skipWaitingMock = mock(() => Promise.resolve());
const clientsClaimMock = mock(() => Promise.resolve());

const savedGlobals = {
  location: Object.getOwnPropertyDescriptor(globalThis, 'location'),
  addEventListener: Object.getOwnPropertyDescriptor(globalThis, 'addEventListener'),
  skipWaiting: Object.getOwnPropertyDescriptor(globalThis, 'skipWaiting'),
  clients: Object.getOwnPropertyDescriptor(globalThis, 'clients'),
};

function installMockServiceWorkerScope(): void {
  Object.defineProperty(globalThis, 'location', {
    configurable: true,
    writable: true,
    value: { origin: ORIGIN },
  });

  Object.defineProperty(globalThis, 'addEventListener', {
    configurable: true,
    writable: true,
    value: (type: string, listener: (event: unknown) => void) => {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      set.add(listener);
    },
  });

  Object.defineProperty(globalThis, 'skipWaiting', {
    configurable: true,
    writable: true,
    value: skipWaitingMock,
  });

  Object.defineProperty(globalThis, 'clients', {
    configurable: true,
    writable: true,
    value: { claim: clientsClaimMock },
  });
}

function restoreGlobals(): void {
  for (const [key, descriptor] of Object.entries(savedGlobals)) {
    if (descriptor) {
      Object.defineProperty(globalThis, key, descriptor);
    } else {
      Reflect.deleteProperty(globalThis, key);
    }
  }
}

function createMockClient(id = 'client-1'): MockClient {
  const replies: SwReply[] = [];
  const queue: SwReply[] = [];
  const waiters: Array<(reply: SwReply) => void> = [];

  return {
    id,
    replies,
    postMessage(message: unknown) {
      if (
        typeof message === 'object' &&
        message !== null &&
        'reply' in message &&
        typeof message.reply === 'string'
      ) {
        const reply = message.reply as SwReply;
        replies.push(reply);
        const nextWaiter = waiters.shift();
        if (nextWaiter) {
          nextWaiter(reply);
        } else {
          queue.push(reply);
        }
      }
    },
    waitForReply(timeoutMs = 10_000): Promise<SwReply> {
      const queued = queue.shift();
      if (queued !== undefined) return Promise.resolve(queued);

      return new Promise<SwReply>((resolve, reject) => {
        const timer = setTimeout(() => {
          const index = waiters.indexOf(onReply);
          if (index >= 0) waiters.splice(index, 1);
          reject(new Error(`Timed out after ${timeoutMs}ms waiting for SW reply`));
        }, timeoutMs);

        const onReply = (reply: SwReply) => {
          clearTimeout(timer);
          resolve(reply);
        };
        waiters.push(onReply);
      });
    },
    clearReplies() {
      replies.length = 0;
      queue.length = 0;
    },
  };
}

function dispatchExtendable(type: 'install' | 'activate'): Promise<unknown[]> {
  const promises: Promise<unknown>[] = [];
  const event = {
    waitUntil(p: Promise<unknown>) {
      promises.push(Promise.resolve(p));
    },
  };
  for (const listener of listeners.get(type) ?? []) {
    listener(event);
  }
  return Promise.all(promises);
}

function dispatchFetch(url: string): {
  responded: boolean;
  response: Response | undefined;
} {
  let response: Response | undefined;
  let responded = false;
  const event = {
    request: new Request(url),
    respondWith(res: Response) {
      responded = true;
      response = res;
    },
  };
  for (const listener of listeners.get('fetch') ?? []) {
    listener(event);
  }
  return { responded, response };
}

function dispatchMessage(
  data: unknown,
  source: unknown,
): { waitUntilPromises: Promise<unknown>[] } {
  const waitUntilPromises: Promise<unknown>[] = [];
  const event = {
    data,
    source,
    waitUntil(p: Promise<unknown>) {
      waitUntilPromises.push(Promise.resolve(p));
    },
  };
  for (const listener of listeners.get('message') ?? []) {
    listener(event);
  }
  return { waitUntilPromises };
}

async function sendCommand(
  client: MockClient,
  command: SwCommand,
  timeoutMs = 10_000,
): Promise<{ reply: SwReply; waitUntilPromises: Promise<unknown>[] }> {
  const replyPromise = client.waitForReply(timeoutMs);
  const { waitUntilPromises } = dispatchMessage(command, client);
  const reply = await replyPromise;
  if (waitUntilPromises.length > 0) {
    await Promise.all(waitUntilPromises);
  }
  return { reply, waitUntilPromises };
}

async function consumeStream(response: Response): Promise<StreamResult> {
  const reader = response.body?.getReader();
  if (!reader) return { ok: true, data: new Uint8Array(0) };

  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) chunks.push(value);
    }
    return { ok: true, data: concatBytes(chunks) };
  } catch (error) {
    return { ok: false, data: concatBytes(chunks), error };
  }
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function splitCipherChunks(
  fullBytes: Uint8Array,
  headerLength: number,
  plainChunkLengths: readonly number[],
): { header: Uint8Array; cipherChunks: Uint8Array[] } {
  const header = fullBytes.slice(0, headerLength);
  const cipherChunks: Uint8Array[] = [];
  let offset = headerLength;
  for (const len of plainChunkLengths) {
    const cipherLen = len + STREAM_ABYTES;
    cipherChunks.push(fullBytes.slice(offset, offset + cipherLen));
    offset += cipherLen;
  }
  expect(offset).toBe(fullBytes.byteLength);
  return { header, cipherChunks };
}

function flipBit(bytes: Uint8Array, byteIndex: number, bitMask = 0x01): Uint8Array {
  const copy = bytes.slice();
  copy[byteIndex] ^= bitMask;
  return copy;
}

async function encryptSymmetricFlow(
  client: MockClient,
  password: string,
  plainChunks: readonly Uint8Array[],
  filename = 'secret.txt',
  signingSecretKey?: string,
): Promise<EncryptedArtifact> {
  const replies: SwReply[] = [];

  const prep = await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename });
  replies.push(prep.reply);

  const fetchResult = dispatchFetch(FILE_URL);
  if (!fetchResult.response) {
    throw new Error('Expected fetch handler to return a Response');
  }
  const streamPromise = consumeStream(fetchResult.response);

  const firstReply = await sendCommand(client, {
    cmd: 'INIT_SYMMETRIC_ENCRYPTION',
    password,
    ...(signingSecretKey !== undefined ? { signingSecretKey } : {}),
    chunk: plainChunks[0],
    last: plainChunks.length === 1,
  });
  replies.push(firstReply.reply);

  for (let i = 1; i < plainChunks.length; i++) {
    const next = await sendCommand(client, {
      cmd: 'PROCEED_ENCRYPTION',
      chunk: plainChunks[i],
      last: i === plainChunks.length - 1,
    });
    replies.push(next.reply);
  }

  const stream = await streamPromise;
  expect(stream.ok).toBe(true);

  let signedPayload = stream.data;
  let signature: Uint8Array | undefined;
  if (signingSecretKey !== undefined) {
    const stripped = dsStripSignature(stream.data);
    if (!stripped) {
      throw new Error('Expected trailing digital signature');
    }
    signedPayload = stripped.payload;
    signature = stripped.signature;
  }

  const { header, cipherChunks } = splitCipherChunks(
    signedPayload,
    SYMMETRIC_FILE_HEADER_BYTES,
    plainChunks.map((c) => c.byteLength),
  );

  return {
    bytes: stream.data,
    signedPayload,
    signature,
    header,
    cipherChunks,
    response: fetchResult.response,
    replies,
  };
}

async function encryptAsymmetricFlow(
  client: MockClient,
  remotePublicKey: string,
  plainChunks: readonly Uint8Array[],
  filename = 'secret-asym.bin',
  signingSecretKey?: string,
): Promise<EncryptedArtifact> {
  const replies: SwReply[] = [];

  const prep = await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename });
  replies.push(prep.reply);

  const fetchResult = dispatchFetch(FILE_URL);
  if (!fetchResult.response) {
    throw new Error('Expected fetch handler to return a Response');
  }
  const streamPromise = consumeStream(fetchResult.response);

  const firstReply = await sendCommand(client, {
    cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
    remotePublicKey,
    ...(signingSecretKey !== undefined ? { signingSecretKey } : {}),
    chunk: plainChunks[0],
    last: plainChunks.length === 1,
  });
  replies.push(firstReply.reply);

  for (let i = 1; i < plainChunks.length; i++) {
    const next = await sendCommand(client, {
      cmd: 'PROCEED_ENCRYPTION',
      chunk: plainChunks[i],
      last: i === plainChunks.length - 1,
    });
    replies.push(next.reply);
  }

  const stream = await streamPromise;
  expect(stream.ok).toBe(true);

  let signedPayload = stream.data;
  let signature: Uint8Array | undefined;
  if (signingSecretKey !== undefined) {
    const stripped = dsStripSignature(stream.data);
    if (!stripped) {
      throw new Error('Expected trailing digital signature');
    }
    signedPayload = stripped.payload;
    signature = stripped.signature;
  }

  const { header, cipherChunks } = splitCipherChunks(
    signedPayload,
    ASYMMETRIC_FILE_HEADER_BYTES,
    plainChunks.map((c) => c.byteLength),
  );

  return {
    bytes: stream.data,
    signedPayload,
    signature,
    header,
    cipherChunks,
    response: fetchResult.response,
    replies,
  };
}

async function verifySignatureFlow(
  client: MockClient,
  signingPublicKey: string,
  signature: Uint8Array,
  payloadChunks: readonly (Uint8Array | ArrayBuffer)[],
): Promise<SwReply[]> {
  const replies: SwReply[] = [];
  const first = await sendCommand(client, {
    cmd: 'INIT_SIGNATURE_VERIFICATION',
    signingPublicKey,
    signature,
    chunk: payloadChunks[0],
    last: payloadChunks.length === 1,
  });
  replies.push(first.reply);

  if (first.reply === 'VERIFICATION_CONTINUE') {
    for (let i = 1; i < payloadChunks.length; i++) {
      const next = await sendCommand(client, {
        cmd: 'PROCEED_SIGNATURE_VERIFICATION',
        chunk: payloadChunks[i],
        last: i === payloadChunks.length - 1,
      });
      replies.push(next.reply);
      if (next.reply !== 'VERIFICATION_CONTINUE') break;
    }
  }

  return replies;
}

async function decryptSymmetricFlow(
  client: MockClient,
  password: string,
  fileHeader: Uint8Array,
  cipherChunks: readonly Uint8Array[],
  filename = 'secret.pslpts',
): Promise<{ replies: SwReply[]; stream: StreamResult; response: Response }> {
  const replies: SwReply[] = [];

  const prep = await sendCommand(client, {
    cmd: 'PREPARE_FILE_NAME_DECRYPTION',
    filename,
    prefix: fileHeader.subarray(0, FILE_PREFIX_BYTES),
  });
  replies.push(prep.reply);

  const fetchResult = dispatchFetch(FILE_URL);
  if (!fetchResult.response) {
    throw new Error('Expected fetch handler to return a Response');
  }
  const streamPromise = consumeStream(fetchResult.response);

  const first = await sendCommand(client, {
    cmd: 'INIT_SYMMETRIC_DECRYPTION',
    password,
    fileHeader,
    chunk: cipherChunks[0],
    last: cipherChunks.length === 1,
  });
  replies.push(first.reply);

  if (first.reply === 'DECRYPTION_CONTINUE') {
    for (let i = 1; i < cipherChunks.length; i++) {
      const next = await sendCommand(client, {
        cmd: 'PROCEED_DECRYPTION',
        chunk: cipherChunks[i],
        last: i === cipherChunks.length - 1,
      });
      replies.push(next.reply);
      if (next.reply !== 'DECRYPTION_CONTINUE') break;
    }
  }

  const stream = await streamPromise;
  return { replies, stream, response: fetchResult.response };
}

async function decryptAsymmetricFlow(
  client: MockClient,
  secretKey: string,
  fileHeader: Uint8Array,
  cipherChunks: readonly Uint8Array[],
  filename = 'secret-asym.pslpts',
): Promise<{ replies: SwReply[]; stream: StreamResult; response: Response }> {
  const replies: SwReply[] = [];

  const prep = await sendCommand(client, {
    cmd: 'PREPARE_FILE_NAME_DECRYPTION',
    filename,
    prefix: fileHeader.subarray(0, FILE_PREFIX_BYTES),
  });
  replies.push(prep.reply);

  const fetchResult = dispatchFetch(FILE_URL);
  if (!fetchResult.response) {
    throw new Error('Expected fetch handler to return a Response');
  }
  const streamPromise = consumeStream(fetchResult.response);

  const first = await sendCommand(client, {
    cmd: 'INIT_ASYMMETRIC_DECRYPTION',
    secretKey,
    fileHeader,
    chunk: cipherChunks[0],
    last: cipherChunks.length === 1,
  });
  replies.push(first.reply);

  if (first.reply === 'DECRYPTION_CONTINUE') {
    for (let i = 1; i < cipherChunks.length; i++) {
      const next = await sendCommand(client, {
        cmd: 'PROCEED_DECRYPTION',
        chunk: cipherChunks[i],
        last: i === cipherChunks.length - 1,
      });
      replies.push(next.reply);
      if (next.reply !== 'DECRYPTION_CONTINUE') break;
    }
  }

  const stream = await streamPromise;
  return { replies, stream, response: fetchResult.response };
}

const SYM_PASSWORD = 'correct-horse-battery-staple-!@#';
const SINGLE_PLAIN = encoder.encode('Top secret single-chunk payload.');
const MULTI_PLAIN = [
  encoder.encode('Chunk 0: header-level metadata and first bytes.'),
  new Uint8Array(Array.from({ length: 256 }, (_, i) => i)),
  encoder.encode('Chunk 2: final authenticated payload.'),
] as const;

let recipientKeys: { publicKey: string; secretKey: string };
let otherKeys: { publicKey: string; secretKey: string };
let symSingle: EncryptedArtifact;
let symMultiA: EncryptedArtifact;
let symMultiB: EncryptedArtifact;
let asymSingle: EncryptedArtifact;
let asymMultiA: EncryptedArtifact;
let asymMultiB: EncryptedArtifact;

beforeAll(async () => {
  installMockServiceWorkerScope();
  await import('../lib/service-worker');

  recipientKeys = generateAsymmetricKeys();
  otherKeys = generateAsymmetricKeys();

  const fixtureClient = createMockClient('fixture-client');
  symSingle = await encryptSymmetricFlow(fixtureClient, SYM_PASSWORD, [SINGLE_PLAIN]);
  symMultiA = await encryptSymmetricFlow(fixtureClient, SYM_PASSWORD, MULTI_PLAIN);
  symMultiB = await encryptSymmetricFlow(fixtureClient, SYM_PASSWORD, MULTI_PLAIN);
  asymSingle = await encryptAsymmetricFlow(fixtureClient, recipientKeys.publicKey, [SINGLE_PLAIN]);
  asymMultiA = await encryptAsymmetricFlow(fixtureClient, recipientKeys.publicKey, MULTI_PLAIN);
  asymMultiB = await encryptAsymmetricFlow(fixtureClient, recipientKeys.publicKey, MULTI_PLAIN);
}, 30_000);

afterAll(() => {
  restoreGlobals();
});

describe('Service Worker lifecycle, fetch routing, and message validation', () => {
  test('install calls skipWaiting and activate calls clients.claim via waitUntil', async () => {
    skipWaitingMock.mockClear();
    clientsClaimMock.mockClear();

    await dispatchExtendable('install');
    await dispatchExtendable('activate');

    expect(skipWaitingMock).toHaveBeenCalledTimes(1);
    expect(clientsClaimMock).toHaveBeenCalledTimes(1);
  });

  test('fetch ignores unrelated URLs and intercepts /file with Content-Disposition header', async () => {
    const ignored = dispatchFetch(`${ORIGIN}/index.html`);
    expect(ignored.responded).toBe(false);
    expect(ignored.response).toBeUndefined();

    const crossOrigin = dispatchFetch('https://evil.example/file');
    expect(crossOrigin.responded).toBe(false);

    const client = createMockClient('fetch-client');
    const prep = await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'headers.txt',
    });
    expect(prep.reply).toBe('FILE_PREPARED_ENCRYPTION');

    const intercepted = dispatchFetch(FILE_URL);
    expect(intercepted.responded).toBe(true);
    expect(intercepted.response).toBeInstanceOf(Response);
    expect(intercepted.response?.headers.get('Content-Disposition')).toBe(
      `attachment; filename="headers${ENCRYPTED_FILE_EXTENSION}"`,
    );
    expect(intercepted.response?.headers.get('Content-Type')).toBe('application/octet-stream');
    expect(intercepted.response?.headers.get('X-Content-Type-Options')).toBe('nosniff');
    expect(intercepted.response?.headers.get('Cache-Control')).toBe('no-store');

    await intercepted.response?.body?.cancel();
  });

  test('Content-Disposition sanitizes quote/parameter injection, CRLF, path traversal, special names, and non-ASCII filenames', async () => {
    const client = createMockClient();

    const cases: Array<{ filename: string; assertHeader: (header: string) => void }> = [
      {
        filename: 'safe.txt"; filename="evil.exe',
        assertHeader: (h) => {
          expect(h).not.toContain('filename="evil.exe"');
          expect(h).toContain("filename*=UTF-8''");
        },
      },
      {
        filename: '../../etc/passwd',
        assertHeader: (h) => {
          expect(h).not.toContain('../');
          expect(h).toBe('attachment; filename="passwd.pslpts"');
        },
      },
      {
        filename: '..\\..\\Windows\\System32\\cmd.exe',
        assertHeader: (h) => {
          expect(h).not.toContain('\\');
          expect(h).toBe('attachment; filename="cmd.pslpts"');
        },
      },
      {
        filename: 'report.txt\r\nX-Injected: pwned',
        assertHeader: (h) => {
          expect(h).not.toContain('\r');
          expect(h).not.toContain('\n');
        },
      },
      {
        filename: 'slaptas-failas-ąčę.txt',
        assertHeader: (h) => {
          expect(h).toContain(
            'attachment; filename="slaptas-failas-___.pslpts"; filename*=UTF-8\'\'',
          );
          expect(h).toContain('%C4%85');
        },
      },
      {
        filename: '',
        assertHeader: (h) => expect(h).toBe('attachment; filename="download.pslpts"'),
      },
      {
        filename: '..',
        assertHeader: (h) => expect(h).toBe('attachment; filename="download.pslpts"'),
      },
    ];

    for (const { filename, assertHeader } of cases) {
      await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename });
      let fetchResult: ReturnType<typeof dispatchFetch> | undefined;
      expect(() => {
        fetchResult = dispatchFetch(FILE_URL);
      }).not.toThrow();
      const header = fetchResult?.response?.headers.get('Content-Disposition') ?? '';
      assertHeader(header);
      await fetchResult?.response?.body?.cancel();
    }
  });

  test('Content-Disposition encodes filename* per RFC 8187', async () => {
    const client = createMockClient();

    const cases: Array<{ filename: string; expected: string }> = [
      {
        filename: '£ and € rates.txt',
        expected:
          'attachment; filename="_ and _ rates.pslpts"; filename*=UTF-8\'\'%C2%A3%20and%20%E2%82%AC%20rates.pslpts',
      },
      {
        filename: "!#$&+-.^_`|~*'%( )ą.txt",
        expected:
          "attachment; filename=\"!#$&+-.^_`|~*'%( )_.pslpts\"; filename*=UTF-8''!#$&+-.^_`|~%2A%27%25%28%20%29%C4%85.pslpts",
      },
      {
        filename: '🔐\uD800.enc',
        expected:
          'attachment; filename="__.pslpts"; filename*=UTF-8\'\'%F0%9F%94%90%EF%BF%BD.pslpts',
      },
    ];

    for (const { filename, expected } of cases) {
      await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename });
      const fetchResult = dispatchFetch(FILE_URL);
      expect(fetchResult.response?.headers.get('Content-Disposition')).toBe(expected);
      await fetchResult.response?.body?.cancel();
    }
  });

  test('PING and malformed/unauthenticated messages are ignored safely', async () => {
    const client = createMockClient();

    dispatchMessage({ cmd: 'PING' }, client);
    dispatchMessage(null, client);
    dispatchMessage(undefined, client);
    dispatchMessage('INIT_SYMMETRIC_ENCRYPTION', client);
    dispatchMessage(42, client);
    dispatchMessage({}, client);
    dispatchMessage({ cmd: 123 }, client);
    dispatchMessage({ cmd: 'NON_EXISTENT_CMD' }, client);
    dispatchMessage({ cmd: '__proto__' }, client);
    dispatchMessage({ cmd: 'constructor' }, client);

    dispatchMessage({ cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'a.enc' }, null);
    dispatchMessage({ cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'a.enc' }, { id: 'only-id' });
    dispatchMessage(
      { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'a.enc' },
      { postMessage: () => {} },
    );

    await Promise.resolve();
    expect(client.replies).toEqual([]);
  });

  test('async encryption and decryption handlers register their work with event.waitUntil', async () => {
    const client = createMockClient();

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'waituntil-sym.enc',
    });
    const symFetch = dispatchFetch(FILE_URL);
    const symStreamPromise = consumeStream(symFetch.response!);
    const symReplyPromise = client.waitForReply();
    const { waitUntilPromises: symWaitUntil } = dispatchMessage(
      {
        cmd: 'INIT_SYMMETRIC_ENCRYPTION',
        password: SYM_PASSWORD,
        chunk: SINGLE_PLAIN,
        last: true,
      },
      client,
    );
    expect(await symReplyPromise).toBe('ENCRYPTION_FINISHED');
    await symStreamPromise;
    expect(symWaitUntil.length).toBeGreaterThan(0);

    const testReplyPromise = client.waitForReply();
    const { waitUntilPromises: testWaitUntil } = dispatchMessage(
      {
        cmd: 'TEST_SYMMETRIC_DECRYPTION',
        password: SYM_PASSWORD,
        fileHeader: symSingle.header,
        chunk: symSingle.cipherChunks[0],
        last: true,
      },
      client,
    );
    expect(await testReplyPromise).toBe('DECRYPTION_TEST_PASSED');
    expect(testWaitUntil.length).toBeGreaterThan(0);
  });

  test('waits for delayed fetch stream (>300ms) instead of failing with stream does not exist', async () => {
    const client = createMockClient('delayed-fetch-client');

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'delayed.txt',
    });

    const replyPromise = client.waitForReply();
    const { waitUntilPromises } = dispatchMessage(
      {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: recipientKeys.publicKey,
        chunk: SINGLE_PLAIN,
        last: true,
      },
      client,
    );

    await new Promise((resolve) => setTimeout(resolve, 400));
    const delayedFetch = dispatchFetch(FILE_URL);
    expect(delayedFetch.responded).toBe(true);
    const streamPromise = consumeStream(delayedFetch.response!);

    expect(await replyPromise).toBe('ENCRYPTION_FINISHED');
    await Promise.all(waitUntilPromises);
    const result = await streamPromise;
    expect(result.ok).toBe(true);
    expect(result.data.byteLength).toBe(
      ASYMMETRIC_FILE_HEADER_BYTES + SINGLE_PLAIN.byteLength + STREAM_ABYTES,
    );
  });

  test('reports DOWNLOAD_STREAM_ERROR instead of throwing unhandled rejection when stream is cancelled before write', async () => {
    const client = createMockClient('cancelled-before-write-client');

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'cancelled-early.txt',
    });
    const fetchResult = dispatchFetch(FILE_URL);
    await fetchResult.response!.body!.cancel();

    const { reply } = await sendCommand(client, {
      cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
      remotePublicKey: recipientKeys.publicKey,
      chunk: SINGLE_PLAIN,
      last: true,
    });
    expect(reply).toBe('DOWNLOAD_STREAM_ERROR');
  });
});

describe('File identification (CHECK_FILE) and header extension metadata', () => {
  test('exports expected header byte constants', () => {
    expect(FILE_FORMAT_VERSION_BYTES).toBe(1);
    expect(FILE_DS_BYTES).toBe(1);
    expect(FILE_EXTENSION_BYTES).toBe(16);
    expect(DIGITAL_SIGNATURE_BYTES).toBe(DS_SIGNATURE_BYTES);
    expect(DIGITAL_SIGNATURE_BYTES).toBe(4627);
    expect(FILE_PREFIX_BYTES).toBe(
      SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES + FILE_DS_BYTES + FILE_EXTENSION_BYTES,
    );
    expect(FILE_PREFIX_BYTES).toBe(82);
    expect(SYMMETRIC_FILE_HEADER_BYTES).toBe(FILE_PREFIX_BYTES + SALTBYTES + STREAM_HEADER_BYTES);
    expect(SYMMETRIC_FILE_HEADER_BYTES).toBe(114);
    expect(ASYMMETRIC_FILE_HEADER_BYTES).toBe(
      FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES + STREAM_HEADER_BYTES,
    );
    expect(ASYMMETRIC_FILE_HEADER_BYTES).toBe(1763);
  });

  test('identifies valid symmetric and asymmetric files', async () => {
    const client = createMockClient();

    const symRes = await sendCommand(client, {
      cmd: 'CHECK_FILE',
      prefix: symSingle.header.subarray(0, FILE_PREFIX_BYTES),
    });
    expect(symRes.reply).toBe('SYMMETRIC_FILE');

    const asymRes = await sendCommand(client, {
      cmd: 'CHECK_FILE',
      prefix: asymSingle.header.subarray(0, FILE_PREFIX_BYTES),
    });
    expect(asymRes.reply).toBe('ASYMMETRIC_FILE');
  });

  test('rejects unknown signatures, truncated prefixes, unsupported versions, and malformed extension slots', async () => {
    const client = createMockClient();

    expect(
      (await sendCommand(client, { cmd: 'CHECK_FILE', prefix: new Uint8Array(0) })).reply,
    ).toBe('INVALID_FILE');
    expect(
      (await sendCommand(client, { cmd: 'CHECK_FILE', prefix: encoder.encode('not-encrypted') }))
        .reply,
    ).toBe('INVALID_FILE');

    expect(
      (
        await sendCommand(client, {
          cmd: 'CHECK_FILE',
          prefix: encoder.encode(SIGNATURES.symmetric),
        })
      ).reply,
    ).toBe('UNSUPPORTED_FILE_VERSION');

    expect(
      (
        await sendCommand(client, {
          cmd: 'CHECK_FILE',
          prefix: symSingle.header.subarray(0, SIGNATURE_BYTES + 1),
        })
      ).reply,
    ).toBe('INVALID_FILE');
    expect(
      (
        await sendCommand(client, {
          cmd: 'CHECK_FILE',
          prefix: symSingle.header.subarray(0, FILE_PREFIX_BYTES - 1),
        })
      ).reply,
    ).toBe('INVALID_FILE');

    for (const badVersion of [0, 2, 255]) {
      const badSym = concatBytes([
        encoder.encode(SIGNATURES.symmetric),
        new Uint8Array([badVersion, 0]),
        new Uint8Array(FILE_EXTENSION_BYTES),
      ]);
      const badAsym = concatBytes([
        encoder.encode(SIGNATURES.asymmetric),
        new Uint8Array([badVersion, 0]),
        new Uint8Array(FILE_EXTENSION_BYTES),
      ]);

      expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: badSym })).reply).toBe(
        'UNSUPPORTED_FILE_VERSION',
      );
      expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: badAsym })).reply).toBe(
        'UNSUPPORTED_FILE_VERSION',
      );
    }

    for (const badDsByte of [2, 3, 128, 255]) {
      const badDsPrefix = symSingle.header.subarray(0, FILE_PREFIX_BYTES).slice();
      badDsPrefix[FILE_DS_INDEX] = badDsByte;
      expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: badDsPrefix })).reply).toBe(
        'INVALID_FILE',
      );
      expect(
        (
          await sendCommand(client, {
            cmd: 'PREPARE_FILE_NAME_DECRYPTION',
            filename: 'bad-ds.pslpts',
            prefix: badDsPrefix,
          })
        ).reply,
      ).toBe('INVALID_FILE');
    }

    const flippedSig = flipBit(symSingle.header.subarray(0, FILE_PREFIX_BYTES), 10);
    expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: flippedSig })).reply).toBe(
      'INVALID_FILE',
    );

    const dirtyPadding = symSingle.header.subarray(0, FILE_PREFIX_BYTES).slice();
    dirtyPadding[FILE_PREFIX_BYTES - 1] = 0x01;
    expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: dirtyPadding })).reply).toBe(
      'INVALID_FILE',
    );

    const badUtf8 = symSingle.header.subarray(0, FILE_PREFIX_BYTES).slice();
    badUtf8.fill(0, FILE_EXTENSION_START, FILE_PREFIX_BYTES);
    badUtf8[FILE_EXTENSION_START] = 0xff;
    badUtf8[FILE_EXTENSION_START + 1] = 0xfe;
    expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: badUtf8 })).reply).toBe(
      'INVALID_FILE',
    );

    for (const badExt of ['a/b', 'a\\b', '.exe', 'tar.gz', 'a b', 'ex\ne']) {
      const badSlot = symSingle.header.subarray(0, FILE_PREFIX_BYTES).slice();
      badSlot.fill(0, FILE_EXTENSION_START, FILE_PREFIX_BYTES);
      badSlot.set(encoder.encode(badExt), FILE_EXTENSION_START);
      expect((await sendCommand(client, { cmd: 'CHECK_FILE', prefix: badSlot })).reply).toBe(
        'INVALID_FILE',
      );
    }
  });

  test('stores extension in header, strips it on encrypted download, and restores it on decryption regardless of encrypted filename', async () => {
    const client = createMockClient();

    const cases: Array<{
      original: string;
      expectedEncrypted: string;
      expectedHeaderExt: string;
      decryptInputs: Array<{ input: string; expectedDecrypted: string }>;
    }> = [
      {
        original: 'photo.png',
        expectedEncrypted: 'photo.pslpts',
        expectedHeaderExt: 'png',
        decryptInputs: [
          { input: 'photo.pslpts', expectedDecrypted: 'photo.png' },
          { input: 'photo.PSLPTS', expectedDecrypted: 'photo.png' },
          { input: 'renamed-archive', expectedDecrypted: 'renamed-archive.png' },
          { input: 'moved.dat', expectedDecrypted: 'moved.dat.png' },
          { input: '.pslpts', expectedDecrypted: 'download.png' },
          { input: '', expectedDecrypted: 'download.png' },
        ],
      },
      {
        original: 'archive.tar.gz',
        expectedEncrypted: 'archive.tar.pslpts',
        expectedHeaderExt: 'gz',
        decryptInputs: [{ input: 'archive.tar.pslpts', expectedDecrypted: 'archive.tar.gz' }],
      },
      {
        original: 'README',
        expectedEncrypted: 'README.pslpts',
        expectedHeaderExt: '',
        decryptInputs: [
          { input: 'README.pslpts', expectedDecrypted: 'README' },
          { input: 'renamed', expectedDecrypted: 'renamed' },
          { input: '.pslpts', expectedDecrypted: 'download' },
        ],
      },
      {
        original: '.env',
        expectedEncrypted: '.env.pslpts',
        expectedHeaderExt: '',
        decryptInputs: [{ input: '.env.pslpts', expectedDecrypted: '.env' }],
      },
      {
        original: '.env.local',
        expectedEncrypted: '.env.pslpts',
        expectedHeaderExt: 'local',
        decryptInputs: [{ input: '.env.pslpts', expectedDecrypted: '.env.local' }],
      },
      {
        original: 'exact16.abcdefghijklmnop',
        expectedEncrypted: 'exact16.pslpts',
        expectedHeaderExt: 'abcdefghijklmnop',
        decryptInputs: [{ input: 'exact16.pslpts', expectedDecrypted: 'exact16.abcdefghijklmnop' }],
      },
      {
        original: 'notes.superlongextension123',
        expectedEncrypted: 'notes.superlongextension123.pslpts',
        expectedHeaderExt: '',
        decryptInputs: [
          {
            input: 'notes.superlongextension123.pslpts',
            expectedDecrypted: 'notes.superlongextension123',
          },
        ],
      },
      {
        original: 'nested.pslpts',
        expectedEncrypted: 'nested.pslpts',
        expectedHeaderExt: 'pslpts',
        decryptInputs: [{ input: 'nested.pslpts', expectedDecrypted: 'nested.pslpts' }],
      },
    ];

    for (const c of cases) {
      const enc = await encryptAsymmetricFlow(
        client,
        recipientKeys.publicKey,
        [SINGLE_PLAIN],
        c.original,
      );
      expect(enc.response.headers.get('Content-Disposition')).toBe(
        `attachment; filename="${c.expectedEncrypted}"`,
      );

      const expectedSlot = new Uint8Array(FILE_EXTENSION_BYTES);
      expectedSlot.set(encoder.encode(c.expectedHeaderExt), 0);
      expect(enc.header.subarray(FILE_EXTENSION_START, FILE_PREFIX_BYTES)).toEqual(expectedSlot);

      for (const { input, expectedDecrypted } of c.decryptInputs) {
        const dec = await decryptAsymmetricFlow(
          client,
          recipientKeys.secretKey,
          enc.header,
          enc.cipherChunks,
          input,
        );
        expect(dec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
        expect(dec.stream.ok).toBe(true);
        expect(dec.stream.data).toEqual(SINGLE_PLAIN);
        expect(dec.response.headers.get('Content-Disposition')).toBe(
          `attachment; filename="${expectedDecrypted}"`,
        );
      }
    }

    const utf8Enc = await encryptAsymmetricFlow(
      client,
      recipientKeys.publicKey,
      [SINGLE_PLAIN],
      'dokumentas.ąčę',
    );
    expect(utf8Enc.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="dokumentas.pslpts"',
    );
    const utf8Dec = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      utf8Enc.header,
      utf8Enc.cipherChunks,
      'dokumentas.pslpts',
    );
    expect(utf8Dec.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="dokumentas.___"; filename*=UTF-8\'\'dokumentas.%C4%85%C4%8D%C4%99',
    );

    const badPrefixReply = await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_DECRYPTION',
      filename: 'broken.pslpts',
      prefix: new Uint8Array(10),
    });
    expect(badPrefixReply.reply).toBe('INVALID_FILE');
    const fallbackFetch = dispatchFetch(FILE_URL);
    expect(fallbackFetch.response?.headers.get('Content-Disposition')).toBe(
      'attachment; filename="download"',
    );
    await fallbackFetch.response?.body?.cancel();

    const badVersionPrefix = symSingle.header.subarray(0, FILE_PREFIX_BYTES).slice();
    badVersionPrefix[SIGNATURE_BYTES] = 99;
    const badVersionReply = await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_DECRYPTION',
      filename: 'future.pslpts',
      prefix: badVersionPrefix,
    });
    expect(badVersionReply.reply).toBe('UNSUPPORTED_FILE_VERSION');
  }, 20_000);
});

describe('Symmetric encryption & decryption flow', () => {
  test('produces exact wire format header and non-deterministic ciphertexts', () => {
    expect(symSingle.replies).toEqual(['FILE_PREPARED_ENCRYPTION', 'ENCRYPTION_FINISHED']);
    expect(symMultiA.replies).toEqual([
      'FILE_PREPARED_ENCRYPTION',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_FINISHED',
    ]);

    expect(symSingle.header.byteLength).toBe(SYMMETRIC_FILE_HEADER_BYTES);
    expect(decoder.decode(symSingle.header.subarray(0, SIGNATURE_BYTES))).toBe(
      SIGNATURES.symmetric,
    );
    expect(symSingle.header[SIGNATURE_BYTES]).toBe(FILE_FORMAT_VERSION);
    const expectedExtSlot = new Uint8Array(FILE_EXTENSION_BYTES);
    expectedExtSlot.set(encoder.encode('txt'), 0);
    expect(symSingle.header.subarray(FILE_EXTENSION_START, FILE_PREFIX_BYTES)).toEqual(
      expectedExtSlot,
    );
    expect(symSingle.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="secret.pslpts"',
    );

    const saltA = symMultiA.header.subarray(FILE_PREFIX_BYTES, FILE_PREFIX_BYTES + SALTBYTES);
    const saltB = symMultiB.header.subarray(FILE_PREFIX_BYTES, FILE_PREFIX_BYTES + SALTBYTES);
    const streamHeaderA = symMultiA.header.subarray(
      SYMMETRIC_FILE_HEADER_BYTES - STREAM_HEADER_BYTES,
    );
    const streamHeaderB = symMultiB.header.subarray(
      SYMMETRIC_FILE_HEADER_BYTES - STREAM_HEADER_BYTES,
    );

    expect(saltA).not.toEqual(saltB);
    expect(streamHeaderA).not.toEqual(streamHeaderB);
    expect(symMultiA.cipherChunks[0]).not.toEqual(symMultiB.cipherChunks[0]);
  });

  test('roundtrips single-chunk and multi-chunk binary payloads losslessly', async () => {
    const client = createMockClient();

    const decSingle = await decryptSymmetricFlow(
      client,
      SYM_PASSWORD,
      symSingle.header,
      symSingle.cipherChunks,
      'plain-single.pslpts',
    );
    expect(decSingle.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
    expect(decSingle.stream.ok).toBe(true);
    expect(decSingle.stream.data).toEqual(SINGLE_PLAIN);
    expect(decSingle.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="plain-single.txt"',
    );

    const decMulti = await decryptSymmetricFlow(
      client,
      SYM_PASSWORD,
      symMultiA.header,
      symMultiA.cipherChunks,
      'plain-multi.pslpts',
    );
    expect(decMulti.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FINISHED',
    ]);
    expect(decMulti.stream.ok).toBe(true);
    expect(decMulti.stream.data).toEqual(concatBytes(MULTI_PLAIN));
    expect(decMulti.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="plain-multi.txt"',
    );
  });

  test('supports empty (0-byte) files, ArrayBuffer inputs, and subarray views with non-zero byteOffset', async () => {
    const client = createMockClient();

    const emptyEnc = await encryptSymmetricFlow(client, 'empty-pass', [new Uint8Array(0)]);
    expect(emptyEnc.cipherChunks[0].byteLength).toBe(STREAM_ABYTES);

    const testEmpty = await sendCommand(client, {
      cmd: 'TEST_SYMMETRIC_DECRYPTION',
      password: 'empty-pass',
      fileHeader: emptyEnc.header,
      chunk: emptyEnc.cipherChunks[0],
      last: true,
    });
    expect(testEmpty.reply).toBe('DECRYPTION_TEST_PASSED');

    const decEmpty = await decryptSymmetricFlow(
      client,
      'empty-pass',
      emptyEnc.header,
      emptyEnc.cipherChunks,
    );
    expect(decEmpty.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
    expect(decEmpty.stream.ok).toBe(true);
    expect(decEmpty.stream.data.byteLength).toBe(0);

    const padded = new Uint8Array(symSingle.bytes.byteLength + 16);
    padded.fill(0xaa);
    padded.set(symSingle.bytes, 8);
    const headerView = padded.subarray(8, 8 + SYMMETRIC_FILE_HEADER_BYTES);
    const chunkArrayBuffer = symSingle.cipherChunks[0].slice().buffer;

    const testView = await sendCommand(client, {
      cmd: 'TEST_SYMMETRIC_DECRYPTION',
      password: SYM_PASSWORD,
      fileHeader: headerView,
      chunk: chunkArrayBuffer,
      last: true,
    });
    expect(testView.reply).toBe('DECRYPTION_TEST_PASSED');
  }, 15_000);

  test('TEST_SYMMETRIC_DECRYPTION validates password and file header without opening download stream', async () => {
    const client = createMockClient();

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: symSingle.header,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('DECRYPTION_TEST_PASSED');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: `${SYM_PASSWORD} `,
          fileHeader: symSingle.header,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD.toUpperCase(),
          fileHeader: symSingle.header,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');
  });
});

describe('Asymmetric (ML-KEM-1024 + P-384) encryption & decryption flow', () => {
  test('produces exact wire format header and unique KEM encapsulations', () => {
    expect(asymSingle.replies).toEqual(['FILE_PREPARED_ENCRYPTION', 'ENCRYPTION_FINISHED']);
    expect(asymMultiA.replies).toEqual([
      'FILE_PREPARED_ENCRYPTION',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_FINISHED',
    ]);

    expect(asymSingle.header.byteLength).toBe(ASYMMETRIC_FILE_HEADER_BYTES);
    expect(decoder.decode(asymSingle.header.subarray(0, SIGNATURE_BYTES))).toBe(
      SIGNATURES.asymmetric,
    );
    expect(asymSingle.header[SIGNATURE_BYTES]).toBe(FILE_FORMAT_VERSION);
    const expectedExtSlot = new Uint8Array(FILE_EXTENSION_BYTES);
    expectedExtSlot.set(encoder.encode('bin'), 0);
    expect(asymSingle.header.subarray(FILE_EXTENSION_START, FILE_PREFIX_BYTES)).toEqual(
      expectedExtSlot,
    );

    const kemA = asymMultiA.header.subarray(
      FILE_PREFIX_BYTES,
      FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES,
    );
    const kemB = asymMultiB.header.subarray(
      FILE_PREFIX_BYTES,
      FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES,
    );
    expect(kemA.byteLength).toBe(KEM_CIPHERTEXT_BYTES);
    expect(kemA).not.toEqual(kemB);
    expect(asymMultiA.cipherChunks[0]).not.toEqual(asymMultiB.cipherChunks[0]);
  });

  test('roundtrips single-chunk and multi-chunk payloads and accepts whitespace-padded keys', async () => {
    const client = createMockClient();

    const paddedPubEnc = await encryptAsymmetricFlow(
      client,
      `  ${recipientKeys.publicKey}\n`,
      [SINGLE_PLAIN],
      'padded-pub.txt',
    );
    expect(paddedPubEnc.replies).toEqual(['FILE_PREPARED_ENCRYPTION', 'ENCRYPTION_FINISHED']);

    const decSingle = await decryptAsymmetricFlow(
      client,
      `  ${recipientKeys.secretKey}\n`,
      paddedPubEnc.header,
      paddedPubEnc.cipherChunks,
      'asym-plain.pslpts',
    );
    expect(decSingle.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
    expect(decSingle.stream.ok).toBe(true);
    expect(decSingle.stream.data).toEqual(SINGLE_PLAIN);
    expect(decSingle.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="asym-plain.txt"',
    );

    const decMulti = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      asymMultiA.cipherChunks,
      'asym-multi.pslpts',
    );
    expect(decMulti.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FINISHED',
    ]);
    expect(decMulti.stream.ok).toBe(true);
    expect(decMulti.stream.data).toEqual(concatBytes(MULTI_PLAIN));
    expect(decMulti.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="asym-multi.bin"',
    );
  });

  test('roundtrips asymmetric encryption and decryption with RFC 7468 PEM keys and rejects mislabeled PEMs', async () => {
    const client = createMockClient();
    const publicPem = formatKeyToPem(recipientKeys.publicKey, 'public');
    const privatePem = formatKeyToPem(recipientKeys.secretKey, 'private');

    const enc = await encryptAsymmetricFlow(client, publicPem, [SINGLE_PLAIN], 'pem-roundtrip.txt');
    expect(enc.replies).toEqual(['FILE_PREPARED_ENCRYPTION', 'ENCRYPTION_FINISHED']);

    const testPass = await sendCommand(client, {
      cmd: 'TEST_ASYMMETRIC_DECRYPTION',
      secretKey: privatePem,
      fileHeader: enc.header,
      chunk: enc.cipherChunks[0],
      last: true,
    });
    expect(testPass.reply).toBe('DECRYPTION_TEST_PASSED');

    const dec = await decryptAsymmetricFlow(
      client,
      privatePem,
      enc.header,
      enc.cipherChunks,
      'pem-roundtrip.pslpts',
    );
    expect(dec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
    expect(dec.stream.ok).toBe(true);
    expect(dec.stream.data).toEqual(SINGLE_PLAIN);

    const mislabeledPub = await sendCommand(client, {
      cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
      remotePublicKey: formatKeyToPem(recipientKeys.publicKey, 'private'),
      chunk: SINGLE_PLAIN,
      last: true,
    });
    expect(mislabeledPub.reply).toBe('INVALID_REMOTE_PUBLIC_KEY');

    const mislabeledSec = await sendCommand(client, {
      cmd: 'TEST_ASYMMETRIC_DECRYPTION',
      secretKey: formatKeyToPem(recipientKeys.secretKey, 'public'),
      fileHeader: enc.header,
      chunk: enc.cipherChunks[0],
      last: true,
    });
    expect(mislabeledSec.reply).toBe('INVALID_SECRET_KEY');
  });

  test('rejects invalid remote public keys, key confusion, off-by-one lengths, and invalid/wrong secret keys', async () => {
    const client = createMockClient();
    const pubLen = ml_kem1024_p384.lengths.publicKey!;
    const secLen = ml_kem1024_p384.lengths.secretKey!;

    const badPublicKeys = [
      '',
      '!!!not-base64!!!',
      new Uint8Array(32).toBase64(),
      new Uint8Array(pubLen - 1).toBase64(),
      new Uint8Array(pubLen + 1).toBase64(),
      recipientKeys.secretKey,
    ];

    for (const badPub of badPublicKeys) {
      const res = await sendCommand(client, {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: badPub,
        chunk: SINGLE_PLAIN,
        last: true,
      });
      expect(res.reply).toBe('INVALID_REMOTE_PUBLIC_KEY');
    }

    const badSecretKeys = [
      '',
      '!!!not-base64!!!',
      new Uint8Array(16).toBase64(),
      new Uint8Array(secLen - 1).toBase64(),
      new Uint8Array(secLen + 1).toBase64(),
      recipientKeys.publicKey,
    ];

    for (const badSec of badSecretKeys) {
      const res = await sendCommand(client, {
        cmd: 'TEST_ASYMMETRIC_DECRYPTION',
        secretKey: badSec,
        fileHeader: asymSingle.header,
        chunk: asymSingle.cipherChunks[0],
        last: true,
      });
      expect(res.reply).toBe('INVALID_SECRET_KEY');
    }

    for (const fillByte of [0x00, 0xff]) {
      const corruptedSec = new Uint8Array(secLen).fill(fillByte).toBase64();
      const res = await sendCommand(client, {
        cmd: 'TEST_ASYMMETRIC_DECRYPTION',
        secretKey: corruptedSec,
        fileHeader: asymSingle.header,
        chunk: asymSingle.cipherChunks[0],
        last: true,
      });
      expect(['INVALID_FILE', 'WRONG_SECRET_KEY']).toContain(res.reply);
    }

    const wrongKey = await sendCommand(client, {
      cmd: 'TEST_ASYMMETRIC_DECRYPTION',
      secretKey: otherKeys.secretKey,
      fileHeader: asymSingle.header,
      chunk: asymSingle.cipherChunks[0],
      last: true,
    });
    expect(wrongKey.reply).toBe('WRONG_SECRET_KEY');

    const rightKey = await sendCommand(client, {
      cmd: 'TEST_ASYMMETRIC_DECRYPTION',
      secretKey: recipientKeys.secretKey,
      fileHeader: asymSingle.header,
      chunk: asymSingle.cipherChunks[0],
      last: true,
    });
    expect(rightKey.reply).toBe('DECRYPTION_TEST_PASSED');
  }, 15_000);

  test('rejects valid-length invalid P-384 curve points without uncaught errors', async () => {
    const client = createMockClient();
    const publicKeyLength = ml_kem1024_p384.lengths.publicKey;
    if (publicKeyLength === undefined) {
      throw new Error('Expected ml_kem1024_p384.lengths.publicKey to be defined');
    }

    const invalidCurveKeyB64 = new Uint8Array(publicKeyLength).toBase64();
    const { waitUntilPromises } = dispatchMessage(
      {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: invalidCurveKeyB64,
        chunk: SINGLE_PLAIN,
        last: true,
      },
      client,
    );

    let uncaughtError: unknown;
    try {
      await Promise.all(waitUntilPromises);
    } catch (error) {
      uncaughtError = error;
    }

    expect(uncaughtError).toBeUndefined();
    expect(client.replies).toEqual(['INVALID_REMOTE_PUBLIC_KEY']);
  });
});

describe('Cryptographic security & attack resistance', () => {
  test('wire format independently decrypts with standard Argon2id / ML-KEM-1024-P384 -> HKDF-SHA384 -> XChaCha20-Poly1305', async () => {
    expect(STREAM_HEADER_BYTES).toBe(HEADER_BYTES);
    expect(STREAM_ABYTES).toBe(ABYTES);

    const hkdfInfo = encoder.encode('paslaptis-hpq-file-key');
    const initDomain = encoder.encode('paslaptis-secretstream-init-v1\0');
    const streamInitInfo = new Uint8Array(initDomain.byteLength + 8 + SIGNATURE.byteLength);
    streamInitInfo.set(initDomain, 0);
    new DataView(streamInitInfo.buffer).setBigUint64(
      initDomain.byteLength,
      DEFAULT_REKEY_INTERVAL,
      false,
    );
    streamInitInfo.set(SIGNATURE, initDomain.byteLength + 8);
    const symPrefix = symMultiA.header.subarray(0, FILE_PREFIX_BYTES);
    const symChunk0Aad = new Uint8Array(SIGNATURE.byteLength + 16 + FILE_PREFIX_BYTES);
    symChunk0Aad.set(SIGNATURE, 0);
    symChunk0Aad.set(symPrefix, SIGNATURE.byteLength + 16);

    const salt = symMultiA.header.subarray(FILE_PREFIX_BYTES, FILE_PREFIX_BYTES + SALTBYTES);
    const symStreamHeader = symMultiA.header.subarray(
      SYMMETRIC_FILE_HEADER_BYTES - STREAM_HEADER_BYTES,
    );
    expect(symStreamHeader.byteLength).toBe(HEADER_BYTES);

    const passwordKey = await argon2idAsync(SYM_PASSWORD, salt, {
      m: 65536,
      t: 3,
      p: 1,
      dkLen: 32,
    });
    const symFileKey = hkdf(sha384, passwordKey, undefined, hkdfInfo, 32);

    const rawSymState = ssInitPull(symStreamHeader, passwordKey);
    expect(ssPull(rawSymState, symMultiA.cipherChunks[0], symPrefix)).toBeNull();
    ssDestroy(rawSymState);

    const symDerived = hkdf(
      sha384,
      symFileKey,
      symStreamHeader,
      streamInitInfo,
      KEY_BYTES + HEADER_BYTES,
    );
    const symChunk0Nonce = new Uint8Array(24);
    symChunk0Nonce.set(symDerived.subarray(KEY_BYTES), 0);
    const symChunk0Plain = xchacha20poly1305(
      symDerived.subarray(0, KEY_BYTES),
      symChunk0Nonce,
      symChunk0Aad,
    ).decrypt(symMultiA.cipherChunks[0]);
    expect(symChunk0Plain[0]).toBe(TAG_MESSAGE);
    expect(symChunk0Plain.subarray(1)).toEqual(MULTI_PLAIN[0]);

    const symState = ssInitPull(symStreamHeader, symFileKey);
    const symOut: Uint8Array[] = [];
    for (let i = 0; i < symMultiA.cipherChunks.length; i++) {
      const pulled = ssPull(symState, symMultiA.cipherChunks[i], symPrefix);
      expect(pulled).not.toBeNull();
      if (!pulled) throw new Error('Expected valid symmetric chunk');
      const expectedTag = i === symMultiA.cipherChunks.length - 1 ? TAG_FINAL : TAG_MESSAGE;
      expect(pulled.tag).toBe(expectedTag);
      symOut.push(pulled.message);
    }
    expect(concatBytes(symOut)).toEqual(concatBytes(MULTI_PLAIN));

    const asymPrefix = asymMultiA.header.subarray(0, FILE_PREFIX_BYTES);
    const asymChunk0Aad = new Uint8Array(SIGNATURE.byteLength + 16 + FILE_PREFIX_BYTES);
    asymChunk0Aad.set(SIGNATURE, 0);
    asymChunk0Aad.set(asymPrefix, SIGNATURE.byteLength + 16);

    const kemCt = asymMultiA.header.subarray(
      FILE_PREFIX_BYTES,
      FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES,
    );
    const asymStreamHeader = asymMultiA.header.subarray(
      ASYMMETRIC_FILE_HEADER_BYTES - STREAM_HEADER_BYTES,
    );
    expect(asymStreamHeader.byteLength).toBe(HEADER_BYTES);

    const secretKeyBytes = Uint8Array.fromBase64(recipientKeys.secretKey);
    const sharedSecret = ml_kem1024_p384.decapsulate(kemCt, secretKeyBytes);
    const asymFileKey = hkdf(sha384, sharedSecret, undefined, hkdfInfo, 32);

    const rawAsymState = ssInitPull(asymStreamHeader, sharedSecret.subarray(0, 32));
    expect(ssPull(rawAsymState, asymMultiA.cipherChunks[0], asymPrefix)).toBeNull();
    ssDestroy(rawAsymState);

    const asymDerived = hkdf(
      sha384,
      asymFileKey,
      asymStreamHeader,
      streamInitInfo,
      KEY_BYTES + HEADER_BYTES,
    );
    const asymChunk0Nonce = new Uint8Array(24);
    asymChunk0Nonce.set(asymDerived.subarray(KEY_BYTES), 0);
    const asymChunk0Plain = xchacha20poly1305(
      asymDerived.subarray(0, KEY_BYTES),
      asymChunk0Nonce,
      asymChunk0Aad,
    ).decrypt(asymMultiA.cipherChunks[0]);
    expect(asymChunk0Plain[0]).toBe(TAG_MESSAGE);
    expect(asymChunk0Plain.subarray(1)).toEqual(MULTI_PLAIN[0]);

    const asymState = ssInitPull(asymStreamHeader, asymFileKey);
    const asymOut: Uint8Array[] = [];
    for (let i = 0; i < asymMultiA.cipherChunks.length; i++) {
      const pulled = ssPull(asymState, asymMultiA.cipherChunks[i], asymPrefix);
      expect(pulled).not.toBeNull();
      if (!pulled) throw new Error('Expected valid asymmetric chunk');
      const expectedTag = i === asymMultiA.cipherChunks.length - 1 ? TAG_FINAL : TAG_MESSAGE;
      expect(pulled.tag).toBe(expectedTag);
      asymOut.push(pulled.message);
    }
    expect(concatBytes(asymOut)).toEqual(concatBytes(MULTI_PLAIN));
  });

  test('ensures plaintext confidentiality and per-chunk nonce ratcheting for identical blocks', async () => {
    const client = createMockClient();
    const zeroBlock = new Uint8Array(1024);
    const repeatedPattern = encoder.encode('CONFIDENTIAL-MARKER-'.repeat(32));

    const enc = await encryptAsymmetricFlow(client, recipientKeys.publicKey, [
      zeroBlock,
      zeroBlock,
      repeatedPattern,
    ]);

    expect(enc.cipherChunks[0]).not.toEqual(enc.cipherChunks[1]);

    expect(enc.cipherChunks[0].some((b) => b !== 0)).toBe(true);
    expect(enc.cipherChunks[0].subarray(0, 32)).not.toEqual(enc.cipherChunks[0].subarray(32, 64));

    const markerBytes = encoder.encode('CONFIDENTIAL-MARKER-');
    const cipherText = enc.cipherChunks[2];
    let foundMarker = false;
    for (let i = 0; i <= cipherText.byteLength - markerBytes.byteLength; i++) {
      let match = true;
      for (let j = 0; j < markerBytes.byteLength; j++) {
        if (cipherText[i + j] !== markerBytes[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        foundMarker = true;
        break;
      }
    }
    expect(foundMarker).toBe(false);
  });

  test('enforces hybrid KEM security: replacing either ML-KEM-1024 or P-384 ciphertext component breaks decryption', async () => {
    const client = createMockClient();
    const kemStart = FILE_PREFIX_BYTES;
    const p384Start = kemStart + ML_KEM_1024_CT_BYTES;
    const kemEnd = kemStart + KEM_CIPHERTEXT_BYTES;

    const swappedMlKemHeader = asymMultiA.header.slice();
    swappedMlKemHeader.set(asymMultiB.header.subarray(kemStart, p384Start), kemStart);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: swappedMlKemHeader,
          chunk: asymMultiA.cipherChunks[0],
          last: false,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    const swappedP384Header = asymMultiA.header.slice();
    swappedP384Header.set(asymMultiB.header.subarray(p384Start, kemEnd), p384Start);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: swappedP384Header,
          chunk: asymMultiA.cipherChunks[0],
          last: false,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');
  });

  test('rejects ciphertext bit-flips (tag byte, body, Poly1305 MAC) in single-chunk and multi-chunk streams', async () => {
    const client = createMockClient();

    for (const pos of [
      0,
      Math.floor(symSingle.cipherChunks[0].byteLength / 2),
      symSingle.cipherChunks[0].byteLength - 1,
    ]) {
      const tampered = flipBit(symSingle.cipherChunks[0], pos);
      expect(
        (
          await sendCommand(client, {
            cmd: 'TEST_SYMMETRIC_DECRYPTION',
            password: SYM_PASSWORD,
            fileHeader: symSingle.header,
            chunk: tampered,
            last: true,
          })
        ).reply,
      ).toBe('WRONG_PASSWORD');
    }

    const decTamperedSingle = await decryptSymmetricFlow(client, SYM_PASSWORD, symSingle.header, [
      flipBit(symSingle.cipherChunks[0], symSingle.cipherChunks[0].byteLength - 1),
    ]);
    expect(decTamperedSingle.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(decTamperedSingle.stream.ok).toBe(false);
    expect(decTamperedSingle.stream.data.byteLength).toBe(0);

    for (const pos of [
      0,
      Math.floor(asymSingle.cipherChunks[0].byteLength / 2),
      asymSingle.cipherChunks[0].byteLength - 1,
    ]) {
      const tampered = flipBit(asymSingle.cipherChunks[0], pos);
      expect(
        (
          await sendCommand(client, {
            cmd: 'TEST_ASYMMETRIC_DECRYPTION',
            secretKey: recipientKeys.secretKey,
            fileHeader: asymSingle.header,
            chunk: tampered,
            last: true,
          })
        ).reply,
      ).toBe('WRONG_SECRET_KEY');
    }

    const tamperedMidAsym = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      [
        asymMultiA.cipherChunks[0],
        flipBit(asymMultiA.cipherChunks[1], 10),
        asymMultiA.cipherChunks[2],
      ],
    );
    expect(tamperedMidAsym.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(tamperedMidAsym.stream.ok).toBe(false);

    const tamperedFinalSym = await decryptSymmetricFlow(client, SYM_PASSWORD, symMultiA.header, [
      symMultiA.cipherChunks[0],
      symMultiA.cipherChunks[1],
      flipBit(symMultiA.cipherChunks[2], symMultiA.cipherChunks[2].byteLength - 1),
    ]);
    expect(tamperedFinalSym.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(tamperedFinalSym.stream.ok).toBe(false);
  }, 15_000);

  test('rejects header tampering (signature, version, extension AAD, salt, KEM ciphertext, P-384 point, stream nonce, length, cross-mode)', async () => {
    const client = createMockClient();

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: flipBit(symSingle.header, 5),
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    const badVersionSymHeader = symSingle.header.slice();
    badVersionSymHeader[SIGNATURE_BYTES] = 2;
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: badVersionSymHeader,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: flipBit(asymSingle.header, 0),
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: new Uint8Array(0),
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    const tamperedSymExt = symSingle.header.slice();
    tamperedSymExt.fill(0, FILE_EXTENSION_START, FILE_PREFIX_BYTES);
    tamperedSymExt.set(encoder.encode('exe'), FILE_EXTENSION_START);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: tamperedSymExt,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');

    const decTamperedSymExt = await decryptSymmetricFlow(
      client,
      SYM_PASSWORD,
      tamperedSymExt,
      symSingle.cipherChunks,
    );
    expect(decTamperedSymExt.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(decTamperedSymExt.stream.ok).toBe(false);
    expect(decTamperedSymExt.stream.data.byteLength).toBe(0);

    const tamperedAsymExt = asymSingle.header.slice();
    tamperedAsymExt.fill(0, FILE_EXTENSION_START, FILE_PREFIX_BYTES);
    tamperedAsymExt.set(encoder.encode('exe'), FILE_EXTENSION_START);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: tamperedAsymExt,
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    const decTamperedAsymExt = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      tamperedAsymExt,
      asymSingle.cipherChunks,
    );
    expect(decTamperedAsymExt.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(decTamperedAsymExt.stream.ok).toBe(false);
    expect(decTamperedAsymExt.stream.data.byteLength).toBe(0);

    const dirtySymExtPadding = symSingle.header.slice();
    dirtySymExtPadding[FILE_PREFIX_BYTES - 1] = 0x01;
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: dirtySymExtPadding,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    const badSaltHeader = flipBit(symSingle.header, FILE_PREFIX_BYTES);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: badSaltHeader,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');

    const badSymNonce = flipBit(symSingle.header, SYMMETRIC_FILE_HEADER_BYTES - 1);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: badSymNonce,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');

    const badMlKemHeader = flipBit(asymSingle.header, FILE_PREFIX_BYTES + 10);
    const mlKemReply = (
      await sendCommand(client, {
        cmd: 'TEST_ASYMMETRIC_DECRYPTION',
        secretKey: recipientKeys.secretKey,
        fileHeader: badMlKemHeader,
        chunk: asymSingle.cipherChunks[0],
        last: true,
      })
    ).reply;
    expect(['WRONG_SECRET_KEY', 'INVALID_FILE']).toContain(mlKemReply);

    const badP384Header = asymSingle.header.slice();
    badP384Header.fill(
      0xff,
      FILE_PREFIX_BYTES + ML_KEM_1024_CT_BYTES,
      FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES,
    );
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: badP384Header,
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    const badAsymNonce = flipBit(asymSingle.header, ASYMMETRIC_FILE_HEADER_BYTES - 1);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: badAsymNonce,
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymSingle.header.subarray(0, ASYMMETRIC_FILE_HEADER_BYTES - 1),
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: concatBytes([symSingle.header, new Uint8Array([0])]),
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: symSingle.header,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: asymSingle.header,
          chunk: asymSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_FILE');
  }, 15_000);

  test('fails closed with zero plaintext leaked on INIT_*_DECRYPTION key or header errors', async () => {
    const client = createMockClient();

    const emptyPassDec = await decryptSymmetricFlow(
      client,
      '',
      symSingle.header,
      symSingle.cipherChunks,
    );
    expect(emptyPassDec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'INVALID_PASSWORD']);
    expect(emptyPassDec.stream.ok).toBe(false);
    expect(emptyPassDec.stream.data.byteLength).toBe(0);

    const wrongPassDec = await decryptSymmetricFlow(
      client,
      'definitely-wrong-password',
      symSingle.header,
      symSingle.cipherChunks,
    );
    expect(wrongPassDec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(wrongPassDec.stream.ok).toBe(false);
    expect(wrongPassDec.stream.data.byteLength).toBe(0);

    const badHeaderSym = await decryptSymmetricFlow(
      client,
      SYM_PASSWORD,
      asymSingle.header,
      symSingle.cipherChunks,
    );
    expect(badHeaderSym.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'INVALID_FILE']);
    expect(badHeaderSym.stream.ok).toBe(false);
    expect(badHeaderSym.stream.data.byteLength).toBe(0);

    const invalidSecDec = await decryptAsymmetricFlow(
      client,
      'not-a-valid-key',
      asymSingle.header,
      asymSingle.cipherChunks,
    );
    expect(invalidSecDec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'INVALID_SECRET_KEY']);
    expect(invalidSecDec.stream.ok).toBe(false);
    expect(invalidSecDec.stream.data.byteLength).toBe(0);

    const wrongSecDec = await decryptAsymmetricFlow(
      client,
      otherKeys.secretKey,
      asymSingle.header,
      asymSingle.cipherChunks,
    );
    expect(wrongSecDec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(wrongSecDec.stream.ok).toBe(false);
    expect(wrongSecDec.stream.data.byteLength).toBe(0);

    const badP384Header = asymSingle.header.slice();
    badP384Header.fill(
      0xff,
      FILE_PREFIX_BYTES + ML_KEM_1024_CT_BYTES,
      FILE_PREFIX_BYTES + KEM_CIPHERTEXT_BYTES,
    );
    const badP384Dec = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      badP384Header,
      asymSingle.cipherChunks,
    );
    expect(badP384Dec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'INVALID_FILE']);
    expect(badP384Dec.stream.ok).toBe(false);
    expect(badP384Dec.stream.data.byteLength).toBe(0);
  }, 15_000);

  test('prevents chunk reordering, replay, truncation, extension, boundary shifts, and cross-file splicing attacks', async () => {
    const client = createMockClient();

    const reordered = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      [asymMultiA.cipherChunks[0], asymMultiA.cipherChunks[2], asymMultiA.cipherChunks[1]],
    );
    expect(reordered.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(reordered.stream.ok).toBe(false);

    const replayed = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      [asymMultiA.cipherChunks[0], asymMultiA.cipherChunks[0], asymMultiA.cipherChunks[2]],
    );
    expect(replayed.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(replayed.stream.ok).toBe(false);

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymMultiA.header,
          chunk: asymMultiA.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    const truncatedFirstInit = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      [asymMultiA.cipherChunks[0]],
    );
    expect(truncatedFirstInit.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(truncatedFirstInit.stream.ok).toBe(false);
    expect(truncatedFirstInit.stream.data.byteLength).toBe(0);

    const truncatedMidStream = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      [asymMultiA.cipherChunks[0], asymMultiA.cipherChunks[1]],
    );
    expect(truncatedMidStream.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(truncatedMidStream.stream.ok).toBe(false);

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymSingle.header,
          chunk: asymSingle.cipherChunks[0],
          last: false,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_DECRYPTION',
      filename: 'ext.pslpts',
      prefix: asymMultiA.header.subarray(0, FILE_PREFIX_BYTES),
    });
    const extFetch = dispatchFetch(FILE_URL);
    const extStreamPromise = consumeStream(extFetch.response!);
    expect(
      (
        await sendCommand(client, {
          cmd: 'INIT_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymMultiA.header,
          chunk: asymMultiA.cipherChunks[0],
          last: false,
        })
      ).reply,
    ).toBe('DECRYPTION_CONTINUE');
    expect(
      (
        await sendCommand(client, {
          cmd: 'PROCEED_DECRYPTION',
          chunk: asymMultiA.cipherChunks[1],
          last: false,
        })
      ).reply,
    ).toBe('DECRYPTION_CONTINUE');
    expect(
      (
        await sendCommand(client, {
          cmd: 'PROCEED_DECRYPTION',
          chunk: asymMultiA.cipherChunks[2],
          last: false,
        })
      ).reply,
    ).toBe('DECRYPTION_FAILED');
    expect((await extStreamPromise).ok).toBe(false);

    const shiftedChunk0 = concatBytes([
      asymMultiA.cipherChunks[0],
      asymMultiA.cipherChunks[1].subarray(0, 1),
    ]);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymMultiA.header,
          chunk: shiftedChunk0,
          last: false,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymSingle.header,
          chunk: asymSingle.cipherChunks[0].subarray(0, asymSingle.cipherChunks[0].byteLength - 1),
          last: true,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    const splicedAsym = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymMultiA.header,
      [asymMultiA.cipherChunks[0], asymMultiB.cipherChunks[1], asymMultiA.cipherChunks[2]],
    );
    expect(splicedAsym.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(splicedAsym.stream.ok).toBe(false);

    const splicedSym = await decryptSymmetricFlow(client, SYM_PASSWORD, symMultiA.header, [
      symMultiA.cipherChunks[0],
      symMultiB.cipherChunks[1],
      symMultiA.cipherChunks[2],
    ]);
    expect(splicedSym.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FAILED',
    ]);
    expect(splicedSym.stream.ok).toBe(false);
  }, 15_000);

  test('handles truncated chunks (< ABYTES) and password edge cases (null bytes, >72B length, Unicode NFC vs NFD, empty)', async () => {
    const client = createMockClient();

    for (const len of [0, 5, STREAM_ABYTES - 1]) {
      expect(
        (
          await sendCommand(client, {
            cmd: 'TEST_ASYMMETRIC_DECRYPTION',
            secretKey: recipientKeys.secretKey,
            fileHeader: asymSingle.header,
            chunk: new Uint8Array(len),
            last: true,
          })
        ).reply,
      ).toBe('WRONG_SECRET_KEY');
    }

    const nullPassEnc = await encryptSymmetricFlow(client, 'pass\0suffix', [SINGLE_PLAIN]);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: 'pass',
          fileHeader: nullPassEnc.header,
          chunk: nullPassEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: 'pass\0suffix',
          fileHeader: nullPassEnc.header,
          chunk: nullPassEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('DECRYPTION_TEST_PASSED');

    const longPrefix = 'A'.repeat(100);
    const longPassEnc = await encryptSymmetricFlow(client, `${longPrefix}1`, [SINGLE_PLAIN]);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: `${longPrefix}2`,
          fileHeader: longPassEnc.header,
          chunk: longPassEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: `${longPrefix}1`,
          fileHeader: longPassEnc.header,
          chunk: longPassEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('DECRYPTION_TEST_PASSED');

    const nfcPass = 'slapta\u017eodis-\u00e9-\u{1F510}';
    const nfdPass = 'slapta\u017eodis-e\u0301-\u{1F510}';
    const unicodeEnc = await encryptSymmetricFlow(client, nfcPass, [SINGLE_PLAIN]);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: nfdPass,
          fileHeader: unicodeEnc.header,
          chunk: unicodeEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: nfcPass,
          fileHeader: unicodeEnc.header,
          chunk: unicodeEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('DECRYPTION_TEST_PASSED');

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'empty-pass.enc',
    });
    const emptyPassFetch = dispatchFetch(FILE_URL);
    const emptyPassStream = consumeStream(emptyPassFetch.response!);
    expect(
      (
        await sendCommand(client, {
          cmd: 'INIT_SYMMETRIC_ENCRYPTION',
          password: '',
          chunk: SINGLE_PLAIN,
          last: true,
        })
      ).reply,
    ).toBe('INVALID_PASSWORD');
    const emptyEncResult = await emptyPassStream;
    expect(emptyEncResult.ok).toBe(false);
    expect(emptyEncResult.data.byteLength).toBe(0);

    expect(
      (
        await sendCommand(client, {
          cmd: 'INIT_SYMMETRIC_ENCRYPTION',
          password: undefined as unknown as string,
          chunk: SINGLE_PLAIN,
          last: true,
        })
      ).reply,
    ).toBe('INVALID_PASSWORD');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: '',
          fileHeader: symSingle.header,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_PASSWORD');

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: undefined as unknown as string,
          fileHeader: symSingle.header,
          chunk: symSingle.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('INVALID_PASSWORD');

    const spacePassEnc = await encryptSymmetricFlow(client, ' ', [SINGLE_PLAIN]);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: '  ',
          fileHeader: spacePassEnc.header,
          chunk: spacePassEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_PASSWORD');
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: ' ',
          fileHeader: spacePassEnc.header,
          chunk: spacePassEnc.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('DECRYPTION_TEST_PASSED');
  }, 20_000);

  test('clears session stream state on completion and failure so stale key state cannot be reused', async () => {
    const client = createMockClient();

    const failed = await decryptAsymmetricFlow(client, otherKeys.secretKey, asymSingle.header, [
      asymSingle.cipherChunks[0],
    ]);
    expect(failed.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(() =>
      dispatchMessage(
        { cmd: 'PROCEED_DECRYPTION', chunk: asymSingle.cipherChunks[0], last: true },
        client,
      ),
    ).toThrow('Secret stream is not initialized');

    await encryptAsymmetricFlow(client, recipientKeys.publicKey, [SINGLE_PLAIN]);
    expect(() =>
      dispatchMessage({ cmd: 'PROCEED_ENCRYPTION', chunk: SINGLE_PLAIN, last: true }, client),
    ).toThrow('Secret stream is not initialized');

    const cleanDec = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      asymSingle.header,
      asymSingle.cipherChunks,
    );
    expect(cleanDec.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
    expect(cleanDec.stream.ok).toBe(true);
    expect(cleanDec.stream.data).toEqual(SINGLE_PLAIN);
  }, 15_000);

  test('enforces stream direction: rejects PROCEED_DECRYPTION during encryption and PROCEED_ENCRYPTION during decryption', async () => {
    const client = createMockClient();

    await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'dir-enc.enc' });
    const encFetch = dispatchFetch(FILE_URL);
    const encStream = consumeStream(encFetch.response!);
    expect(
      (
        await sendCommand(client, {
          cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
          remotePublicKey: recipientKeys.publicKey,
          chunk: MULTI_PLAIN[0],
          last: false,
        })
      ).reply,
    ).toBe('ENCRYPTION_CONTINUE');

    expect(() =>
      dispatchMessage(
        { cmd: 'PROCEED_DECRYPTION', chunk: asymMultiA.cipherChunks[1], last: false },
        client,
      ),
    ).toThrow('Incorrect stream state');

    expect(
      (await sendCommand(client, { cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: true }))
        .reply,
    ).toBe('ENCRYPTION_FINISHED');
    expect((await encStream).ok).toBe(true);

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_DECRYPTION',
      filename: 'dir-dec.pslpts',
      prefix: asymMultiA.header.subarray(0, FILE_PREFIX_BYTES),
    });
    const decFetch = dispatchFetch(FILE_URL);
    const decStream = consumeStream(decFetch.response!);
    expect(
      (
        await sendCommand(client, {
          cmd: 'INIT_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: asymMultiA.header,
          chunk: asymMultiA.cipherChunks[0],
          last: false,
        })
      ).reply,
    ).toBe('DECRYPTION_CONTINUE');

    expect(() =>
      dispatchMessage({ cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: false }, client),
    ).toThrow('Incorrect stream state');

    expect(
      (
        await sendCommand(client, {
          cmd: 'PROCEED_DECRYPTION',
          chunk: asymMultiA.cipherChunks[1],
          last: false,
        })
      ).reply,
    ).toBe('DECRYPTION_CONTINUE');
    expect(
      (
        await sendCommand(client, {
          cmd: 'PROCEED_DECRYPTION',
          chunk: asymMultiA.cipherChunks[2],
          last: true,
        })
      ).reply,
    ).toBe('DECRYPTION_FINISHED');
    const decResult = await decStream;
    expect(decResult.ok).toBe(true);
    expect(decResult.data).toEqual(concatBytes(MULTI_PLAIN));
  }, 15_000);
});

describe('Digital signatures (Encrypt-then-Sign with FIPS 204 HashML-DSA-87 + SHA-512)', () => {
  const signerKeys = generateSigningKeys();
  const otherSignerKeys = generateSigningKeys();

  test('encrypts and signs symmetric and asymmetric files (single, multi-chunk, empty) with FIPS 204 wire format and independent verification', async () => {
    const client = createMockClient();
    const signerPkBytes = Uint8Array.fromBase64(signerKeys.publicKey);
    const prehash = ml_dsa87.prehash(sha512);

    expect(symSingle.header[FILE_DS_INDEX]).toBe(0);
    expect(asymSingle.header[FILE_DS_INDEX]).toBe(0);

    const signedSymMulti = await encryptSymmetricFlow(
      client,
      SYM_PASSWORD,
      MULTI_PLAIN,
      'signed-report.pdf',
      signerKeys.secretKey,
    );
    expect(signedSymMulti.replies).toEqual([
      'FILE_PREPARED_ENCRYPTION',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_FINISHED',
    ]);
    expect(signedSymMulti.header[FILE_DS_INDEX]).toBe(1);
    expect(signedSymMulti.signature?.byteLength).toBe(DIGITAL_SIGNATURE_BYTES);
    expect(signedSymMulti.bytes.byteLength).toBe(
      signedSymMulti.signedPayload.byteLength + DIGITAL_SIGNATURE_BYTES,
    );
    expect(
      (
        await sendCommand(client, {
          cmd: 'CHECK_FILE',
          prefix: signedSymMulti.header.subarray(0, FILE_PREFIX_BYTES),
        })
      ).reply,
    ).toBe('SIGNED_SYMMETRIC_FILE');

    expect(
      prehash.verify(signedSymMulti.signature!, signedSymMulti.signedPayload, signerPkBytes, {
        context: DS_CONTEXT,
      }),
    ).toBe(true);
    expect(
      prehash.verify(signedSymMulti.signature!, signedSymMulti.signedPayload, signerPkBytes),
    ).toBe(false);
    expect(
      prehash.verify(signedSymMulti.signature!, signedSymMulti.signedPayload, signerPkBytes, {
        context: encoder.encode(SIGNATURES.symmetric),
      }),
    ).toBe(false);

    const signingPrivatePem = formatKeyToPem(signerKeys.secretKey, 'signingPrivate');
    const signedAsymMulti = await encryptAsymmetricFlow(
      client,
      formatKeyToPem(recipientKeys.publicKey, 'public'),
      MULTI_PLAIN,
      'signed-archive.tar.gz',
      signingPrivatePem,
    );
    expect(signedAsymMulti.replies).toEqual([
      'FILE_PREPARED_ENCRYPTION',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_CONTINUE',
      'ENCRYPTION_FINISHED',
    ]);
    expect(signedAsymMulti.header[FILE_DS_INDEX]).toBe(1);
    expect(signedAsymMulti.signature?.byteLength).toBe(DIGITAL_SIGNATURE_BYTES);
    expect(
      (
        await sendCommand(client, {
          cmd: 'CHECK_FILE',
          prefix: signedAsymMulti.header.subarray(0, FILE_PREFIX_BYTES),
        })
      ).reply,
    ).toBe('SIGNED_ASYMMETRIC_FILE');
    expect(
      prehash.verify(signedAsymMulti.signature!, signedAsymMulti.signedPayload, signerPkBytes, {
        context: DS_CONTEXT,
      }),
    ).toBe(true);

    const signedEmpty = await encryptAsymmetricFlow(
      client,
      recipientKeys.publicKey,
      [new Uint8Array(0)],
      'empty.txt',
      signerKeys.secretKey,
    );
    expect(signedEmpty.bytes.byteLength).toBe(
      ASYMMETRIC_FILE_HEADER_BYTES + STREAM_ABYTES + DIGITAL_SIGNATURE_BYTES,
    );
    expect(
      prehash.verify(signedEmpty.signature!, signedEmpty.signedPayload, signerPkBytes, {
        context: DS_CONTEXT,
      }),
    ).toBe(true);

    const signingPublicPem = formatKeyToPem(signerKeys.publicKey, 'signingPublic');

    const symVerifyReplies = await verifySignatureFlow(
      client,
      signingPublicPem,
      signedSymMulti.signature!,
      [signedSymMulti.header, ...signedSymMulti.cipherChunks],
    );
    expect(symVerifyReplies).toEqual([
      'VERIFICATION_CONTINUE',
      'VERIFICATION_CONTINUE',
      'VERIFICATION_CONTINUE',
      'SIGNATURE_VERIFIED',
    ]);

    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: SYM_PASSWORD,
          fileHeader: signedSymMulti.header,
          chunk: signedSymMulti.cipherChunks[0],
          last: false,
        })
      ).reply,
    ).toBe('DECRYPTION_TEST_PASSED');

    const decSym = await decryptSymmetricFlow(
      client,
      SYM_PASSWORD,
      signedSymMulti.header,
      signedSymMulti.cipherChunks,
      'signed-report.pslpts',
    );
    expect(decSym.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FINISHED',
    ]);
    expect(decSym.stream.ok).toBe(true);
    expect(decSym.stream.data).toEqual(concatBytes(MULTI_PLAIN));
    expect(decSym.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="signed-report.pdf"',
    );

    const asymVerifyReplies = await verifySignatureFlow(
      client,
      `  ${signerKeys.publicKey}\n`,
      signedAsymMulti.signature!,
      [signedAsymMulti.signedPayload.slice().buffer],
    );
    expect(asymVerifyReplies).toEqual(['SIGNATURE_VERIFIED']);

    const decAsym = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      signedAsymMulti.header,
      signedAsymMulti.cipherChunks,
      'signed-archive.tar.pslpts',
    );
    expect(decAsym.replies).toEqual([
      'FILE_PREPARED_DECRYPTION',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_CONTINUE',
      'DECRYPTION_FINISHED',
    ]);
    expect(decAsym.stream.ok).toBe(true);
    expect(decAsym.stream.data).toEqual(concatBytes(MULTI_PLAIN));
    expect(decAsym.response.headers.get('Content-Disposition')).toBe(
      'attachment; filename="signed-archive.tar.gz"',
    );

    const emptyVerifyReplies = await verifySignatureFlow(
      client,
      signerKeys.publicKey,
      signedEmpty.signature!,
      [signedEmpty.signedPayload],
    );
    expect(emptyVerifyReplies).toEqual(['SIGNATURE_VERIFIED']);
    const decEmpty = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      signedEmpty.header,
      signedEmpty.cipherChunks,
      'empty.pslpts',
    );
    expect(decEmpty.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FINISHED']);
    expect(decEmpty.stream.ok).toBe(true);
    expect(decEmpty.stream.data.byteLength).toBe(0);
  }, 20_000);

  test('verifies across arbitrary chunk splits and rejects every form of tampering and wrong keys', async () => {
    const client = createMockClient();
    const signed = await encryptAsymmetricFlow(
      client,
      recipientKeys.publicKey,
      MULTI_PLAIN,
      'tamper-target.bin',
      signerKeys.secretKey,
    );
    const payload = signed.signedPayload;
    const sig = signed.signature!;

    const backing = new Uint8Array(payload.byteLength + 16);
    backing.fill(0x55);
    backing.set(payload, 7);
    const payloadView = backing.subarray(7, 7 + payload.byteLength);
    const arbitraryChunks = [
      payloadView.subarray(0, 13),
      payloadView.subarray(13, FILE_PREFIX_BYTES),
      payloadView.subarray(FILE_PREFIX_BYTES, ASYMMETRIC_FILE_HEADER_BYTES + 1),
      payloadView.subarray(ASYMMETRIC_FILE_HEADER_BYTES + 1),
    ];
    expect(await verifySignatureFlow(client, signerKeys.publicKey, sig, arbitraryChunks)).toEqual([
      'VERIFICATION_CONTINUE',
      'VERIFICATION_CONTINUE',
      'VERIFICATION_CONTINUE',
      'SIGNATURE_VERIFIED',
    ]);

    expect(await verifySignatureFlow(client, otherSignerKeys.publicKey, sig, [payload])).toEqual([
      'SIGNATURE_INVALID',
    ]);

    const tamperOffsets = [
      0,
      SIGNATURE_BYTES,
      FILE_DS_INDEX,
      FILE_EXTENSION_START,
      FILE_PREFIX_BYTES + 5,
      FILE_PREFIX_BYTES + ML_KEM_1024_CT_BYTES + 5,
      ASYMMETRIC_FILE_HEADER_BYTES - 1,
      ASYMMETRIC_FILE_HEADER_BYTES + 2,
      payload.byteLength - 1,
    ];
    for (const offset of tamperOffsets) {
      expect(
        await verifySignatureFlow(client, signerKeys.publicKey, sig, [flipBit(payload, offset)]),
      ).toEqual(['SIGNATURE_INVALID']);
    }

    for (const sigPos of [0, Math.floor(sig.byteLength / 2), sig.byteLength - 1]) {
      expect(
        await verifySignatureFlow(client, signerKeys.publicKey, flipBit(sig, sigPos), [payload]),
      ).toEqual(['SIGNATURE_INVALID']);
    }
    expect(
      await verifySignatureFlow(
        client,
        signerKeys.publicKey,
        sig.subarray(0, DIGITAL_SIGNATURE_BYTES - 1),
        [payload],
      ),
    ).toEqual(['SIGNATURE_INVALID']);
    expect(
      await verifySignatureFlow(
        client,
        signerKeys.publicKey,
        concatBytes([sig, new Uint8Array([0])]),
        [payload],
      ),
    ).toEqual(['SIGNATURE_INVALID']);

    const badPublicKeys = [
      '',
      '!!!not-base64!!!',
      new Uint8Array(ml_dsa87.lengths.publicKey! - 1).toBase64(),
      new Uint8Array(ml_dsa87.lengths.publicKey! + 1).toBase64(),
      recipientKeys.publicKey,
      signerKeys.secretKey,
      formatKeyToPem(signerKeys.publicKey, 'signingPrivate'),
      formatKeyToPem(signerKeys.publicKey, 'public'),
    ];
    for (const badPk of badPublicKeys) {
      expect(await verifySignatureFlow(client, badPk, sig, [payload])).toEqual([
        'INVALID_SIGNING_PUBLIC_KEY',
      ]);
    }

    expect(() =>
      dispatchMessage(
        { cmd: 'PROCEED_SIGNATURE_VERIFICATION', chunk: payload, last: true },
        client,
      ),
    ).toThrow('Signature verification is not initialized');
  }, 15_000);

  test('prevents signature-stripping downgrade, signature-injection, unstripped decryption, and invalid signing secret keys', async () => {
    const client = createMockClient();

    const signedAsym = await encryptAsymmetricFlow(
      client,
      recipientKeys.publicKey,
      [SINGLE_PLAIN],
      'downgrade.txt',
      signerKeys.secretKey,
    );
    const downgradedHeader = signedAsym.header.slice();
    downgradedHeader[FILE_DS_INDEX] = 0;

    expect(
      (
        await sendCommand(client, {
          cmd: 'CHECK_FILE',
          prefix: downgradedHeader.subarray(0, FILE_PREFIX_BYTES),
        })
      ).reply,
    ).toBe('ASYMMETRIC_FILE');
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: downgradedHeader,
          chunk: signedAsym.cipherChunks[0],
          last: true,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');
    const decDowngraded = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      downgradedHeader,
      signedAsym.cipherChunks,
    );
    expect(decDowngraded.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(decDowngraded.stream.ok).toBe(false);
    expect(decDowngraded.stream.data.byteLength).toBe(0);

    const forgedHeader = asymSingle.header.slice();
    forgedHeader[FILE_DS_INDEX] = 1;
    const forgedPayload = concatBytes([forgedHeader, ...asymSingle.cipherChunks]);
    const forgedSig = ml_dsa87
      .prehash(sha512)
      .sign(forgedPayload, Uint8Array.fromBase64(otherSignerKeys.secretKey), {
        context: DS_CONTEXT,
      });
    expect(
      await verifySignatureFlow(client, otherSignerKeys.publicKey, forgedSig, [forgedPayload]),
    ).toEqual(['SIGNATURE_VERIFIED']);
    const decForged = await decryptAsymmetricFlow(
      client,
      recipientKeys.secretKey,
      forgedHeader,
      asymSingle.cipherChunks,
    );
    expect(decForged.replies).toEqual(['FILE_PREPARED_DECRYPTION', 'DECRYPTION_FAILED']);
    expect(decForged.stream.ok).toBe(false);

    const unstrippedLastChunk = concatBytes([signedAsym.cipherChunks[0], signedAsym.signature!]);
    expect(
      (
        await sendCommand(client, {
          cmd: 'TEST_ASYMMETRIC_DECRYPTION',
          secretKey: recipientKeys.secretKey,
          fileHeader: signedAsym.header,
          chunk: unstrippedLastChunk,
          last: true,
        })
      ).reply,
    ).toBe('WRONG_SECRET_KEY');

    const badSigningSecretKeys = [
      '',
      '!!!not-base64!!!',
      new Uint8Array(ml_dsa87.lengths.secretKey! - 1).toBase64(),
      new Uint8Array(ml_dsa87.lengths.secretKey! + 1).toBase64(),
      new Uint8Array(ml_dsa87.lengths.secretKey!).fill(0xff).toBase64(),
      recipientKeys.secretKey,
      signerKeys.publicKey,
      formatKeyToPem(signerKeys.secretKey, 'signingPublic'),
      formatKeyToPem(signerKeys.secretKey, 'private'),
    ];

    for (const badSk of badSigningSecretKeys) {
      await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'bad-sk.txt' });
      const asymFetch = dispatchFetch(FILE_URL);
      const asymStream = consumeStream(asymFetch.response!);
      expect(
        (
          await sendCommand(client, {
            cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
            remotePublicKey: recipientKeys.publicKey,
            signingSecretKey: badSk,
            chunk: SINGLE_PLAIN,
            last: true,
          })
        ).reply,
      ).toBe('INVALID_SIGNING_SECRET_KEY');
      const asymRes = await asymStream;
      expect(asymRes.ok).toBe(false);
      expect(asymRes.data.byteLength).toBe(0);
    }

    await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'bad-sk-sym.txt' });
    const symFetch = dispatchFetch(FILE_URL);
    const symStream = consumeStream(symFetch.response!);
    expect(
      (
        await sendCommand(client, {
          cmd: 'INIT_SYMMETRIC_ENCRYPTION',
          password: SYM_PASSWORD,
          signingSecretKey: formatKeyToPem(signerKeys.secretKey, 'signingPublic'),
          chunk: SINGLE_PLAIN,
          last: true,
        })
      ).reply,
    ).toBe('INVALID_SIGNING_SECRET_KEY');
    const symRes = await symStream;
    expect(symRes.ok).toBe(false);
    expect(symRes.data.byteLength).toBe(0);
  }, 20_000);

  test('cancelling download wipes signing secret key, SHA-512 hasher, and secretstream state for encryption and decryption', async () => {
    const client = createMockClient();
    const isAllZero = (bytes: Uint8Array): boolean => bytes.every((b) => b === 0);

    type CapturedSecrets = {
      signingKeys: Uint8Array[];
      streamKeys: Uint8Array[];
      noncePrefixes: Uint8Array[];
      hashers: ReturnType<typeof sha512.create>[];
    };

    const captureSecrets = async <T>(
      fn: () => Promise<T>,
    ): Promise<{ result: T; captured: CapturedSecrets }> => {
      const captured: CapturedSecrets = {
        signingKeys: [],
        streamKeys: [],
        noncePrefixes: [],
        hashers: [],
      };
      const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype) as object;
      const origSlice = Object.getOwnPropertyDescriptor(typedArrayProto, 'slice')!
        .value as typeof Uint8Array.prototype.slice;
      const origCreate = sha512.create.bind(sha512);

      const sliceSpy = spyOn(Uint8Array.prototype, 'slice').mockImplementation(function (
        this: Uint8Array,
        start?: number,
        end?: number,
      ) {
        const sliced = origSlice.call(this, start, end);
        if (this.byteLength === DS_SECRET_KEY_BYTES && sliced.byteLength === DS_SECRET_KEY_BYTES) {
          captured.signingKeys.push(sliced);
        } else if (
          this.byteLength === KEY_BYTES + HEADER_BYTES &&
          start === 0 &&
          end === KEY_BYTES
        ) {
          captured.streamKeys.push(sliced);
        } else if (
          this.byteLength === KEY_BYTES + HEADER_BYTES &&
          start === KEY_BYTES &&
          end === KEY_BYTES + HEADER_BYTES
        ) {
          captured.noncePrefixes.push(sliced);
        }
        return sliced;
      });
      const shaSpy = spyOn(sha512, 'create').mockImplementation(() => {
        const hasher = origCreate();
        captured.hashers.push(hasher);
        return hasher;
      });

      try {
        const result = await fn();
        return { result, captured };
      } finally {
        sliceSpy.mockRestore();
        shaSpy.mockRestore();
      }
    };

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'cancel-asym.bin',
    });
    const asymFetch = dispatchFetch(FILE_URL);
    const { result: asymInit, captured: asymCaptured } = await captureSecrets(() =>
      sendCommand(client, {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: recipientKeys.publicKey,
        signingSecretKey: signerKeys.secretKey,
        chunk: MULTI_PLAIN[0],
        last: false,
      }),
    );
    expect(asymInit.reply).toBe('ENCRYPTION_CONTINUE');
    const asymLiveStreamKeys = asymCaptured.streamKeys.filter((k) => !isAllZero(k));
    expect(asymCaptured.signingKeys.length).toBe(1);
    expect(asymLiveStreamKeys.length).toBe(1);
    expect(asymCaptured.noncePrefixes.length).toBe(1);
    expect(asymCaptured.hashers.length).toBe(1);
    expect(isAllZero(asymCaptured.signingKeys[0])).toBe(false);
    expect(isAllZero(asymLiveStreamKeys[0])).toBe(false);
    expect(isAllZero(asymCaptured.noncePrefixes[0])).toBe(false);
    expect(() => asymCaptured.hashers[0].update(new Uint8Array(0))).not.toThrow();

    await asymFetch.response!.body!.cancel();

    expect(isAllZero(asymCaptured.signingKeys[0])).toBe(true);
    expect(isAllZero(asymLiveStreamKeys[0])).toBe(true);
    expect(isAllZero(asymCaptured.noncePrefixes[0])).toBe(true);
    expect(() => asymCaptured.hashers[0].update(new Uint8Array(1))).toThrow();
    expect(() =>
      dispatchMessage({ cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: true }, client),
    ).toThrow('Secret stream is not initialized');

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'cancel-sym.bin',
    });
    const symFetch = dispatchFetch(FILE_URL);
    const { result: symInit, captured: symCaptured } = await captureSecrets(() =>
      sendCommand(client, {
        cmd: 'INIT_SYMMETRIC_ENCRYPTION',
        password: SYM_PASSWORD,
        signingSecretKey: signerKeys.secretKey,
        chunk: MULTI_PLAIN[0],
        last: false,
      }),
    );
    expect(symInit.reply).toBe('ENCRYPTION_CONTINUE');
    const symLiveStreamKeys = symCaptured.streamKeys.filter((k) => !isAllZero(k));
    expect(symCaptured.signingKeys.length).toBe(1);
    expect(symLiveStreamKeys.length).toBe(1);
    expect(symCaptured.noncePrefixes.length).toBe(1);
    expect(symCaptured.hashers.length).toBe(1);
    expect(isAllZero(symCaptured.signingKeys[0])).toBe(false);
    expect(() => symCaptured.hashers[0].update(new Uint8Array(0))).not.toThrow();

    await symFetch.response!.body!.cancel();

    expect(isAllZero(symCaptured.signingKeys[0])).toBe(true);
    expect(isAllZero(symLiveStreamKeys[0])).toBe(true);
    expect(isAllZero(symCaptured.noncePrefixes[0])).toBe(true);
    expect(() => symCaptured.hashers[0].update(new Uint8Array(1))).toThrow();
    expect(() =>
      dispatchMessage({ cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: true }, client),
    ).toThrow('Secret stream is not initialized');

    await sendCommand(client, {
      cmd: 'PREPARE_FILE_NAME_DECRYPTION',
      filename: 'cancel-dec.pslpts',
      prefix: asymMultiA.header.subarray(0, FILE_PREFIX_BYTES),
    });
    const decFetch = dispatchFetch(FILE_URL);
    const { result: decInit, captured: decCaptured } = await captureSecrets(() =>
      sendCommand(client, {
        cmd: 'INIT_ASYMMETRIC_DECRYPTION',
        secretKey: recipientKeys.secretKey,
        fileHeader: asymMultiA.header,
        chunk: asymMultiA.cipherChunks[0],
        last: false,
      }),
    );
    expect(decInit.reply).toBe('DECRYPTION_CONTINUE');
    const decLiveStreamKeys = decCaptured.streamKeys.filter((k) => !isAllZero(k));
    expect(decLiveStreamKeys.length).toBe(1);
    expect(decCaptured.noncePrefixes.length).toBe(1);
    expect(isAllZero(decLiveStreamKeys[0])).toBe(false);
    expect(isAllZero(decCaptured.noncePrefixes[0])).toBe(false);

    await decFetch.response!.body!.cancel();

    expect(isAllZero(decLiveStreamKeys[0])).toBe(true);
    expect(isAllZero(decCaptured.noncePrefixes[0])).toBe(true);
    expect(() =>
      dispatchMessage(
        { cmd: 'PROCEED_DECRYPTION', chunk: asymMultiA.cipherChunks[1], last: false },
        client,
      ),
    ).toThrow('Secret stream is not initialized');

    await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'first.txt' });
    const firstFetch = dispatchFetch(FILE_URL);
    const { result: firstInit, captured: firstCaptured } = await captureSecrets(() =>
      sendCommand(client, {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: recipientKeys.publicKey,
        signingSecretKey: signerKeys.secretKey,
        chunk: MULTI_PLAIN[0],
        last: false,
      }),
    );
    expect(firstInit.reply).toBe('ENCRYPTION_CONTINUE');
    const firstLiveStreamKeys = firstCaptured.streamKeys.filter((k) => !isAllZero(k));
    expect(firstLiveStreamKeys.length).toBe(1);
    expect(isAllZero(firstCaptured.signingKeys[0])).toBe(false);

    await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'second.txt' });
    const secondFetch = dispatchFetch(FILE_URL);
    expect(isAllZero(firstCaptured.signingKeys[0])).toBe(true);
    expect(isAllZero(firstLiveStreamKeys[0])).toBe(true);
    expect(() => firstCaptured.hashers[0].update(new Uint8Array(1))).toThrow();

    const secondStream = consumeStream(secondFetch.response!);
    const { result: secondInit, captured: secondCaptured } = await captureSecrets(() =>
      sendCommand(client, {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: recipientKeys.publicKey,
        signingSecretKey: signerKeys.secretKey,
        chunk: MULTI_PLAIN[0],
        last: false,
      }),
    );
    expect(secondInit.reply).toBe('ENCRYPTION_CONTINUE');

    await firstFetch.response!.body!.cancel();
    expect(isAllZero(secondCaptured.signingKeys[0])).toBe(false);
    expect(() => secondCaptured.hashers[0].update(new Uint8Array(0))).not.toThrow();

    expect(
      (await sendCommand(client, { cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: true }))
        .reply,
    ).toBe('ENCRYPTION_FINISHED');
    const secondResult = await secondStream;
    expect(secondResult.ok).toBe(true);
    expect(isAllZero(secondCaptured.signingKeys[0])).toBe(true);
    expect(() => secondCaptured.hashers[0].update(new Uint8Array(1))).toThrow();

    const stripped = dsStripSignature(secondResult.data);
    expect(stripped).not.toBeNull();
    expect(
      await verifySignatureFlow(client, signerKeys.publicKey, stripped!.signature, [
        stripped!.payload,
      ]),
    ).toEqual(['SIGNATURE_VERIFIED']);

    await sendCommand(client, { cmd: 'PREPARE_FILE_NAME_ENCRYPTION', filename: 'enqueue-err.txt' });
    const errFetch = dispatchFetch(FILE_URL);
    const { result: errInit, captured: errCaptured } = await captureSecrets(() =>
      sendCommand(client, {
        cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
        remotePublicKey: recipientKeys.publicKey,
        signingSecretKey: signerKeys.secretKey,
        chunk: MULTI_PLAIN[0],
        last: false,
      }),
    );
    expect(errInit.reply).toBe('ENCRYPTION_CONTINUE');
    const errLiveStreamKeys = errCaptured.streamKeys.filter((k) => !isAllZero(k));
    expect(errLiveStreamKeys.length).toBe(1);
    expect(isAllZero(errCaptured.signingKeys[0])).toBe(false);

    const enqueueSpy = spyOn(
      ReadableStreamDefaultController.prototype,
      'enqueue',
    ).mockImplementation(() => {
      throw new TypeError('Controller is already closed');
    });
    try {
      expect(() =>
        dispatchMessage({ cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: false }, client),
      ).toThrow('Controller is already closed');
    } finally {
      enqueueSpy.mockRestore();
    }

    expect(isAllZero(errCaptured.signingKeys[0])).toBe(true);
    expect(isAllZero(errLiveStreamKeys[0])).toBe(true);
    expect(isAllZero(errCaptured.noncePrefixes[0])).toBe(true);
    expect(() => errCaptured.hashers[0].update(new Uint8Array(1))).toThrow();
    expect(() =>
      dispatchMessage({ cmd: 'PROCEED_ENCRYPTION', chunk: MULTI_PLAIN[1], last: true }, client),
    ).toThrow('Secret stream is not initialized');
    await errFetch.response!.body!.cancel();
  }, 20_000);
});
