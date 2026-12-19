import './dom-setup';
import { afterEach, beforeAll, beforeEach, describe, expect, test } from 'bun:test';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/react';
import { generateAsymmetricKeys, generateSigningKeys } from '@/lib/crypto';
import { useEncryptionStore } from '@/lib/store';
import { formatKeyToPem, PEM_MIME_TYPE } from '@/lib/utils';
import {
  createFile,
  FakeServiceWorker,
  mockBlobDownloads,
  resetAllStores,
  screen,
  selectFilesInInput,
  setInputValue,
} from './helpers/tab-test-utils';
import DecryptionTab from '@/components/decryption-tab';
import EncryptionTab from '@/components/encryption-tab';

import type { SwCommand } from '@/types/sw.types';

const ORIGIN = 'http://localhost';

interface CapturedDownload {
  contentDisposition: string;
  filename: string;
  bytes: Uint8Array;
}

type SwListener = (event: unknown) => void;
const swScopeListeners = new Map<string, Set<SwListener>>();

async function consumeStream(response: Response): Promise<Uint8Array> {
  const reader = response.body?.getReader();
  if (!reader) return new Uint8Array(0);

  const chunks: Uint8Array[] = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) chunks.push(value);
  }
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function extractFilenameFromHeader(contentDisposition: string): string {
  const match = /filename="([^"]+)"/.exec(contentDisposition);
  return match?.[1] ?? '';
}

function installRealSwBridge() {
  const savedServiceWorkerGlobal = Object.getOwnPropertyDescriptor(globalThis, 'ServiceWorker');
  const savedNavigatorSw = Object.getOwnPropertyDescriptor(navigator, 'serviceWorker');
  const savedWindowOpen = window.open;

  const pageListeners = new Map<string, Set<EventListenerOrEventListenerObject>>();
  const downloadPromises: Array<Promise<CapturedDownload>> = [];

  const emitToPage = (type: string, event: Event) => {
    const set = pageListeners.get(type);
    if (!set) return;
    for (const listener of Array.from(set)) {
      if (typeof listener === 'function') {
        listener(event);
      } else {
        listener.handleEvent(event);
      }
    }
  };

  let workerRef: FakeServiceWorker | null = null;

  const swClientSource = {
    id: 'e2e-tab-client',
    postMessage(message: unknown) {
      const event = new Event('message') as MessageEvent;
      Object.defineProperty(event, 'data', { value: message });
      Object.defineProperty(event, 'source', { value: workerRef });
      act(() => {
        emitToPage('message', event);
      });
    },
  };

  const worker = new FakeServiceWorker(({ command }: { command: SwCommand }) => {
    const event = {
      data: command,
      source: swClientSource,
      waitUntil(_p: Promise<unknown>) {},
    };
    for (const listener of swScopeListeners.get('message') ?? []) {
      listener(event);
    }
  });
  workerRef = worker;

  Object.defineProperty(globalThis, 'ServiceWorker', {
    configurable: true,
    writable: true,
    value: FakeServiceWorker,
  });

  Object.defineProperty(navigator, 'serviceWorker', {
    configurable: true,
    writable: true,
    value: {
      controller: worker,
      ready: Promise.resolve({ active: worker }),
      addEventListener(type: string, listener: EventListenerOrEventListenerObject) {
        let set = pageListeners.get(type);
        if (!set) {
          set = new Set();
          pageListeners.set(type, set);
        }
        set.add(listener);
      },
      removeEventListener(type: string, listener: EventListenerOrEventListenerObject) {
        pageListeners.get(type)?.delete(listener);
      },
    },
  });

  window.open = ((url?: string | URL) => {
    const targetUrl = typeof url === 'string' ? `${ORIGIN}${url}` : String(url);
    let capturedResponse: Response | undefined;
    const fetchEvent = {
      request: new Request(targetUrl),
      respondWith(res: Response) {
        capturedResponse = res;
      },
    };
    for (const listener of swScopeListeners.get('fetch') ?? []) {
      listener(fetchEvent);
    }
    if (capturedResponse) {
      const res = capturedResponse;
      const cd = res.headers.get('Content-Disposition') ?? '';
      const filename = extractFilenameFromHeader(cd);
      downloadPromises.push(
        consumeStream(res).then((bytes) => ({
          contentDisposition: cd,
          filename,
          bytes,
        })),
      );
    }
    return null;
  }) as typeof window.open;

  return {
    async collectDownloads(): Promise<CapturedDownload[]> {
      const results = await Promise.all(downloadPromises);
      downloadPromises.length = 0;
      return results;
    },
    restore() {
      window.open = savedWindowOpen;
      if (savedNavigatorSw) {
        Object.defineProperty(navigator, 'serviceWorker', savedNavigatorSw);
      } else {
        Reflect.deleteProperty(navigator, 'serviceWorker');
      }
      if (savedServiceWorkerGlobal) {
        Object.defineProperty(globalThis, 'ServiceWorker', savedServiceWorkerGlobal);
      } else {
        Reflect.deleteProperty(globalThis, 'ServiceWorker');
      }
    },
  };
}

let bridge: ReturnType<typeof installRealSwBridge>;

beforeAll(async () => {
  const savedLocation = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const savedAddEventListener = Object.getOwnPropertyDescriptor(globalThis, 'addEventListener');
  const savedSkipWaiting = Object.getOwnPropertyDescriptor(globalThis, 'skipWaiting');
  const savedClients = Object.getOwnPropertyDescriptor(globalThis, 'clients');

  Object.defineProperty(globalThis, 'location', {
    configurable: true,
    writable: true,
    value: { origin: ORIGIN },
  });
  Object.defineProperty(globalThis, 'addEventListener', {
    configurable: true,
    writable: true,
    value: (type: string, listener: SwListener) => {
      let set = swScopeListeners.get(type);
      if (!set) {
        set = new Set();
        swScopeListeners.set(type, set);
      }
      set.add(listener);
    },
  });
  Object.defineProperty(globalThis, 'skipWaiting', {
    configurable: true,
    writable: true,
    value: () => Promise.resolve(),
  });
  Object.defineProperty(globalThis, 'clients', {
    configurable: true,
    writable: true,
    value: { claim: () => Promise.resolve() },
  });

  try {
    // Load an isolated Service Worker module instance so global listeners never collide with service-worker.test.ts.
    const swModulePath: string = '../lib/service-worker?e2e-tab-bridge';
    await import(swModulePath);
  } finally {
    if (savedLocation) {
      Object.defineProperty(globalThis, 'location', savedLocation);
    } else {
      Reflect.deleteProperty(globalThis, 'location');
    }
    if (savedAddEventListener) {
      Object.defineProperty(globalThis, 'addEventListener', savedAddEventListener);
    } else {
      Reflect.deleteProperty(globalThis, 'addEventListener');
    }
    if (savedSkipWaiting) {
      Object.defineProperty(globalThis, 'skipWaiting', savedSkipWaiting);
    } else {
      Reflect.deleteProperty(globalThis, 'skipWaiting');
    }
    if (savedClients) {
      Object.defineProperty(globalThis, 'clients', savedClients);
    } else {
      Reflect.deleteProperty(globalThis, 'clients');
    }
  }
});

beforeEach(() => {
  resetAllStores();
  bridge = installRealSwBridge();
});

afterEach(() => {
  cleanup();
  resetAllStores();
  bridge.restore();
});

describe('End-to-end EncryptionTab <-> DecryptionTab with real Service Worker', () => {
  test('encrypts multiple files (binary + empty) with generated password and decrypts them losslessly through DecryptionTab', async () => {
    const binaryPayload = new Uint8Array(Array.from({ length: 1024 }, (_, i) => (i * 73) & 0xff));
    const emptyPayload = new Uint8Array(0);

    // 1. Encrypt via EncryptionTab
    const { container: encContainer } = render(<EncryptionTab />);
    selectFilesInInput(encContainer.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile('report.pdf', binaryPayload),
      createFile('empty.txt', emptyPayload),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start encryption' }));

    fireEvent.click(screen.getByRole('button', { name: 'Generate strong password' }));
    const generatedPassword = useEncryptionStore.getState().password;
    expect(generatedPassword.length).toBe(30);

    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    await waitFor(
      () => {
        expect(screen.getByText('Encryption complete')).toBeTruthy();
      },
      { timeout: 15_000 },
    );
    expect(screen.getByText('All 2 encrypted files have been downloaded.')).toBeTruthy();

    const encryptedArtifacts = await bridge.collectDownloads();
    expect(encryptedArtifacts).toHaveLength(2);
    expect(encryptedArtifacts[0]!.filename).toBe('report.pslpts');
    expect(encryptedArtifacts[1]!.filename).toBe('empty.pslpts');
    expect(encryptedArtifacts[0]!.bytes).not.toEqual(binaryPayload);

    cleanup();
    resetAllStores();

    // 2. Decrypt via DecryptionTab
    const { container: decContainer } = render(<DecryptionTab />);
    selectFilesInInput(decContainer.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile(encryptedArtifacts[0]!.filename, encryptedArtifacts[0]!.bytes),
      createFile(encryptedArtifacts[1]!.filename, encryptedArtifacts[1]!.bytes),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await waitFor(
      () => {
        expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
      },
      { timeout: 10_000 },
    );

    // Wrong password must be rejected before Review
    const decPasswordInput = screen.getByLabelText('Password') as HTMLInputElement;
    setInputValue(decPasswordInput, 'definitely-the-wrong-password');
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    await waitFor(
      () => {
        expect(screen.getByText('Wrong password. (report.pslpts)')).toBeTruthy();
      },
      { timeout: 15_000 },
    );

    // Correct password passes verification and reveals restored filenames
    setInputValue(decPasswordInput, generatedPassword);
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    await waitFor(
      () => {
        expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
      },
      { timeout: 15_000 },
    );
    const listText = screen.getByRole('list', { name: 'Files to decrypt' }).textContent;
    expect(listText).toContain('report.pdf');
    expect(listText).toContain('empty.txt');

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));

    await waitFor(
      () => {
        expect(screen.getByText('Decryption complete')).toBeTruthy();
      },
      { timeout: 15_000 },
    );

    const decryptedArtifacts = await bridge.collectDownloads();
    expect(decryptedArtifacts).toHaveLength(2);
    expect(decryptedArtifacts[0]!.filename).toBe('report.pdf');
    expect(decryptedArtifacts[0]!.bytes).toEqual(binaryPayload);
    expect(decryptedArtifacts[1]!.filename).toBe('empty.txt');
    expect(decryptedArtifacts[1]!.bytes).toEqual(emptyPayload);
  }, 30_000);

  test('encrypts with generated ML-KEM-1024+P-384 keypair and decrypts renamed .pslpts file with downloaded RFC 7468 .pem key upload', async () => {
    const payload = new TextEncoder().encode('Post-quantum hybrid KEM end-to-end payload!');
    const downloadsMock = mockBlobDownloads();

    try {
      // 1. Encrypt via EncryptionTab using KeyPairGeneration
      const { container: encContainer } = render(<EncryptionTab />);
      selectFilesInInput(encContainer.querySelector('input[type="file"]') as HTMLInputElement, [
        createFile('archive.tar.gz', payload),
      ]);
      fireEvent.click(screen.getByRole('button', { name: 'Start encryption' }));
      fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));

      fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Generate key pair' }));
      });
      const generatedPrivateKey = (
        encContainer.querySelector('#generatedPrivateKey') as HTMLInputElement
      ).value;
      expect(generatedPrivateKey.length).toBeGreaterThan(0);

      fireEvent.click(screen.getByRole('button', { name: 'Download private key' }));
      expect(downloadsMock.downloads).toHaveLength(1);
      expect(downloadsMock.downloads[0]!.filename).toBe('key.private.pem');
      expect(downloadsMock.downloads[0]!.blob.type).toBe(PEM_MIME_TYPE);
      const downloadedPrivatePem = await downloadsMock.downloads[0]!.blob.text();
      expect(downloadedPrivatePem).toBe(formatKeyToPem(generatedPrivateKey, 'private'));

      fireEvent.click(screen.getByRole('button', { name: 'Next' }));
      fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

      await waitFor(
        () => {
          expect(screen.getByText('Encryption complete')).toBeTruthy();
        },
        { timeout: 10_000 },
      );

      const [encrypted] = await bridge.collectDownloads();
      expect(encrypted!.filename).toBe('archive.tar.pslpts');

      cleanup();
      resetAllStores();

      // 2. Rename encrypted file and decrypt via DecryptionTab using the downloaded .pem private key
      const { container: decContainer } = render(<DecryptionTab />);
      selectFilesInInput(decContainer.querySelector('input[type="file"]') as HTMLInputElement, [
        createFile('renamed.pslpts', encrypted!.bytes),
      ]);
      fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

      await waitFor(
        () => {
          expect(screen.getByRole('heading', { level: 2, name: 'Enter private key' })).toBeTruthy();
        },
        { timeout: 10_000 },
      );

      // Wrong valid private key is rejected
      const wrongKeys = generateAsymmetricKeys();
      const keyInput = screen.getByLabelText('Your private key') as HTMLInputElement;
      setInputValue(keyInput, wrongKeys.secretKey);
      fireEvent.click(screen.getByRole('button', { name: 'Next' }));

      await waitFor(
        () => {
          expect(screen.getByText('Wrong private key.')).toBeTruthy();
        },
        { timeout: 10_000 },
      );

      // Load matching private key via downloaded RFC 7468 .pem file
      const keyFileInput = decContainer.querySelector(
        '#dec-private-key-input-file',
      ) as HTMLInputElement;
      selectFilesInInput(keyFileInput, [createFile('key.private.pem', downloadedPrivatePem)]);
      await waitFor(() => {
        expect(screen.getByText('Valid MLKEM1024-P384 private key')).toBeTruthy();
      });

      fireEvent.click(screen.getByRole('button', { name: 'Next' }));
      await waitFor(
        () => {
          expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
        },
        { timeout: 10_000 },
      );
      expect(screen.getByRole('list', { name: 'Files to decrypt' }).textContent).toContain(
        'renamed.gz',
      );

      fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
      await waitFor(
        () => {
          expect(screen.getByText('Decryption complete')).toBeTruthy();
        },
        { timeout: 10_000 },
      );

      const [decrypted] = await bridge.collectDownloads();
      expect(decrypted!.filename).toBe('renamed.gz');
      expect(decrypted!.bytes).toEqual(payload);
    } finally {
      downloadsMock.restore();
    }
  }, 30_000);

  test('rejects unencrypted files and bit-flipped tampered ciphertexts through DecryptionTab', async () => {
    // 1. Plaintext file with .pslpts extension rejected by CHECK_FILE
    const { container: decPlain } = render(<DecryptionTab />);
    selectFilesInInput(decPlain.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile('plain.pslpts', 'not encrypted at all'),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await waitFor(() => {
      expect(screen.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    });

    cleanup();
    resetAllStores();

    // 2. Encrypt a real asymmetric file, flip a bit in the ciphertext, and verify rejection at key test
    const keys = generateAsymmetricKeys();
    const { container: encContainer } = render(<EncryptionTab />);
    selectFilesInInput(encContainer.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile('integrity.txt', 'authenticated content'),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start encryption' }));
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));
    setInputValue(
      screen.getByLabelText("Recipient's public key") as HTMLInputElement,
      keys.publicKey,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    await waitFor(
      () => {
        expect(screen.getByText('Encryption complete')).toBeTruthy();
      },
      { timeout: 10_000 },
    );

    const [encrypted] = await bridge.collectDownloads();
    const tampered = encrypted!.bytes.slice();
    tampered[tampered.byteLength - 1] ^= 0x01;

    cleanup();
    resetAllStores();

    const { container: decTampered } = render(<DecryptionTab />);
    selectFilesInInput(decTampered.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile('integrity.pslpts', tampered),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter private key' })).toBeTruthy();
    });

    setInputValue(screen.getByLabelText('Your private key') as HTMLInputElement, keys.secretKey);
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    await waitFor(
      () => {
        expect(screen.getByText('Wrong private key.')).toBeTruthy();
      },
      { timeout: 10_000 },
    );
    expect(screen.queryByRole('heading', { level: 2, name: 'Review' })).toBeNull();
  }, 30_000);

  test('roundtrips password-encrypted digitally signed file with verification, wrong-signer rejection, and Ignore bypass', async () => {
    const downloadsMock = mockBlobDownloads();
    const otherSigner = generateSigningKeys();
    const password = 'signed-password-roundtrip-2026!';
    const payload = new TextEncoder().encode('Signed confidential memo.');

    try {
      // 1. Encrypt and sign using generated signing key pair
      const { container: encContainer } = render(<EncryptionTab />);
      selectFilesInInput(encContainer.querySelector('input[type="file"]') as HTMLInputElement, [
        createFile('memo.txt', payload),
      ]);
      fireEvent.click(screen.getByRole('button', { name: 'Start encryption' }));
      setInputValue(screen.getByLabelText('Password') as HTMLInputElement, password);

      fireEvent.click(screen.getByRole('checkbox', { name: /Sign with digital signature/i }));
      fireEvent.click(screen.getByRole('button', { name: 'Generate signing keys' }));
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Generate signing key pair' }));
      });

      fireEvent.click(screen.getByRole('button', { name: 'Download signing public key' }));
      expect(downloadsMock.downloads).toHaveLength(1);
      const signingPublicPem = await downloadsMock.downloads[0]!.blob.text();
      expect(signingPublicPem.startsWith('-----BEGIN PASLAPTIS SIGNING PUBLIC KEY-----\n')).toBe(
        true,
      );

      fireEvent.click(screen.getByRole('button', { name: 'Next' }));
      expect(screen.getByText('Digital signature (ML-DSA-87 + SHA-512)')).toBeTruthy();
      fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

      await waitFor(
        () => {
          expect(screen.getByText('Encryption complete')).toBeTruthy();
        },
        { timeout: 10_000 },
      );

      const [encrypted] = await bridge.collectDownloads();
      expect(encrypted!.filename).toBe('memo.pslpts');

      // 2. Decrypt with wrong signing public key -> rejected, then with matching PEM -> verified & decrypted
      cleanup();
      resetAllStores();

      const { container: decContainer } = render(<DecryptionTab />);
      selectFilesInInput(decContainer.querySelector('input[type="file"]') as HTMLInputElement, [
        createFile(encrypted!.filename, encrypted!.bytes),
      ]);
      fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

      await waitFor(() => {
        expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
      });

      setInputValue(screen.getByLabelText('Password') as HTMLInputElement, password);
      setInputValue(
        screen.getByLabelText("Author's signing public key") as HTMLInputElement,
        otherSigner.publicKey,
      );
      fireEvent.click(screen.getByRole('button', { name: 'Next' }));

      await waitFor(
        () => {
          expect(
            screen.getByText(
              'Signature verification failed. This file may have been modified or signed with a different key.',
            ),
          ).toBeTruthy();
        },
        { timeout: 10_000 },
      );

      // Load matching signing public key PEM
      const dsFileInput = decContainer.querySelector(
        '#dec-signing-public-key-input-file',
      ) as HTMLInputElement;
      selectFilesInInput(dsFileInput, [createFile('signing-key.public.pem', signingPublicPem)]);
      await waitFor(() => {
        expect(screen.getByText('Valid ML-DSA-87 public key')).toBeTruthy();
      });

      fireEvent.click(screen.getByRole('button', { name: 'Next' }));
      await waitFor(
        () => {
          expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
        },
        { timeout: 10_000 },
      );
      expect(screen.getByText('Digital signature verified (ML-DSA-87 + SHA-512)')).toBeTruthy();

      fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
      await waitFor(
        () => {
          expect(screen.getByText('Decryption complete')).toBeTruthy();
        },
        { timeout: 10_000 },
      );
      const [decryptedVerified] = await bridge.collectDownloads();
      expect(decryptedVerified!.filename).toBe('memo.txt');
      expect(decryptedVerified!.bytes).toEqual(payload);

      // 3. Decrypt same signed file using Ignore button (no signing public key required)
      cleanup();
      resetAllStores();

      const { container: decIgnore } = render(<DecryptionTab />);
      selectFilesInInput(decIgnore.querySelector('input[type="file"]') as HTMLInputElement, [
        createFile(encrypted!.filename, encrypted!.bytes),
      ]);
      fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

      await waitFor(() => {
        expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
      });

      setInputValue(screen.getByLabelText('Password') as HTMLInputElement, password);
      fireEvent.click(screen.getByRole('button', { name: 'Ignore' }));
      fireEvent.click(screen.getByRole('button', { name: 'Next' }));

      await waitFor(
        () => {
          expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
        },
        { timeout: 10_000 },
      );
      expect(screen.getByText('Digital signature ignored (author not verified)')).toBeTruthy();

      fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
      await waitFor(
        () => {
          expect(screen.getByText('Decryption complete')).toBeTruthy();
        },
        { timeout: 10_000 },
      );
      const [decryptedIgnored] = await bridge.collectDownloads();
      expect(decryptedIgnored!.filename).toBe('memo.txt');
      expect(decryptedIgnored!.bytes).toEqual(payload);
    } finally {
      downloadsMock.restore();
    }
  }, 30_000);

  test('roundtrips asymmetric digitally signed file end-to-end', async () => {
    const recipientKeys = generateAsymmetricKeys();
    const authorKeys = generateSigningKeys();
    const payload = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

    const { container: encContainer } = render(<EncryptionTab />);
    selectFilesInInput(encContainer.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile('release.bin', payload),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start encryption' }));
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));
    setInputValue(
      screen.getByLabelText("Recipient's public key") as HTMLInputElement,
      recipientKeys.publicKey,
    );
    fireEvent.click(screen.getByRole('checkbox', { name: /Sign with digital signature/i }));
    setInputValue(
      screen.getByLabelText('Your signing private key') as HTMLInputElement,
      formatKeyToPem(authorKeys.secretKey, 'signingPrivate'),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    await waitFor(
      () => {
        expect(screen.getByText('Encryption complete')).toBeTruthy();
      },
      { timeout: 10_000 },
    );
    const [encrypted] = await bridge.collectDownloads();
    expect(encrypted!.filename).toBe('release.pslpts');

    cleanup();
    resetAllStores();

    const { container: decContainer } = render(<DecryptionTab />);
    selectFilesInInput(decContainer.querySelector('input[type="file"]') as HTMLInputElement, [
      createFile(encrypted!.filename, encrypted!.bytes),
    ]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter private key' })).toBeTruthy();
    });

    setInputValue(
      screen.getByLabelText('Your private key') as HTMLInputElement,
      recipientKeys.secretKey,
    );
    setInputValue(
      screen.getByLabelText("Author's signing public key") as HTMLInputElement,
      authorKeys.publicKey,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    await waitFor(
      () => {
        expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
      },
      { timeout: 10_000 },
    );
    expect(screen.getByText('Digital signature verified (ML-DSA-87 + SHA-512)')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await waitFor(
      () => {
        expect(screen.getByText('Decryption complete')).toBeTruthy();
      },
      { timeout: 10_000 },
    );

    const [decrypted] = await bridge.collectDownloads();
    expect(decrypted!.filename).toBe('release.bin');
    expect(decrypted!.bytes).toEqual(payload);
  }, 30_000);
});
