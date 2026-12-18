import './dom-setup';
import { afterEach, beforeEach, describe, expect, mock, test } from 'bun:test';
import { act, cleanup, fireEvent, render, waitFor } from '@testing-library/react';
import { MotionGlobalConfig } from 'motion/react';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  FILE_EXTENSION_BYTES,
  FILE_FORMAT_VERSION,
  FILE_PREFIX_BYTES,
  SIGNATURE_BYTES,
  SIGNATURES,
  STREAM_ABYTES,
  SYMMETRIC_FILE_HEADER_BYTES,
} from '@/lib/constants';
import { generateAsymmetricKeys } from '@/lib/crypto';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import DecryptionTab from '@/components/decryption-tab';

import type { FileKind, SwCommand, SwReply } from '@/types/sw.types';

const encoder = new TextEncoder();

function buildEncryptedFile(
  kind: FileKind,
  name: string,
  extension = 'txt',
  payloadSize = 64,
): File {
  const headerSize =
    kind === 'symmetric' ? SYMMETRIC_FILE_HEADER_BYTES : ASYMMETRIC_FILE_HEADER_BYTES;
  const bytes = new Uint8Array(headerSize + payloadSize + STREAM_ABYTES);
  bytes.set(encoder.encode(SIGNATURES[kind]), 0);
  bytes[SIGNATURE_BYTES] = FILE_FORMAT_VERSION;
  if (extension) {
    const extBytes = encoder.encode(extension);
    bytes.set(extBytes.subarray(0, FILE_EXTENSION_BYTES), SIGNATURE_BYTES + 1);
  }
  return new File([bytes], name, { type: 'application/octet-stream' });
}

function installMockServiceWorker(handler: (cmd: SwCommand, reply: (r: SwReply) => void) => void) {
  const listeners = new Set<(event: MessageEvent) => void>();
  const postedCommands: SwCommand[] = [];

  const reply = (r: SwReply) => {
    const event = new MessageEvent('message', { data: { reply: r } });
    for (const listener of listeners) {
      listener(event);
    }
  };

  const mockWorker = {
    postMessage(data: SwCommand) {
      postedCommands.push(data);
      queueMicrotask(() => handler(data, reply));
    },
  } as unknown as ServiceWorker;

  const mockContainer = {
    ready: Promise.resolve({ active: mockWorker }),
    controller: mockWorker,
    addEventListener(type: string, listener: EventListener) {
      if (type === 'message') listeners.add(listener as (event: MessageEvent) => void);
    },
    removeEventListener(type: string, listener: EventListener) {
      if (type === 'message') listeners.delete(listener as (event: MessageEvent) => void);
    },
  };

  Object.defineProperty(navigator, 'serviceWorker', {
    configurable: true,
    value: mockContainer,
  });

  return { postedCommands, reply };
}

const originalOpen = window.open;
const originalServiceWorker = Object.getOwnPropertyDescriptor(navigator, 'serviceWorker');

describe('DecryptionTab', () => {
  beforeEach(() => {
    MotionGlobalConfig.skipAnimations = true;
    useDecryptionFileStore.getState().resetFiles();
    useDecryptionStore.getState().resetDecryption();
    window.open = mock(() => null) as unknown as typeof window.open;
  });

  afterEach(() => {
    cleanup();
    useDecryptionFileStore.getState().resetFiles();
    useDecryptionStore.getState().resetDecryption();
    MotionGlobalConfig.skipAnimations = false;
    window.open = originalOpen;
    if (originalServiceWorker) {
      Object.defineProperty(navigator, 'serviceWorker', originalServiceWorker);
    } else {
      Reflect.deleteProperty(navigator, 'serviceWorker');
    }
  });

  test('runs full symmetric decryption flow: check -> password test -> review -> download -> reset', async () => {
    const { postedCommands } = installMockServiceWorker((cmd, reply) => {
      switch (cmd.cmd) {
        case 'CHECK_FILE':
          reply('SYMMETRIC_FILE');
          break;
        case 'TEST_SYMMETRIC_DECRYPTION':
          reply(cmd.password === 'correct-password' ? 'DECRYPTION_TEST_PASSED' : 'WRONG_PASSWORD');
          break;
        case 'PREPARE_FILE_NAME_DECRYPTION':
          reply('FILE_PREPARED_DECRYPTION');
          break;
        case 'INIT_SYMMETRIC_DECRYPTION':
          reply('DECRYPTION_FINISHED');
          break;
        default:
          break;
      }
    });

    const view = render(<DecryptionTab />);
    expect(view.getByRole('heading', { name: 'Choose files' })).toBeTruthy();

    const nextBtn = view.getByRole('button', { name: 'Next' }) as HTMLButtonElement;
    expect(nextBtn.disabled).toBe(true);

    const file = buildEncryptedFile('symmetric', 'report.pslpts', 'pdf');
    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([file]);
    });

    await waitFor(() => {
      expect(view.getByText('report.pslpts')).toBeTruthy();
      expect(nextBtn.disabled).toBe(false);
    });

    fireEvent.click(nextBtn);

    await waitFor(() => {
      expect(view.getByRole('heading', { name: 'Enter password' })).toBeTruthy();
    });
    expect(postedCommands[0]?.cmd).toBe('CHECK_FILE');
    if (postedCommands[0]?.cmd === 'CHECK_FILE') {
      expect((postedCommands[0].prefix as ArrayBuffer).byteLength).toBe(FILE_PREFIX_BYTES);
    }

    const passwordInput = view.getByLabelText('Password') as HTMLInputElement;
    fireEvent.input(passwordInput, { target: { value: 'wrong-pass' } });
    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByText('Wrong password.')).toBeTruthy();
    });

    fireEvent.input(passwordInput, { target: { value: 'correct-password' } });
    await waitFor(() => {
      expect(view.queryByText('Wrong password.')).toBeNull();
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByRole('heading', { name: 'Review' })).toBeTruthy();
    });
    expect(view.getByText('report.pdf')).toBeTruthy();
    expect(
      view.getByText('Password-based decryption (Argon2id + XChaCha20-Poly1305)'),
    ).toBeTruthy();

    fireEvent.click(view.getByRole('button', { name: 'Decrypt and download' }));

    await waitFor(() => {
      expect(view.getByText('Decryption complete')).toBeTruthy();
    });
    expect(view.getByText('Your decrypted file has been downloaded.')).toBeTruthy();
    expect(window.open).toHaveBeenCalledTimes(1);
    expect(postedCommands.map((c) => c.cmd)).toEqual([
      'CHECK_FILE',
      'TEST_SYMMETRIC_DECRYPTION',
      'TEST_SYMMETRIC_DECRYPTION',
      'PREPARE_FILE_NAME_DECRYPTION',
      'INIT_SYMMETRIC_DECRYPTION',
    ]);

    fireEvent.click(view.getByRole('button', { name: 'Decrypt more files' }));

    await waitFor(() => {
      expect(view.getByRole('heading', { name: 'Choose files' })).toBeTruthy();
    });
    expect(useDecryptionFileStore.getState().files).toEqual([]);
    expect(useDecryptionStore.getState().password).toBe('');
  });

  test('runs asymmetric decryption flow with private key validation and multi-chunk progression', async () => {
    const keys = generateAsymmetricKeys();
    const otherKeys = generateAsymmetricKeys();

    const { postedCommands } = installMockServiceWorker((cmd, reply) => {
      switch (cmd.cmd) {
        case 'CHECK_FILE':
          reply('ASYMMETRIC_FILE');
          break;
        case 'TEST_ASYMMETRIC_DECRYPTION':
          reply(cmd.secretKey === keys.secretKey ? 'DECRYPTION_TEST_PASSED' : 'WRONG_SECRET_KEY');
          break;
        case 'PREPARE_FILE_NAME_DECRYPTION':
          reply('FILE_PREPARED_DECRYPTION');
          break;
        case 'INIT_ASYMMETRIC_DECRYPTION':
          reply('DECRYPTION_FINISHED');
          break;
        default:
          break;
      }
    });

    const view = render(<DecryptionTab />);
    const file = buildEncryptedFile('asymmetric', 'archive.pslpts', 'zip');
    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([file]);
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByRole('heading', { name: 'Enter private key' })).toBeTruthy();
    });

    const keyInput = view.getByLabelText('Your private key') as HTMLInputElement;
    expect(keyInput.type).toBe('password');

    fireEvent.input(keyInput, { target: { value: 'not-a-valid-key' } });
    await waitFor(() => {
      expect(
        view.getByText(
          'Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .private file.',
        ),
      ).toBeTruthy();
    });
    expect((view.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(true);

    fireEvent.input(keyInput, { target: { value: otherKeys.secretKey } });
    await waitFor(() => {
      expect(view.getByText('Valid MLKEM1024-P384 private key')).toBeTruthy();
    });

    fireEvent.click(view.getByRole('button', { name: 'Show private key' }));
    expect(keyInput.type).toBe('text');

    fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(view.getByText('Wrong private key.')).toBeTruthy();
    });

    fireEvent.input(keyInput, { target: { value: keys.secretKey } });
    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByRole('heading', { name: 'Review' })).toBeTruthy();
    });
    expect(view.getByText('archive.zip')).toBeTruthy();
    expect(
      view.getByText('Public key decryption (ML-KEM-1024 + P-384 + XChaCha20-Poly1305)'),
    ).toBeTruthy();

    fireEvent.click(view.getByRole('button', { name: 'Decrypt and download' }));

    await waitFor(() => {
      expect(view.getByText('Decryption complete')).toBeTruthy();
    });
    expect(postedCommands.map((c) => c.cmd)).toEqual([
      'CHECK_FILE',
      'TEST_ASYMMETRIC_DECRYPTION',
      'TEST_ASYMMETRIC_DECRYPTION',
      'PREPARE_FILE_NAME_DECRYPTION',
      'INIT_ASYMMETRIC_DECRYPTION',
    ]);
  });

  test('reports invalid files, unsupported versions, and mixed encryption methods on CHECK_FILE', async () => {
    const repliesQueue: SwReply[] = [
      'INVALID_FILE',
      'UNSUPPORTED_FILE_VERSION',
      'SYMMETRIC_FILE',
      'ASYMMETRIC_FILE',
    ];
    installMockServiceWorker((cmd, reply) => {
      if (cmd.cmd === 'CHECK_FILE') {
        reply(repliesQueue.shift() ?? 'INVALID_FILE');
      }
    });

    const view = render(<DecryptionTab />);
    const fileA = buildEncryptedFile('symmetric', 'first.pslpts', 'txt');
    const fileB = buildEncryptedFile('asymmetric', 'second.pslpts', 'txt');

    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([fileA]);
    });
    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(view.getByText('This file was encrypted with an unsupported version.')).toBeTruthy();
    });

    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([fileB]);
    });
    await waitFor(() => {
      expect(view.queryByText('This file was encrypted with an unsupported version.')).toBeNull();
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(
        view.getByText('Files encrypted with different methods cannot be decrypted together.'),
      ).toBeTruthy();
    });
  });

  test('shows error and allows retry when decryption fails during download', async () => {
    let initCalls = 0;
    installMockServiceWorker((cmd, reply) => {
      switch (cmd.cmd) {
        case 'CHECK_FILE':
          reply('SYMMETRIC_FILE');
          break;
        case 'TEST_SYMMETRIC_DECRYPTION':
          reply('DECRYPTION_TEST_PASSED');
          break;
        case 'PREPARE_FILE_NAME_DECRYPTION':
          reply('FILE_PREPARED_DECRYPTION');
          break;
        case 'INIT_SYMMETRIC_DECRYPTION':
          initCalls += 1;
          reply(initCalls === 1 ? 'DECRYPTION_FAILED' : 'DECRYPTION_FINISHED');
          break;
        default:
          break;
      }
    });

    const view = render(<DecryptionTab />);
    const file = buildEncryptedFile('symmetric', 'corrupt.pslpts', 'txt');
    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([file]);
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(view.getByLabelText('Password')).toBeTruthy();
    });

    fireEvent.input(view.getByLabelText('Password'), { target: { value: 'secret-123' } });
    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByRole('button', { name: 'Decrypt and download' })).toBeTruthy();
    });

    fireEvent.click(view.getByRole('button', { name: 'Decrypt and download' }));
    await waitFor(() => {
      expect(view.getByText('Decryption failed')).toBeTruthy();
      expect(
        view.getByText('Decryption failed. The file may be corrupted or tampered with.'),
      ).toBeTruthy();
    });

    fireEvent.click(view.getByRole('button', { name: 'Retry decryption' }));
    await waitFor(() => {
      expect(view.getByText('Decryption complete')).toBeTruthy();
    });
  });

  test('loads private key from a .private file and rejects oversized key files', async () => {
    const keys = generateAsymmetricKeys();
    installMockServiceWorker((cmd, reply) => {
      if (cmd.cmd === 'CHECK_FILE') reply('ASYMMETRIC_FILE');
    });

    const view = render(<DecryptionTab />);
    const file = buildEncryptedFile('asymmetric', 'doc.pslpts', 'txt');
    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([file]);
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(view.getByLabelText('Your private key')).toBeTruthy();
    });

    const keyFileInput = view.container.querySelector(
      '#dec-private-key-input-file',
    ) as HTMLInputElement;
    const oversizedFile = new File(['x'.repeat(6000)], 'huge.private', { type: 'text/plain' });
    fireEvent.change(keyFileInput, { target: { files: [oversizedFile] } });

    await waitFor(() => {
      expect(view.getByText('Key file is too large (max 5KB).')).toBeTruthy();
    });

    const validKeyFile = new File([`${keys.secretKey}\n`], 'key.private', { type: 'text/plain' });
    fireEvent.change(keyFileInput, { target: { files: [validKeyFile] } });

    await waitFor(() => {
      expect(view.getByText('Valid MLKEM1024-P384 private key')).toBeTruthy();
    });
    expect((view.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(false);
  });

  test('decrypts multiple files sequentially and displays all decrypted names', async () => {
    const { postedCommands } = installMockServiceWorker((cmd, reply) => {
      switch (cmd.cmd) {
        case 'CHECK_FILE':
          reply('SYMMETRIC_FILE');
          break;
        case 'TEST_SYMMETRIC_DECRYPTION':
          reply('DECRYPTION_TEST_PASSED');
          break;
        case 'PREPARE_FILE_NAME_DECRYPTION':
          reply('FILE_PREPARED_DECRYPTION');
          break;
        case 'INIT_SYMMETRIC_DECRYPTION':
          reply('DECRYPTION_FINISHED');
          break;
        default:
          break;
      }
    });

    const view = render(<DecryptionTab />);
    const fileA = buildEncryptedFile('symmetric', 'photo.pslpts', 'png');
    const fileB = buildEncryptedFile('symmetric', 'notes.pslpts', 'md');

    await act(async () => {
      useDecryptionFileStore.getState().controller.addFiles([fileA, fileB]);
    });

    fireEvent.click(view.getByRole('button', { name: 'Next' }));
    await waitFor(() => {
      expect(view.getByLabelText('Password')).toBeTruthy();
    });

    fireEvent.input(view.getByLabelText('Password'), { target: { value: 'shared-pass' } });
    fireEvent.click(view.getByRole('button', { name: 'Next' }));

    await waitFor(() => {
      expect(view.getByText('2 files ready to decrypt')).toBeTruthy();
    });
    expect(view.getByText('photo.png')).toBeTruthy();
    expect(view.getByText('notes.md')).toBeTruthy();

    fireEvent.click(view.getByRole('button', { name: 'Decrypt and download' }));

    await waitFor(
      () => {
        expect(view.getByText('All 2 decrypted files have been downloaded.')).toBeTruthy();
      },
      { timeout: 3000 },
    );
    expect(window.open).toHaveBeenCalledTimes(2);
    expect(postedCommands.map((c) => c.cmd)).toEqual([
      'CHECK_FILE',
      'CHECK_FILE',
      'TEST_SYMMETRIC_DECRYPTION',
      'TEST_SYMMETRIC_DECRYPTION',
      'PREPARE_FILE_NAME_DECRYPTION',
      'INIT_SYMMETRIC_DECRYPTION',
      'PREPARE_FILE_NAME_DECRYPTION',
      'INIT_SYMMETRIC_DECRYPTION',
    ]);
  });
});
