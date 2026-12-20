import './dom-setup';
import { afterEach, beforeEach, describe, expect, mock, test } from 'bun:test';
import { act, cleanup, fireEvent, render, renderHook, waitFor } from '@testing-library/react';
import { CHUNK_SIZE } from '@/lib/constants';
import {
  generateAsymmetricKeys,
  generateSigningKeys,
  validateRemotePublicKey,
  validateSecretKey,
  validateSigningPublicKey,
  validateSigningSecretKey,
} from '@/lib/crypto';
import { useEncryptionFlow } from '@/lib/hooks/use-encryption-flow';
import { useEncryptionStore, useFileStore } from '@/lib/store';
import { formatKeyToPem, PEM_MIME_TYPE } from '@/lib/utils';
import { loadPasswordEvaluator } from '@/lib/zxcvbn';
import {
  createFailingFile,
  createFile,
  createVirtualLargeFile,
  FakeServiceWorker,
  installMockServiceWorker,
  mockBlobDownloads,
  mockClipboard,
  mockDownloadIframes,
  removeServiceWorkerSupport,
  resetAllStores,
  screen,
  selectFilesInInput,
  setInputValue,
} from './helpers/tab-test-utils';
import EncryptionTab from '@/components/encryption-tab';
import EtDownloadSection from '@/components/et-download-section';

import type { MockServiceWorkerHarness } from './helpers/tab-test-utils';

const VALID_PASSWORD = 'correct-horse-battery-staple!';
const { publicKey: VALID_PUBLIC_KEY, secretKey: VALID_SECRET_KEY } = generateAsymmetricKeys();
const { publicKey: VALID_SIGNING_PUBLIC_KEY, secretKey: VALID_SIGNING_SECRET_KEY } =
  generateSigningKeys();

let sw: MockServiceWorkerHarness;
let downloadMock: ReturnType<typeof mockDownloadIframes>;
let clipboardMock: ReturnType<typeof mockClipboard>;

beforeEach(() => {
  resetAllStores();
  sw = installMockServiceWorker();
  downloadMock = mockDownloadIframes();
  clipboardMock = mockClipboard();
});

afterEach(() => {
  cleanup();
  resetAllStores();
  sw.restore();
  downloadMock.restore();
  clipboardMock.restore();
});

function getDropzoneFileInput(container: HTMLElement): HTMLInputElement {
  const input = container.querySelector('input[type="file"]') as HTMLInputElement | null;
  if (!input) throw new Error('Expected dropzone file input');
  return input;
}

function advanceToKeyStep(
  container: HTMLElement,
  files: File[] = [createFile('secret.txt', 'abc')],
) {
  const input = getDropzoneFileInput(container);
  selectFilesInInput(input, files);
  fireEvent.click(screen.getByRole('button', { name: 'Start encryption' }));
}

function advanceToReviewStepWithPassword(
  container: HTMLElement,
  files: File[] = [createFile('secret.txt', 'abc')],
  password = VALID_PASSWORD,
) {
  advanceToKeyStep(container, files);
  const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
  setInputValue(passwordInput, password);
  fireEvent.click(screen.getByRole('button', { name: 'Next' }));
}

function getPublicKeyInput(): HTMLInputElement {
  return screen.getByLabelText("Recipient's public key") as HTMLInputElement;
}

function advanceToReviewStepWithPublicKey(
  container: HTMLElement,
  files: File[] = [createFile('secret.txt', 'abc')],
  publicKey = VALID_PUBLIC_KEY,
) {
  advanceToKeyStep(container, files);
  fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));
  const keyInput = getPublicKeyInput();
  setInputValue(keyInput, publicKey);
  fireEvent.click(screen.getByRole('button', { name: 'Next' }));
}

describe('EncryptionTab — Step 0: File selection (EtFileSection)', () => {
  test('renders initial empty state with disabled Start encryption button and no Reset button', () => {
    render(<EncryptionTab />);

    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(screen.getByText('Drop, browse, or paste a file')).toBeTruthy();
    expect(screen.getByText('Files never leave your device')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Browse Files' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Reset' })).toBeNull();
    expect(screen.queryByRole('list', { name: 'Files' })).toBeNull();

    const startBtn = screen.getByRole('button', { name: 'Start encryption' }) as HTMLButtonElement;
    expect(startBtn.disabled).toBe(true);
  });

  test('attaching single and multiple files updates store, displays list, and enables Start encryption', () => {
    const { container } = render(<EncryptionTab />);
    const input = getDropzoneFileInput(container);

    const fileA = createFile('report.pdf', 'a'.repeat(2048));
    const fileB = createFile('notes.txt', 'hello');
    selectFilesInInput(input, [fileA, fileB]);

    expect(useFileStore.getState().files.map((f) => f.name)).toEqual(['report.pdf', 'notes.txt']);
    expect(screen.getByText('report.pdf')).toBeTruthy();
    expect(screen.getByText('notes.txt')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Reset' })).toBeTruthy();

    const startBtn = screen.getByRole('button', { name: 'Start encryption' }) as HTMLButtonElement;
    expect(startBtn.disabled).toBe(false);
  });

  test('removing an individual file updates the list and disables Start encryption when last file is removed', async () => {
    const { container } = render(<EncryptionTab />);
    const input = getDropzoneFileInput(container);
    selectFilesInInput(input, [createFile('first.txt', '111'), createFile('second.txt', '222')]);

    const removeButtons = container.querySelectorAll('[data-slot="file-input-item-remove"]');
    expect(removeButtons.length).toBe(2);

    fireEvent.click(removeButtons[0]!);
    expect(useFileStore.getState().files.map((f) => f.name)).toEqual(['second.txt']);
    expect(screen.queryByText('first.txt')).toBeNull();
    expect(screen.getByText('second.txt')).toBeTruthy();

    const remainingRemove = container.querySelector('[data-slot="file-input-item-remove"]');
    expect(remainingRemove).not.toBeNull();
    fireEvent.click(remainingRemove!);

    expect(useFileStore.getState().files).toEqual([]);
    expect(
      (screen.getByRole('button', { name: 'Start encryption' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(screen.queryByRole('button', { name: 'Reset' })).toBeNull();
    await waitFor(() => {
      expect(Boolean(screen.queryByRole('list', { name: 'Files' }))).toBe(false);
    });
  });

  test('Reset button clears all selected files and disables Start encryption', async () => {
    const { container } = render(<EncryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [
      createFile('a.txt', '1'),
      createFile('b.txt', '2'),
    ]);

    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));

    expect(useFileStore.getState().files).toEqual([]);
    expect(screen.queryByRole('button', { name: 'Reset' })).toBeNull();
    expect(
      (screen.getByRole('button', { name: 'Start encryption' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    await waitFor(() => {
      expect(Boolean(screen.queryByRole('list', { name: 'Files' }))).toBe(false);
    });
  });

  test('Start encryption transitions to Step 1 (Choose encryption)', () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);

    expect(screen.getByRole('heading', { level: 2, name: 'Choose encryption' })).toBeTruthy();
  });
});

describe('EncryptionTab — Step 1: Method selection & Password mode (EtKeySectionPassword)', () => {
  test('defaults to Password method, enforces 12-character minimum, and evaluates password strength', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);

    const passwordRadio = screen.getByRole('radio', { name: /Password/i });
    const publicKeyRadio = screen.getByRole('radio', { name: /Public key/i });
    expect(passwordRadio.getAttribute('aria-checked')).toBe('true');
    expect(publicKeyRadio.getAttribute('aria-checked')).toBe('false');

    expect(
      screen.getByText('Choose a strong password of at least 12 characters, or generate one.'),
    ).toBeTruthy();
    expect(screen.queryByRole('meter')).toBeNull();

    const nextBtn = screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement;
    expect(nextBtn.disabled).toBe(true);

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    expect(passwordInput.type).toBe('password');

    setInputValue(passwordInput, 'aaaaaaaaaaa');
    expect(useEncryptionStore.getState().password).toBe('aaaaaaaaaaa');
    expect(nextBtn.disabled).toBe(true);
    expect(screen.getByRole('meter')).toBeTruthy();

    await waitFor(() => {
      expect(screen.getByText(/bits ·/)).toBeTruthy();
    });
    expect(screen.getByText('Very weak')).toBeTruthy();

    setInputValue(passwordInput, 'aaaaaaaaaaaa');
    expect(nextBtn.disabled).toBe(false);

    setInputValue(passwordInput, 'X9#mK2$pQ7!vL4@nR8&wZ5*cB3%fJ6');
    await waitFor(() => {
      expect(screen.getByText('Very strong')).toBeTruthy();
    });
  });

  test('toggles password visibility between masked and plain text', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    await act(async () => {
      await loadPasswordEvaluator();
    });

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    const toggleBtn = screen.getByRole('button', { name: 'Show password' });

    expect(passwordInput.type).toBe('password');
    fireEvent.click(toggleBtn);
    expect(passwordInput.type).toBe('text');
    fireEvent.click(toggleBtn);
    expect(passwordInput.type).toBe('password');
  });

  test('Generate strong password populates 30-char password, reveals input, and enables Next', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    const generateBtn = screen.getByRole('button', { name: 'Generate strong password' });

    fireEvent.click(generateBtn);
    const firstPassword = useEncryptionStore.getState().password;
    expect(firstPassword.length).toBe(30);
    expect(passwordInput.value).toBe(firstPassword);
    expect(passwordInput.type).toBe('text');
    expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    await waitFor(() => {
      expect(screen.getByText(/bits ·/)).toBeTruthy();
    });

    fireEvent.click(generateBtn);
    const secondPassword = useEncryptionStore.getState().password;
    expect(secondPassword.length).toBe(30);
    expect(secondPassword).not.toBe(firstPassword);
  });

  test('switching between Password and Public key persists entered credentials in store', () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);

    setInputValue(screen.getByLabelText('Password') as HTMLInputElement, VALID_PASSWORD);
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));

    expect(useEncryptionStore.getState().encryptionMethod).toBe('publicKey');
    expect(getPublicKeyInput()).toBeTruthy();

    setInputValue(getPublicKeyInput(), VALID_PUBLIC_KEY);

    fireEvent.click(screen.getByRole('radio', { name: /Password/i }));
    expect(useEncryptionStore.getState().encryptionMethod).toBe('passwordKey');
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe(VALID_PASSWORD);

    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));
    expect(getPublicKeyInput().value).toBe(VALID_PUBLIC_KEY);
  });

  test('supports keyboard arrow navigation on encryption method RadioGroup', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    await act(async () => {
      await loadPasswordEvaluator();
    });

    const passwordRadio = screen.getByRole('radio', { name: /Password/i });
    passwordRadio.focus();
    fireEvent.keyDown(passwordRadio, { key: 'ArrowRight' });
    expect(useEncryptionStore.getState().encryptionMethod).toBe('publicKey');

    const publicKeyRadio = screen.getByRole('radio', { name: /Public key/i });
    fireEvent.keyDown(publicKeyRadio, { key: 'ArrowLeft' });
    expect(useEncryptionStore.getState().encryptionMethod).toBe('passwordKey');
    await act(async () => {
      await loadPasswordEvaluator();
    });
  });

  test('Back button returns to Step 0 while preserving selected files', () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container, [createFile('keep-me.bin', 'payload')]);

    fireEvent.click(screen.getByRole('button', { name: 'Back' }));

    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(screen.getByText('keep-me.bin')).toBeTruthy();
    expect(useFileStore.getState().files).toHaveLength(1);
  });
});

describe('EncryptionTab — Step 1: Public key mode & KeyPairGeneration', () => {
  test('validates public key format, trims whitespace, rejects invalid/secret keys, and supports Clear', () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));

    const keyInput = getPublicKeyInput();
    const nextBtn = screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement;

    expect(
      screen.getByText(
        'Only the holder of the matching private key will be able to decrypt these files.',
      ),
    ).toBeTruthy();
    expect(nextBtn.disabled).toBe(true);
    expect(screen.queryByRole('button', { name: 'Clear public key' })).toBeNull();

    // Invalid string
    setInputValue(keyInput, 'not-a-valid-key');
    expect(keyInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      screen.getByText(
        'Invalid public key. Paste a valid MLKEM1024-P384 public key or load a .pem file.',
      ),
    ).toBeTruthy();
    expect(nextBtn.disabled).toBe(true);

    // Secret key (raw or PEM) pasted in place of public key must be rejected
    setInputValue(keyInput, VALID_SECRET_KEY);
    expect(keyInput.getAttribute('aria-invalid')).toBe('true');
    expect(nextBtn.disabled).toBe(true);

    setInputValue(keyInput, formatKeyToPem(VALID_SECRET_KEY, 'private'));
    expect(keyInput.getAttribute('aria-invalid')).toBe('true');
    expect(nextBtn.disabled).toBe(true);

    // Valid PEM public key (including single-line newline-stripped PEM) normalizes to raw Base64
    setInputValue(keyInput, formatKeyToPem(VALID_PUBLIC_KEY, 'public').replace(/\r?\n/g, ''));
    expect(useEncryptionStore.getState().publicKey).toBe(VALID_PUBLIC_KEY);
    expect(keyInput.getAttribute('aria-invalid')).toBe('false');
    expect(screen.getByText('Valid public key')).toBeTruthy();
    expect(nextBtn.disabled).toBe(false);

    // Valid public key padded with whitespace
    setInputValue(keyInput, `  ${VALID_PUBLIC_KEY}\n`);
    expect(keyInput.getAttribute('aria-invalid')).toBe('false');
    expect(screen.getByText('Valid public key')).toBeTruthy();
    expect(nextBtn.disabled).toBe(false);

    // Clear button resets key and disables Next
    const clearBtn = screen.getByRole('button', { name: 'Clear public key' });
    fireEvent.click(clearBtn);
    expect(useEncryptionStore.getState().publicKey).toBe('');
    expect(keyInput.value).toBe('');
    expect(nextBtn.disabled).toBe(true);
    expect(screen.queryByRole('button', { name: 'Clear public key' })).toBeNull();
  });

  test('loads .public key file, enforces 5KB size cap, and handles unreadable key files', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));

    const keyFileInput = container.querySelector('#public-key-input-file') as HTMLInputElement;
    expect(keyFileInput).not.toBeNull();
    const clickSpy = mock(() => {});
    keyFileInput.click = clickSpy;
    fireEvent.click(screen.getByRole('button', { name: 'Load public key from file' }));
    expect(clickSpy).toHaveBeenCalledTimes(1);

    // Oversized file (> 5000 bytes)
    const tooLarge = createFile('huge.public', 'A'.repeat(5001));
    selectFilesInInput(keyFileInput, [tooLarge]);
    await waitFor(() => {
      expect(screen.getByText('Key file is too large (max 5KB).')).toBeTruthy();
    });
    expect(useEncryptionStore.getState().publicKey).toBe('');

    // Unreadable file
    const failingFile = createFailingFile('broken.public', 128, new Error('IO error'));
    selectFilesInInput(keyFileInput, [failingFile]);
    await waitFor(() => {
      expect(screen.getByText('Could not read the selected key file.')).toBeTruthy();
    });

    // Valid RFC 7468 .pem file extracts raw Base64 into store and validates
    const validPemFile = createFile('key.public.pem', formatKeyToPem(VALID_PUBLIC_KEY, 'public'));
    selectFilesInInput(keyFileInput, [validPemFile]);
    await waitFor(() => {
      expect(useEncryptionStore.getState().publicKey).toBe(VALID_PUBLIC_KEY);
    });
    expect(screen.getByText('Valid public key')).toBeTruthy();
    expect(screen.queryByText('Could not read the selected key file.')).toBeNull();
    expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Private key .pem file is rejected in public key input
    const wrongPemFile = createFile('key.private.pem', formatKeyToPem(VALID_SECRET_KEY, 'private'));
    selectFilesInInput(keyFileInput, [wrongPemFile]);
    await waitFor(() => {
      expect(
        screen.getByText(
          'Invalid public key. Paste a valid MLKEM1024-P384 public key or load a .pem file.',
        ),
      ).toBeTruthy();
    });

    // Legacy raw Base64 .public file (under 5KB) clears error and populates trimmed key
    const validFile = createFile('recipient.public', `  ${VALID_PUBLIC_KEY}\r\n`);
    selectFilesInInput(keyFileInput, [validFile]);
    await waitFor(() => {
      expect(useEncryptionStore.getState().publicKey).toBe(VALID_PUBLIC_KEY);
    });
    expect(screen.getByText('Valid public key')).toBeTruthy();
    expect(screen.queryByText('Could not read the selected key file.')).toBeNull();
    expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Exact 5000-byte file is accepted by size guard (shows invalid format instead of too large)
    const exactBoundaryFile = createFile('boundary.public', 'X'.repeat(5000));
    selectFilesInInput(keyFileInput, [exactBoundaryFile]);
    await waitFor(() => {
      expect(screen.queryByText('Key file is too large (max 5KB).')).toBeNull();
      expect(
        screen.getByText(
          'Invalid public key. Paste a valid MLKEM1024-P384 public key or load a .pem file.',
        ),
      ).toBeTruthy();
    });
  });

  test('KeyPairGeneration toggles open/close, generates valid keys, copies to clipboard, and downloads files', async () => {
    const downloadsMock = mockBlobDownloads();
    try {
      const { container } = render(<EncryptionTab />);
      advanceToKeyStep(container);
      fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));

      const cardHeading = screen.getByText('Public/private key pair generation');
      const cardEl = cardHeading.closest('[aria-hidden]') as HTMLElement;
      expect(cardEl.hidden).toBe(true);
      expect(cardEl.getAttribute('aria-hidden')).toBe('true');

      fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
      expect(cardEl.hidden).toBe(false);
      expect(cardEl.getAttribute('aria-hidden')).toBe('false');

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Generate key pair' }));
      });

      const pubInput = container.querySelector('#generatedPublicKey') as HTMLInputElement;
      const privInput = container.querySelector('#generatedPrivateKey') as HTMLInputElement;
      expect(pubInput.value.length).toBeGreaterThan(0);
      expect(privInput.value.length).toBeGreaterThan(0);
      expect(validateRemotePublicKey(pubInput.value)).toBeDefined();
      expect(validateSecretKey(privInput.value)).toBeDefined();
      expect(useEncryptionStore.getState().publicKey).toBe(pubInput.value);
      expect(screen.getByRole('button', { name: 'Generate another pair' })).toBeTruthy();
      expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(
        false,
      );

      // Copy generated keys by clicking inputs
      fireEvent.click(pubInput);
      fireEvent.click(privInput);
      expect(clipboardMock.written).toEqual([pubInput.value, privInput.value]);

      // Download generated public & private key files in RFC 7468 PEM format with application/x-pem-file MIME
      fireEvent.click(screen.getByRole('button', { name: 'Download public key' }));
      fireEvent.click(screen.getByRole('button', { name: 'Download private key' }));
      expect(downloadsMock.downloads).toHaveLength(2);
      expect(downloadsMock.downloads[0]!.filename).toBe('key.public.pem');
      expect(downloadsMock.downloads[0]!.blob.type).toBe(PEM_MIME_TYPE);
      expect(await downloadsMock.downloads[0]!.blob.text()).toBe(
        formatKeyToPem(pubInput.value, 'public'),
      );
      expect(downloadsMock.downloads[1]!.filename).toBe('key.private.pem');
      expect(downloadsMock.downloads[1]!.blob.type).toBe(PEM_MIME_TYPE);
      expect(await downloadsMock.downloads[1]!.blob.text()).toBe(
        formatKeyToPem(privInput.value, 'private'),
      );

      // Generate another pair replaces both keys with distinct values
      const prevPub = pubInput.value;
      const prevPriv = privInput.value;
      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Generate another pair' }));
      });
      expect(pubInput.value).not.toBe(prevPub);
      expect(privInput.value).not.toBe(prevPriv);
      expect(useEncryptionStore.getState().publicKey).toBe(pubInput.value);

      // Close panel
      fireEvent.click(screen.getByRole('button', { name: 'Close' }));
      expect(cardEl.hidden).toBe(true);
    } finally {
      downloadsMock.restore();
    }
  });
});

describe('EncryptionTab — Step 2: Review & Encryption Flow (EtDownloadSection + useEncryptionFlow)', () => {
  test('Review displays encrypted filenames, total size, and method label for single and multiple files', () => {
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [
      createFile('document.pdf', 'x'.repeat(1024)),
      createFile('README', 'y'.repeat(512)),
      createFile('archive.tar.gz', 'z'.repeat(256)),
    ]);

    expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
    expect(screen.getByText('3 files ready to encrypt')).toBeTruthy();
    expect(
      screen.getByText('Password-based encryption (Argon2id + XChaCha20-Poly1305)'),
    ).toBeTruthy();

    const list = screen.getByRole('list', { name: 'Files to encrypt' });
    expect(list.textContent).toContain('document.pslpts');
    expect(list.textContent).toContain('README.pslpts');
    expect(list.textContent).toContain('archive.tar.pslpts');

    cleanup();
    resetAllStores();

    const { container: c2 } = render(<EncryptionTab />);
    advanceToReviewStepWithPublicKey(c2, [createFile('single.png', '1234')]);
    expect(screen.getByText('File is ready')).toBeTruthy();
    expect(
      screen.getByText('Public key encryption (ML-KEM-1024 + P-384 + XChaCha20-Poly1305)'),
    ).toBeTruthy();
    expect(screen.getByRole('list', { name: 'Files to encrypt' }).textContent).toContain(
      'single.pslpts',
    );
  });

  test('executes full single-chunk symmetric encryption flow, copies password, and resets on Encrypt more files', async () => {
    const payload = new Uint8Array([10, 20, 30, 40, 50]);
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('secret.txt', payload)], VALID_PASSWORD);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    const prep = await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    expect(prep.command).toEqual({
      cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
      filename: 'secret.txt',
    });

    const encryptBtn = screen.getByRole('button', { name: 'Encrypting…' }) as HTMLButtonElement;
    expect(encryptBtn.disabled).toBe(true);
    expect(encryptBtn.getAttribute('aria-busy')).toBe('true');
    expect((screen.getByRole('button', { name: 'Back' }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('Encrypting secret.txt')).toBeTruthy();
    expect(screen.getByText('Working…')).toBeTruthy();
    expect(screen.getByText('Do not close this page until the download finishes.')).toBeTruthy();

    // Double-click while encrypting does not start a second run
    fireEvent.click(encryptBtn);
    expect(sw.posted).toHaveLength(1);

    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');

    const init = await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
    expect(downloadMock.calls).toHaveLength(1);
    expect(downloadMock.calls[0]!.url).toMatch(/^\/file\?download=[0-9a-f-]{36}$/);
    expect(downloadMock.calls[0]!.iframe.hidden).toBe(true);

    expect(init.command.password).toBe(VALID_PASSWORD);
    expect(init.command.last).toBe(true);
    expect(init.command.chunk).toBeInstanceOf(ArrayBuffer);
    expect(new Uint8Array(init.command.chunk as ArrayBuffer)).toEqual(payload);
    expect(init.transfer).toEqual([init.command.chunk]);

    // Unrelated SW replies are ignored during active run
    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Encrypting secret.txt')).toBeTruthy();

    sw.dispatchReply('ENCRYPTION_FINISHED');

    expect(screen.getByText('Encryption complete')).toBeTruthy();
    expect(screen.getByText('Your encrypted file has been downloaded.')).toBeTruthy();
    expect(
      screen.getByText('Share the password with the recipient through a separate secure channel.'),
    ).toBeTruthy();

    // Copy password button copies, shows transient feedback, and reverts after 1000ms
    const copyBtn = screen.getByRole('button', { name: 'Copy password' });
    fireEvent.click(copyBtn);
    await waitFor(() => {
      expect(clipboardMock.written).toEqual([VALID_PASSWORD]);
      expect(screen.getByRole('button', { name: 'Password copied' })).toBeTruthy();
    });
    await waitFor(
      () => {
        expect(screen.getByRole('button', { name: 'Copy password' })).toBeTruthy();
      },
      { timeout: 1600 },
    );

    // Encrypt more files resets both stores and returns to Step 0
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt more files' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(useFileStore.getState().files).toEqual([]);
    expect(useEncryptionStore.getState().password).toBe('');
    expect(useEncryptionStore.getState().publicKey).toBe('');
    expect(useEncryptionStore.getState().encryptionMethod).toBe('passwordKey');
  });

  test('executes full asymmetric encryption flow, trims public key, and renders public-key completion view', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPublicKey(
      container,
      [createFile('photo.jpg', 'binary-image')],
      `  ${VALID_PUBLIC_KEY}  `,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');

    const init = await sw.waitForCommand('INIT_ASYMMETRIC_ENCRYPTION');
    expect(init.command.remotePublicKey).toBe(VALID_PUBLIC_KEY);
    expect(init.command.last).toBe(true);
    expect(init.transfer).toEqual([init.command.chunk]);

    sw.dispatchReply('ENCRYPTION_FINISHED');

    expect(screen.getByText('Encryption complete')).toBeTruthy();
    expect(screen.getByText('Your encrypted file has been downloaded.')).toBeTruthy();
    expect(screen.getByText(/Only the matching private key can decrypt it\./)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Copy password' })).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt more files' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(useEncryptionStore.getState().encryptionMethod).toBe('passwordKey');
    expect(useEncryptionStore.getState().publicKey).toBe('');
  });

  test('streams multi-chunk files (> 64 MiB) with accurate chunk sizes, last flags, and progress percentages', async () => {
    const tailBytes = 4096;
    const totalSize = CHUNK_SIZE * 2 + tailBytes;
    const largeFile = createVirtualLargeFile('huge-video.mkv', totalSize);

    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [largeFile]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');

    const init = await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
    expect((init.command.chunk as ArrayBuffer).byteLength).toBe(CHUNK_SIZE);
    expect(init.command.last).toBe(false);
    expect(init.transfer).toEqual([init.command.chunk]);

    // Chunk 2: offset = CHUNK_SIZE -> Math.round((1 / 2.00006) * 100) = 50%
    sw.dispatchReply('ENCRYPTION_CONTINUE');
    const proceed1 = await sw.waitForCommand('PROCEED_ENCRYPTION', 2);
    expect((proceed1.command.chunk as ArrayBuffer).byteLength).toBe(CHUNK_SIZE);
    expect(proceed1.command.last).toBe(false);
    expect(proceed1.transfer).toEqual([proceed1.command.chunk]);
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('50');

    // Chunk 3 (final): offset = 2 * CHUNK_SIZE -> clamped to 99%
    sw.dispatchReply('ENCRYPTION_CONTINUE');
    const proceed2 = await sw.waitForCommand('PROCEED_ENCRYPTION', 3);
    expect((proceed2.command.chunk as ArrayBuffer).byteLength).toBe(tailBytes);
    expect(proceed2.command.last).toBe(true);
    expect(proceed2.transfer).toEqual([proceed2.command.chunk]);
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('99');

    sw.dispatchReply('ENCRYPTION_FINISHED');
    expect(screen.getByText('Encryption complete')).toBeTruthy();
  });

  test('encrypts 0-byte empty files with last: true and empty ArrayBuffer', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('empty.txt', '')]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');

    const init = await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
    expect((init.command.chunk as ArrayBuffer).byteLength).toBe(0);
    expect(init.command.last).toBe(true);

    sw.dispatchReply('ENCRYPTION_FINISHED');
    expect(screen.getByText('Encryption complete')).toBeTruthy();
  });

  test('encrypts multiple files sequentially with 500ms inter-file delay and pluralized completion message', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPublicKey(container, [
      createFile('one.txt', '111'),
      createFile('two.txt', '222'),
    ]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    const prep1 = await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION', 0);
    expect(prep1.command.filename).toBe('one.txt');
    expect(screen.getByRole('button', { name: 'Encrypting 1/2…' })).toBeTruthy();
    expect(screen.getByText('Encrypting 1/2: one.txt')).toBeTruthy();

    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_ASYMMETRIC_ENCRYPTION', 1);
    sw.dispatchReply('ENCRYPTION_FINISHED');

    // Immediately after file 1 finishes, progress shows 100% and file 2 is queued after 500ms
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('100');
    expect(sw.posted).toHaveLength(2);

    const prep2 = await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION', 2, 2000);
    expect(prep2.command.filename).toBe('two.txt');
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Encrypting 2/2…' })).toBeTruthy();
      expect(screen.getByText('Encrypting 2/2: two.txt')).toBeTruthy();
    });

    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_ASYMMETRIC_ENCRYPTION', 3);
    expect(downloadMock.calls).toHaveLength(2);
    expect(downloadMock.calls[0]!.url).not.toBe(downloadMock.calls[1]!.url);
    expect(downloadMock.calls[0]!.iframe.isConnected).toBe(false);
    expect(downloadMock.calls[1]!.iframe.isConnected).toBe(true);

    sw.dispatchReply('ENCRYPTION_FINISHED');

    expect(screen.getByText('Encryption complete')).toBeTruthy();
    expect(screen.getByText('All 2 encrypted files have been downloaded.')).toBeTruthy();
    expect(screen.getByText(/Only the matching private key can decrypt them\./)).toBeTruthy();
  });

  test('uses event.source worker when provided and falls back to getActiveServiceWorker when source is null', async () => {
    const sourcePosts: unknown[] = [];
    const customSource = new FakeServiceWorker((entry) => sourcePosts.push(entry.command));

    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('src.txt', 'data')]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');

    sw.dispatchReply('FILE_PREPARED_ENCRYPTION', {
      source: customSource as unknown as ServiceWorker,
    });
    await waitFor(() => {
      expect(sourcePosts).toHaveLength(1);
    });
    expect((sourcePosts[0] as { cmd: string }).cmd).toBe('INIT_SYMMETRIC_ENCRYPTION');

    // Fallback when event.source is null
    sw.dispatchReply('ENCRYPTION_CONTINUE', { omitSource: true });
    const proceed = await sw.waitForCommand('PROCEED_ENCRYPTION');
    expect(proceed.worker).toBe(sw.activeWorker);
  });

  test('waits for controllerchange when navigator.serviceWorker.controller is initially null', async () => {
    sw.setController(null, false);

    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('wait.txt', 'ok')]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await waitFor(() => {
      expect(sw.listenerCount('controllerchange')).toBe(1);
    });
    expect(sw.posted).toHaveLength(0);

    sw.setController(sw.activeWorker, true);
    const prep = await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    expect(prep.command.filename).toBe('wait.txt');
  });

  test('sends periodic PING keep-alive while encrypting and stops interval on completion', async () => {
    const intervals: Array<{ cb: () => void; ms: number; cleared: boolean }> = [];
    const origSetInterval = globalThis.setInterval;
    const origClearInterval = globalThis.clearInterval;

    globalThis.setInterval = ((cb: () => void, ms: number) => {
      const record = { cb, ms, cleared: false };
      intervals.push(record);
      return intervals.length as unknown as ReturnType<typeof setInterval>;
    }) as typeof setInterval;

    globalThis.clearInterval = ((id: ReturnType<typeof setInterval>) => {
      const idx = (id as unknown as number) - 1;
      if (intervals[idx]) intervals[idx]!.cleared = true;
    }) as typeof clearInterval;

    try {
      const { container } = render(<EncryptionTab />);
      advanceToReviewStepWithPassword(container, [createFile('ping.txt', 'hello')]);

      fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
      await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');

      const pingTimer = intervals.find((item) => item.ms === 15_000);
      expect(pingTimer).toBeDefined();
      expect(pingTimer!.cleared).toBe(false);

      pingTimer!.cb();
      const ping = await sw.waitForCommand('PING');
      expect(ping.command).toEqual({ cmd: 'PING' });

      sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
      await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
      sw.dispatchReply('ENCRYPTION_FINISHED');

      expect(pingTimer!.cleared).toBe(true);
    } finally {
      globalThis.setInterval = origSetInterval;
      globalThis.clearInterval = origClearInterval;
    }
  });
});

describe('EncryptionTab — Error handling, retries, guards & unmount cleanup', () => {
  test('handles INVALID_PASSWORD and INVALID_REMOTE_PUBLIC_KEY replies and allows retrying', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('a.txt', 'data')]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('INVALID_PASSWORD');

    expect(screen.getByText('Encryption failed')).toBeTruthy();
    expect(screen.getByText('The encryption password is invalid.')).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Back' }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Retry succeeds
    fireEvent.click(screen.getByRole('button', { name: 'Retry encryption' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION', 1);
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
    sw.dispatchReply('INVALID_REMOTE_PUBLIC_KEY');

    expect(screen.getByText("The recipient's public key is invalid.")).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Retry encryption' })).toBeTruthy();

    // DOWNLOAD_STREAM_ERROR exits encrypting phase, removes iframe, and allows retry
    fireEvent.click(screen.getByRole('button', { name: 'Retry encryption' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION', 3);
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION', 4);
    expect(downloadMock.calls.at(-1)!.iframe.isConnected).toBe(true);

    sw.dispatchReply('DOWNLOAD_STREAM_ERROR');
    expect(
      screen.getByText(
        'Could not start the download stream. Check if your browser or an extension blocked the download, then try again.',
      ),
    ).toBeTruthy();
    expect(downloadMock.calls.at(-1)!.iframe.isConnected).toBe(false);
    expect(screen.getByRole('button', { name: 'Retry encryption' })).toBeTruthy();
  });

  test('reports errors when Service Worker is unsupported, inactive, or fails to become ready', async () => {
    // 1. Inactive worker
    sw.setActive(null);
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('a.txt', 'data')]);
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    await waitFor(() => {
      expect(
        screen.getByText('Service worker is not active. Reload the page and try again.'),
      ).toBeTruthy();
    });

    // 2. Service worker ready rejects
    cleanup();
    sw.restore();
    sw = installMockServiceWorker({ readyError: new Error('SW registration broken') });
    resetAllStores();
    const { container: c2 } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(c2, [createFile('b.txt', 'data')]);
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    await waitFor(() => {
      expect(screen.getByText('SW registration broken')).toBeTruthy();
    });

    // 3. No serviceWorker API in navigator
    cleanup();
    sw.restore();
    const restoreSwProp = removeServiceWorkerSupport();
    try {
      resetAllStores();
      const { container: c3 } = render(<EncryptionTab />);
      advanceToReviewStepWithPassword(c3, [createFile('c.txt', 'data')]);
      fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

      await waitFor(() => {
        expect(screen.getByText('Service Workers are not supported in this browser.')).toBeTruthy();
      });
    } finally {
      restoreSwProp();
      sw = installMockServiceWorker();
    }
  });

  test('reports timeout error when Service Worker controller never takes control', async () => {
    sw.setController(null, false);
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [createFile('no-ctrl.txt', 'data')]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));

    await waitFor(
      () => {
        expect(
          screen.getByText(
            'Service worker is not controlling this tab yet. Do a normal reload and try again.',
          ),
        ).toBeTruthy();
      },
      { timeout: 3500 },
    );
  });

  test('aborts with error when reading initial chunk or subsequent chunk fails', async () => {
    const failingInitial = createFailingFile('broken.bin', 128, new Error('Initial read failed'));
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container, [failingInitial]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');

    await waitFor(() => {
      expect(screen.getByText('Initial read failed')).toBeTruthy();
    });

    cleanup();
    resetAllStores();
    sw.clearPosted();

    const failingSecondChunk = createVirtualLargeFile('partial.bin', CHUNK_SIZE + 1024, {
      failAtOffset: CHUNK_SIZE,
      failError: new Error('Second chunk read failed'),
    });
    const { container: c2 } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(c2, [failingSecondChunk]);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
    sw.dispatchReply('ENCRYPTION_CONTINUE');

    await waitFor(() => {
      expect(screen.getByText('Second chunk read failed')).toBeTruthy();
    });
  });

  test('useEncryptionFlow validates missing files, missing password, and blank public key before posting', () => {
    const { result } = renderHook(() => useEncryptionFlow());

    act(() => {
      result.current.startEncryption();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'No files selected for encryption.',
      returnToKeys: false,
    });

    useFileStore.getState().setFiles([createFile('a.txt', '123')]);
    act(() => {
      result.current.startEncryption();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'Enter a password before encrypting.',
      returnToKeys: true,
    });

    useEncryptionStore.getState().setEncryptionMethod('publicKey');
    useEncryptionStore.getState().setPublicKey('   ');
    act(() => {
      result.current.startEncryption();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: "Enter the recipient's public key before encrypting.",
      returnToKeys: true,
    });
    expect(sw.posted).toHaveLength(0);
  });

  test('unmounting EtDownloadSection removes message listener, cancels active run, and clears inter-file timer', async () => {
    useFileStore
      .getState()
      .setFiles([createFile('first.txt', '111'), createFile('second.txt', '222')]);
    useEncryptionStore.getState().setPassword(VALID_PASSWORD);

    const { unmount } = render(<EtDownloadSection handleBack={() => {}} setStep={() => {}} />);
    expect(sw.listenerCount('message')).toBe(1);

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_ENCRYPTION');
    sw.dispatchReply('ENCRYPTION_FINISHED');

    // Unmount during 500ms inter-file delay
    unmount();
    expect(sw.listenerCount('message')).toBe(0);

    // Wait longer than NEXT_FILE_DELAY_MS and verify file 2 is never prepared
    await new Promise((resolve) => setTimeout(resolve, 650));
    expect(sw.posted).toHaveLength(2);
  });

  test('Back button from Review returns to Step 1 on a single click for both password and public key modes', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToReviewStepWithPassword(container);
    expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Choose encryption' })).toBeTruthy();
    await act(async () => {
      await loadPasswordEvaluator();
    });

    cleanup();
    resetAllStores();

    const { container: c2 } = render(<EncryptionTab />);
    advanceToReviewStepWithPublicKey(c2);
    expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Choose encryption' })).toBeTruthy();
  });

  test('Step 1 form submit blocks invalid password or public key and advances when valid', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    await act(async () => {
      await loadPasswordEvaluator();
    });

    const form = container.querySelector('form')!;
    setInputValue(screen.getByLabelText('Password') as HTMLInputElement, 'short');
    fireEvent.submit(form);
    expect(screen.getByRole('heading', { level: 2, name: 'Choose encryption' })).toBeTruthy();

    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));
    setInputValue(getPublicKeyInput(), 'invalid-key');
    fireEvent.submit(form);
    expect(screen.getByRole('heading', { level: 2, name: 'Choose encryption' })).toBeTruthy();

    setInputValue(getPublicKeyInput(), VALID_PUBLIC_KEY);
    fireEvent.submit(form);
    expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
  });

  test('EtDownloadSection ignores malformed Service Worker messages without throwing', async () => {
    useFileStore.getState().setFiles([createFile('safe.txt', 'ok')]);
    useEncryptionStore.getState().setPassword(VALID_PASSWORD);

    render(<EtDownloadSection handleBack={() => {}} setStep={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');

    expect(() => {
      sw.dispatchRawMessage(null);
      sw.dispatchRawMessage(undefined);
      sw.dispatchRawMessage({});
      sw.dispatchRawMessage({ reply: 123 });
    }).not.toThrow();
    expect(screen.getByText('Encrypting safe.txt')).toBeTruthy();
  });

  test('Generate button has accessible name "Generate" and public key input is uniquely labeled', () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));

    expect(screen.getByRole('button', { name: 'Generate' })).toBeTruthy();
    expect(screen.getByRole('textbox', { name: "Recipient's public key" })).toBeTruthy();
  });
});

describe('EncryptionTab — Optional Digital Signature (EtKeySectionDs)', () => {
  test('toggles optional signing, validates ML-DSA-87 private key (raw & PEM), supports file load, visibility, and Clear', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container);
    await act(async () => {
      await loadPasswordEvaluator();
    });

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    setInputValue(passwordInput, VALID_PASSWORD);
    const nextBtn = screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement;
    expect(nextBtn.disabled).toBe(false);

    // Signing is disabled by default
    const dsCheckbox = screen.getByRole('checkbox', { name: /Sign with digital signature/i });
    expect(dsCheckbox.getAttribute('aria-checked')).toBe('false');
    expect(screen.queryByLabelText('Your signing private key')).toBeNull();

    // Enabling signing disables Next until a valid ML-DSA-87 private key is provided
    fireEvent.click(dsCheckbox);
    expect(useEncryptionStore.getState().signingEnabled).toBe(true);
    expect(nextBtn.disabled).toBe(true);

    const signingInput = screen.getByLabelText('Your signing private key') as HTMLInputElement;
    expect(signingInput.type).toBe('password');

    // Rejects invalid string, KEM secret key, and signing public key
    setInputValue(signingInput, 'not-a-valid-signing-key');
    expect(signingInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      screen.getByText(
        'Invalid signing private key. Paste a valid ML-DSA-87 private key or load a .pem file.',
      ),
    ).toBeTruthy();
    expect(nextBtn.disabled).toBe(true);

    setInputValue(signingInput, VALID_SECRET_KEY);
    expect(nextBtn.disabled).toBe(true);

    setInputValue(signingInput, VALID_SIGNING_PUBLIC_KEY);
    expect(nextBtn.disabled).toBe(true);

    setInputValue(signingInput, formatKeyToPem(VALID_SIGNING_SECRET_KEY, 'signingPublic'));
    expect(nextBtn.disabled).toBe(true);

    setInputValue(signingInput, formatKeyToPem(VALID_SIGNING_SECRET_KEY, 'private'));
    expect(nextBtn.disabled).toBe(true);

    // Accepts PEM signing private key and normalizes to Base64
    setInputValue(signingInput, formatKeyToPem(VALID_SIGNING_SECRET_KEY, 'signingPrivate'));
    expect(useEncryptionStore.getState().signingSecretKey).toBe(VALID_SIGNING_SECRET_KEY);
    expect(signingInput.getAttribute('aria-invalid')).toBe('false');
    expect(screen.getByText('Valid signing private key')).toBeTruthy();
    expect(nextBtn.disabled).toBe(false);

    // Show/hide visibility toggle
    fireEvent.click(screen.getByRole('button', { name: 'Show signing private key' }));
    expect(signingInput.type).toBe('text');
    fireEvent.click(screen.getByRole('button', { name: 'Hide signing private key' }));
    expect(signingInput.type).toBe('password');

    // File upload: enforces 10KB cap, handles unreadable file, accepts valid PEM file (~6.7KB)
    const fileInput = container.querySelector('#signing-secret-key-input-file') as HTMLInputElement;
    expect(fileInput).not.toBeNull();
    const clickSpy = mock(() => {});
    fileInput.click = clickSpy;
    fireEvent.click(screen.getByRole('button', { name: 'Load signing private key from file' }));
    expect(clickSpy).toHaveBeenCalledTimes(1);

    selectFilesInInput(fileInput, [createFile('huge.pem', 'A'.repeat(10_001))]);
    await waitFor(() => {
      expect(screen.getByText('Key file is too large (max 10KB).')).toBeTruthy();
    });

    selectFilesInInput(fileInput, [createFailingFile('broken.pem', 128, new Error('IO error'))]);
    await waitFor(() => {
      expect(screen.getByText('Could not read the selected key file.')).toBeTruthy();
    });

    const validPemFile = createFile(
      'signing-key.private.pem',
      formatKeyToPem(VALID_SIGNING_SECRET_KEY, 'signingPrivate'),
    );
    expect(validPemFile.size).toBeGreaterThan(5000);
    expect(validPemFile.size).toBeLessThan(10_000);
    selectFilesInInput(fileInput, [validPemFile]);
    await waitFor(() => {
      expect(screen.getByText('Valid signing private key')).toBeTruthy();
    });

    // Clear button resets key and disables Next
    fireEvent.click(screen.getByRole('button', { name: 'Clear signing private key' }));
    expect(useEncryptionStore.getState().signingSecretKey).toBe('');
    expect(nextBtn.disabled).toBe(true);

    // Unchecking signing re-enables Next without requiring a signing key
    fireEvent.click(dsCheckbox);
    expect(useEncryptionStore.getState().signingEnabled).toBe(false);
    expect(nextBtn.disabled).toBe(false);
  });

  test('generates ML-DSA-87 signing key pair, populates signing secret key, copies, and downloads PEM files', async () => {
    const downloadsMock = mockBlobDownloads();
    try {
      const { container } = render(<EncryptionTab />);
      advanceToKeyStep(container);
      await act(async () => {
        await loadPasswordEvaluator();
      });

      setInputValue(screen.getByLabelText('Password') as HTMLInputElement, VALID_PASSWORD);
      fireEvent.click(screen.getByRole('checkbox', { name: /Sign with digital signature/i }));
      fireEvent.click(screen.getByRole('button', { name: 'Generate signing keys' }));

      await act(async () => {
        fireEvent.click(screen.getByRole('button', { name: 'Generate signing key pair' }));
      });

      const pubInput = container.querySelector('#generatedSigningPublicKey') as HTMLInputElement;
      const privInput = container.querySelector('#generatedSigningPrivateKey') as HTMLInputElement;
      expect(validateSigningPublicKey(pubInput.value)).toBeDefined();
      const parsedPriv = validateSigningSecretKey(privInput.value);
      expect(parsedPriv).toBeDefined();
      parsedPriv?.fill(0);
      expect(useEncryptionStore.getState().signingSecretKey).toBe(privInput.value);
      expect((screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement).disabled).toBe(
        false,
      );

      fireEvent.click(pubInput);
      fireEvent.click(privInput);
      expect(clipboardMock.written).toEqual([pubInput.value, privInput.value]);

      fireEvent.click(screen.getByRole('button', { name: 'Download signing public key' }));
      fireEvent.click(screen.getByRole('button', { name: 'Download signing private key' }));
      expect(downloadsMock.downloads).toHaveLength(2);
      expect(downloadsMock.downloads[0]!.filename).toBe('signing-key.public.pem');
      expect(downloadsMock.downloads[0]!.blob.type).toBe(PEM_MIME_TYPE);
      expect(await downloadsMock.downloads[0]!.blob.text()).toBe(
        formatKeyToPem(pubInput.value, 'signingPublic'),
      );
      expect(downloadsMock.downloads[1]!.filename).toBe('signing-key.private.pem');
      expect(await downloadsMock.downloads[1]!.blob.text()).toBe(
        formatKeyToPem(privInput.value, 'signingPrivate'),
      );

      fireEvent.click(screen.getByRole('button', { name: 'Close signing key generation' }));
      const cardEl = screen
        .getByText('Signing key pair generation')
        .closest('[aria-hidden]') as HTMLElement;
      expect(cardEl.hidden).toBe(true);
    } finally {
      downloadsMock.restore();
    }
  });

  test('passes signingSecretKey to SW for signed encryption, handles INVALID_SIGNING_SECRET_KEY, and resets on completion', async () => {
    const { container } = render(<EncryptionTab />);
    advanceToKeyStep(container, [createFile('signed.txt', 'signed payload')]);
    fireEvent.click(screen.getByRole('radio', { name: /Public key/i }));
    setInputValue(getPublicKeyInput(), VALID_PUBLIC_KEY);
    fireEvent.click(screen.getByRole('checkbox', { name: /Sign with digital signature/i }));
    setInputValue(
      screen.getByLabelText('Your signing private key') as HTMLInputElement,
      VALID_SIGNING_SECRET_KEY,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    expect(screen.getByText('Digital signature (ML-DSA-87 + SHA-512)')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION');
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');

    const init = await sw.waitForCommand('INIT_ASYMMETRIC_ENCRYPTION');
    expect(init.command.remotePublicKey).toBe(VALID_PUBLIC_KEY);
    expect(init.command.signingSecretKey).toBe(VALID_SIGNING_SECRET_KEY);

    // Handle INVALID_SIGNING_SECRET_KEY and retry
    sw.dispatchReply('INVALID_SIGNING_SECRET_KEY');
    expect(screen.getByText('Your signing private key is invalid.')).toBeTruthy();

    const offsetBeforeRetry = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Retry encryption' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_ENCRYPTION', offsetBeforeRetry);
    sw.dispatchReply('FILE_PREPARED_ENCRYPTION');
    await sw.waitForCommand('INIT_ASYMMETRIC_ENCRYPTION', offsetBeforeRetry);
    sw.dispatchReply('ENCRYPTION_FINISHED');

    expect(screen.getByText('Encryption complete')).toBeTruthy();
    expect(
      screen.getByText(
        'Share your public signing key so the recipient can verify your digital signature.',
      ),
    ).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Encrypt more files' }));
    expect(useEncryptionStore.getState().signingEnabled).toBe(false);
    expect(useEncryptionStore.getState().signingSecretKey).toBe('');
  });
});
