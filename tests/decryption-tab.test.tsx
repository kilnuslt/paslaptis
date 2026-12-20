import './dom-setup';
import { afterEach, beforeEach, describe, expect, mock, test } from 'bun:test';
import { act, cleanup, fireEvent, render, renderHook, waitFor } from '@testing-library/react';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  CHUNK_SIZE,
  DIGITAL_SIGNATURE_BYTES,
  FILE_PREFIX_BYTES,
  MIN_PASSWORD_LENGTH,
  STREAM_ABYTES,
  SYMMETRIC_FILE_HEADER_BYTES,
} from '@/lib/constants';
import { generateAsymmetricKeys, generateSigningKeys } from '@/lib/crypto';
import {
  useCheckFilesFlow,
  useDecryptionDownloadFlow,
  useTestDecryptionFlow,
} from '@/lib/hooks/use-decryption-flow';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import { formatKeyToPem } from '@/lib/utils';
import {
  buildSyntheticEncryptedFile,
  createFailingFile,
  createFile,
  FakeServiceWorker,
  installMockServiceWorker,
  mockDownloadIframes,
  removeServiceWorkerSupport,
  resetAllStores,
  screen,
  selectFilesInInput,
  setInputValue,
} from './helpers/tab-test-utils';
import DecryptionTab from '@/components/decryption-tab';
import DtDownloadSection from '@/components/dt-download-section';

import type { MockServiceWorkerHarness } from './helpers/tab-test-utils';
import type { SwReply } from '@/types/sw.types';

const VALID_PASSWORD = 'correct-horse-battery-staple!';
const { publicKey: VALID_PUBLIC_KEY, secretKey: VALID_SECRET_KEY } = generateAsymmetricKeys();
const { publicKey: VALID_SIGNING_PUBLIC_KEY, secretKey: VALID_SIGNING_SECRET_KEY } =
  generateSigningKeys();
const CIPHER_CHUNK_SPAN = CHUNK_SIZE + STREAM_ABYTES;

let sw: MockServiceWorkerHarness;
let downloadMock: ReturnType<typeof mockDownloadIframes>;

beforeEach(() => {
  resetAllStores();
  sw = installMockServiceWorker();
  downloadMock = mockDownloadIframes();
});

afterEach(() => {
  cleanup();
  resetAllStores();
  sw.restore();
  downloadMock.restore();
});

function getDropzoneFileInput(container: HTMLElement): HTMLInputElement {
  const input = container.querySelector('input[type="file"]') as HTMLInputElement | null;
  if (!input) throw new Error('Expected dropzone file input');
  return input;
}

async function advanceThroughFileCheck(
  container: HTMLElement,
  files: File[],
  reply: 'SYMMETRIC_FILE' | 'ASYMMETRIC_FILE',
) {
  selectFilesInInput(getDropzoneFileInput(container), files);
  fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

  for (let i = 0; i < files.length; i++) {
    await sw.waitForCommand('CHECK_FILE', i);
    sw.dispatchReply(reply);
  }

  const expectedHeading = reply === 'ASYMMETRIC_FILE' ? 'Enter private key' : 'Enter password';
  await waitFor(() => {
    expect(screen.getByRole('heading', { level: 2, name: expectedHeading })).toBeTruthy();
  });
}

async function advanceToReviewSymmetric(
  container: HTMLElement,
  files: File[] = [
    buildSyntheticEncryptedFile({ name: 'report.pslpts', kind: 'symmetric', extension: 'pdf' }),
  ],
  password = VALID_PASSWORD,
) {
  await advanceThroughFileCheck(container, files, 'SYMMETRIC_FILE');
  const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
  setInputValue(passwordInput, password);

  const postedBeforeTest = sw.posted.length;
  fireEvent.click(screen.getByRole('button', { name: 'Next' }));

  for (let i = 0; i < files.length; i++) {
    await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', postedBeforeTest + i);
    sw.dispatchReply('DECRYPTION_TEST_PASSED');
  }

  await waitFor(() => {
    expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
  });
}

async function advanceToReviewAsymmetric(
  container: HTMLElement,
  files: File[] = [
    buildSyntheticEncryptedFile({ name: 'secret.pslpts', kind: 'asymmetric', extension: 'txt' }),
  ],
  secretKey = VALID_SECRET_KEY,
) {
  await advanceThroughFileCheck(container, files, 'ASYMMETRIC_FILE');
  const keyInput = screen.getByLabelText('Your private key') as HTMLInputElement;
  setInputValue(keyInput, secretKey);

  const postedBeforeTest = sw.posted.length;
  fireEvent.click(screen.getByRole('button', { name: 'Next' }));

  for (let i = 0; i < files.length; i++) {
    await sw.waitForCommand('TEST_ASYMMETRIC_DECRYPTION', postedBeforeTest + i);
    sw.dispatchReply('DECRYPTION_TEST_PASSED');
  }

  await waitFor(() => {
    expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
  });
}

describe('DecryptionTab — Step 0: File selection & CHECK_FILE inspection (DtFileSection)', () => {
  test('renders initial empty state with disabled Start decryption button and no Reset button', () => {
    render(<DecryptionTab />);

    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(screen.getByText('Drop, browse, or paste a file')).toBeTruthy();
    expect(screen.getByText('Files never leave your device')).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Browse Files' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Reset' })).toBeNull();
    expect(
      (screen.getByRole('button', { name: 'Start decryption' }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  test('attaching, removing, and resetting files keeps decryption stores in sync', async () => {
    useDecryptionStore.getState().setFileKind('symmetric');
    useDecryptionStore.getState().setDecryptedNames(['stale.txt']);
    useDecryptionStore.getState().setPassword('stale-pass');

    const { container } = render(<DecryptionTab />);
    const input = getDropzoneFileInput(container);

    const fileA = buildSyntheticEncryptedFile({ name: 'a.pslpts', kind: 'symmetric' });
    const fileB = buildSyntheticEncryptedFile({ name: 'b.pslpts', kind: 'symmetric' });
    selectFilesInInput(input, [fileA, fileB]);

    expect(useDecryptionFileStore.getState().files.map((f) => f.name)).toEqual([
      'a.pslpts',
      'b.pslpts',
    ]);
    // Changing files clears previously detected fileKind & decryptedNames
    expect(useDecryptionStore.getState().fileKind).toBeNull();
    expect(useDecryptionStore.getState().decryptedNames).toEqual([]);
    expect(
      (screen.getByRole('button', { name: 'Start decryption' }) as HTMLButtonElement).disabled,
    ).toBe(false);

    // Remove first file individually
    const removeButtons = container.querySelectorAll('[data-slot="file-input-item-remove"]');
    expect(removeButtons.length).toBe(2);
    fireEvent.click(removeButtons[0]!);
    expect(useDecryptionFileStore.getState().files.map((f) => f.name)).toEqual(['b.pslpts']);

    // Reset clears both file store and decryption store (including password/secretKey)
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    expect(useDecryptionFileStore.getState().files).toEqual([]);
    expect(useDecryptionStore.getState().password).toBe('');
    expect(useDecryptionStore.getState().fileKind).toBeNull();
    expect(screen.queryByRole('button', { name: 'Reset' })).toBeNull();
    expect(
      (screen.getByRole('button', { name: 'Start decryption' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    await waitFor(() => {
      expect(Boolean(screen.queryByRole('list', { name: 'Files' }))).toBe(false);
    });
  });

  test('inspects single symmetric file, extracts restored extension, and advances to Enter password', async () => {
    const file = buildSyntheticEncryptedFile({
      name: 'invoice.pslpts',
      kind: 'symmetric',
      extension: 'pdf',
    });
    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [file]);

    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    const checkBtn = screen.getByRole('button', { name: 'Checking file…' }) as HTMLButtonElement;
    expect(checkBtn.disabled).toBe(true);
    expect(checkBtn.getAttribute('aria-busy')).toBe('true');
    expect((screen.getByRole('button', { name: 'Reset' }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    const checkCmd = await sw.waitForCommand('CHECK_FILE');
    expect((checkCmd.command.prefix as ArrayBuffer).byteLength).toBe(FILE_PREFIX_BYTES);
    expect(checkCmd.transfer).toEqual([checkCmd.command.prefix]);

    // Malformed / unrelated messages are ignored without throwing
    sw.dispatchRawMessage(null);
    sw.dispatchRawMessage({ reply: 123 });
    sw.dispatchReply('ENCRYPTION_FINISHED');
    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();

    sw.dispatchReply('SYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
    });
    expect(useDecryptionStore.getState().fileKind).toBe('symmetric');
    expect(useDecryptionStore.getState().decryptedNames).toEqual(['invoice.pdf']);
  });

  test('inspects multiple asymmetric files sequentially, showing 1/2 and 2/2 progress and restoring names', async () => {
    const file1 = buildSyntheticEncryptedFile({
      name: 'readme.pslpts',
      kind: 'asymmetric',
      extension: '',
    });
    const file2 = buildSyntheticEncryptedFile({
      name: 'photo.pslpts',
      kind: 'asymmetric',
      extension: 'webp',
    });

    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [file1, file2]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await sw.waitForCommand('CHECK_FILE', 0);
    expect(screen.getByRole('button', { name: 'Checking 1/2…' })).toBeTruthy();
    sw.dispatchReply('ASYMMETRIC_FILE');

    await sw.waitForCommand('CHECK_FILE', 1);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Checking 2/2…' })).toBeTruthy();
    });
    sw.dispatchReply('ASYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter private key' })).toBeTruthy();
    });
    expect(useDecryptionStore.getState().fileKind).toBe('asymmetric');
    expect(useDecryptionStore.getState().decryptedNames).toEqual(['readme', 'photo.webp']);
  });

  test('rejects mixed symmetric and asymmetric files in the same batch', async () => {
    const symFile = buildSyntheticEncryptedFile({ name: 'sym.pslpts', kind: 'symmetric' });
    const asymFile = buildSyntheticEncryptedFile({ name: 'asym.pslpts', kind: 'asymmetric' });

    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [symFile, asymFile]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await sw.waitForCommand('CHECK_FILE', 0);
    sw.dispatchReply('SYMMETRIC_FILE');

    await sw.waitForCommand('CHECK_FILE', 1);
    sw.dispatchReply('ASYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByText('Cannot decrypt file')).toBeTruthy();
      expect(
        screen.getByText('Files encrypted with different methods cannot be decrypted together.'),
      ).toBeTruthy();
    });
    expect(useDecryptionStore.getState().fileKind).toBeNull();
  });

  test('enforces exact minimum file sizes for symmetric (131B) and asymmetric (1780B) files', async () => {
    // Symmetric: 1 byte too short (114 + 17 - 1 = 130)
    const symTooShort = buildSyntheticEncryptedFile({
      name: 'short-sym.pslpts',
      kind: 'symmetric',
      payloadSize: STREAM_ABYTES - 1,
    });
    expect(symTooShort.size).toBe(SYMMETRIC_FILE_HEADER_BYTES + STREAM_ABYTES - 1);

    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [symTooShort]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('SYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    });

    // Symmetric: exact minimum (0-byte plaintext -> 131B) passes
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const symExactMin = buildSyntheticEncryptedFile({
      name: 'empty-sym.pslpts',
      kind: 'symmetric',
      payloadSize: STREAM_ABYTES,
    });
    expect(symExactMin.size).toBe(SYMMETRIC_FILE_HEADER_BYTES + STREAM_ABYTES);
    const { container: c2 } = render(<DecryptionTab />);
    await advanceThroughFileCheck(c2, [symExactMin], 'SYMMETRIC_FILE');

    // Asymmetric: 1 byte too short (1763 + 17 - 1 = 1779)
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const asymTooShort = buildSyntheticEncryptedFile({
      name: 'short-asym.pslpts',
      kind: 'asymmetric',
      payloadSize: STREAM_ABYTES - 1,
    });
    expect(asymTooShort.size).toBe(ASYMMETRIC_FILE_HEADER_BYTES + STREAM_ABYTES - 1);
    const { container: c3 } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(c3), [asymTooShort]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('ASYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    });

    // Asymmetric: exact minimum (1780B) passes
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const asymExactMin = buildSyntheticEncryptedFile({
      name: 'empty-asym.pslpts',
      kind: 'asymmetric',
      payloadSize: STREAM_ABYTES,
    });
    expect(asymExactMin.size).toBe(ASYMMETRIC_FILE_HEADER_BYTES + STREAM_ABYTES);
    const { container: c4 } = render(<DecryptionTab />);
    await advanceThroughFileCheck(c4, [asymExactMin], 'ASYMMETRIC_FILE');
  });

  test('rejects non-.pslpts files via file input accept filter', () => {
    const { container } = render(<DecryptionTab />);
    const input = getDropzoneFileInput(container);
    expect(input.getAttribute('accept')).toBe('.pslpts');

    selectFilesInInput(input, [createFile('plain.txt', 'hello')]);

    expect(useDecryptionFileStore.getState().files).toHaveLength(0);
    expect(
      (screen.getByRole('button', { name: 'Start decryption' }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  test('displays INVALID_FILE and UNSUPPORTED_FILE_VERSION errors with filename only for multi-file batches', async () => {
    // Single file: filename is NOT repeated in AlertDescription
    const singleBad = createFile('corrupt.pslpts', 'hello');
    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [singleBad]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('INVALID_FILE');

    await waitFor(() => {
      expect(screen.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    });
    expect(container.querySelector('strong')).toBeNull();

    // Reset clears files and dismisses previous error alert
    fireEvent.click(screen.getByRole('button', { name: 'Reset' }));
    await waitFor(() => {
      expect(Boolean(screen.queryByText('This file is not encrypted or is corrupted.'))).toBe(
        false,
      );
    });

    // Multi-file: second file has unsupported version -> displays offending filename in <strong>
    const goodFile = buildSyntheticEncryptedFile({ name: 'ok.pslpts', kind: 'symmetric' });
    const futureFile = buildSyntheticEncryptedFile({
      name: 'v99.pslpts',
      kind: 'symmetric',
      version: 99,
    });
    selectFilesInInput(getDropzoneFileInput(container), [goodFile, futureFile]);

    const startOffset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE', startOffset);
    sw.dispatchReply('SYMMETRIC_FILE');
    await sw.waitForCommand('CHECK_FILE', startOffset + 1);
    sw.dispatchReply('UNSUPPORTED_FILE_VERSION');

    await waitFor(() => {
      expect(screen.getByText('This file was encrypted with an unsupported version.')).toBeTruthy();
    });
    expect(container.querySelector('strong')?.textContent).toBe('v99.pslpts');
  });

  test('handles file read error, SW error, empty-files hook guard, and unmount cleanup during check', async () => {
    const failing = createFailingFile('corrupt.pslpts', 256, new Error('Cannot read prefix'));
    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [failing]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));

    await waitFor(() => {
      expect(screen.getByText('Cannot read prefix')).toBeTruthy();
    });

    // Empty files guard in hook
    cleanup();
    resetAllStores();
    const { result, unmount } = renderHook(() => useCheckFilesFlow(() => {}));
    expect(sw.listenerCount('message')).toBe(1);
    act(() => {
      result.current.startCheck();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'No files selected for decryption.',
    });
    unmount();
    expect(sw.listenerCount('message')).toBe(0);
  });
});

describe('DecryptionTab — Step 1: Password verification (DtKeySectionPassword + useTestDecryptionFlow)', () => {
  test('renders singular/plural prompt, toggles visibility, and verifies single & multi-file passwords', async () => {
    const file1 = buildSyntheticEncryptedFile({
      name: 'one.pslpts',
      kind: 'symmetric',
      extension: 'txt',
    });
    const file2 = buildSyntheticEncryptedFile({
      name: 'two.pslpts',
      kind: 'symmetric',
      extension: 'md',
    });

    const { container } = render(<DecryptionTab />);
    await advanceThroughFileCheck(container, [file1, file2], 'SYMMETRIC_FILE');

    expect(screen.getByText('Enter the password used to encrypt these files.')).toBeTruthy();

    const nextBtn = screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement;
    expect(nextBtn.disabled).toBe(true);

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    expect(passwordInput.type).toBe('password');

    // Toggle visibility updates type and aria-label
    const showBtn = screen.getByRole('button', { name: 'Show password' });
    fireEvent.click(showBtn);
    expect(passwordInput.type).toBe('text');
    const hideBtn = screen.getByRole('button', { name: 'Hide password' });
    fireEvent.click(hideBtn);
    expect(passwordInput.type).toBe('password');

    // Passwords shorter than MIN_PASSWORD_LENGTH keep Next disabled
    setInputValue(passwordInput, 'a');
    expect(nextBtn.disabled).toBe(true);
    setInputValue(passwordInput, 'a'.repeat(MIN_PASSWORD_LENGTH - 1));
    expect(nextBtn.disabled).toBe(true);
    setInputValue(passwordInput, 'a'.repeat(MIN_PASSWORD_LENGTH));
    expect(nextBtn.disabled).toBe(false);
    setInputValue(passwordInput, VALID_PASSWORD);

    const postedOffset = sw.posted.length;
    fireEvent.click(nextBtn);

    const test1 = await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', postedOffset);
    expect(test1.command.password).toBe(VALID_PASSWORD);
    expect((test1.command.fileHeader as ArrayBuffer).byteLength).toBe(SYMMETRIC_FILE_HEADER_BYTES);
    expect(test1.command.last).toBe(true);
    expect(test1.transfer).toEqual([test1.command.fileHeader, test1.command.chunk]);

    const busyBtn = screen.getByRole('button', {
      name: 'Testing password 1/2…',
    }) as HTMLButtonElement;
    expect(busyBtn.disabled).toBe(true);
    expect(busyBtn.getAttribute('aria-busy')).toBe('true');
    expect((screen.getByRole('button', { name: 'Back' }) as HTMLButtonElement).disabled).toBe(true);
    expect(passwordInput.disabled).toBe(true);

    sw.dispatchReply('DECRYPTION_TEST_PASSED');

    const test2 = await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', postedOffset + 1);
    expect((test2.command.fileHeader as ArrayBuffer).byteLength).toBe(SYMMETRIC_FILE_HEADER_BYTES);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Testing password 2/2…' })).toBeTruthy();
    });

    sw.dispatchReply('DECRYPTION_TEST_PASSED');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
    });
  });

  test('sets last: false when testing multi-chunk encrypted files (> header + CIPHER_CHUNK_SPAN)', async () => {
    const bigSymFile = buildSyntheticEncryptedFile({
      name: 'big.pslpts',
      kind: 'symmetric',
      extension: 'zip',
      virtualSize: SYMMETRIC_FILE_HEADER_BYTES + CIPHER_CHUNK_SPAN + 512,
    });

    const { container } = render(<DecryptionTab />);
    await advanceThroughFileCheck(container, [bigSymFile], 'SYMMETRIC_FILE');
    expect(screen.getByText('Enter the password used to encrypt this file.')).toBeTruthy();

    setInputValue(screen.getByLabelText('Password') as HTMLInputElement, VALID_PASSWORD);
    const postedOffset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    const testCmd = await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', postedOffset);
    expect((testCmd.command.fileHeader as ArrayBuffer).byteLength).toBe(
      SYMMETRIC_FILE_HEADER_BYTES,
    );
    expect((testCmd.command.chunk as ArrayBuffer).byteLength).toBe(CIPHER_CHUNK_SPAN);
    expect(testCmd.command.last).toBe(false);
    expect(screen.getByRole('button', { name: 'Testing password…' })).toBeTruthy();

    sw.dispatchReply('DECRYPTION_TEST_PASSED');
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
    });
  });

  test('shows credential errors inline with filename for multi-file, shows file errors in Alert, and clears on edit', async () => {
    const file1 = buildSyntheticEncryptedFile({ name: 'first.pslpts', kind: 'symmetric' });
    const file2 = buildSyntheticEncryptedFile({ name: 'second.pslpts', kind: 'symmetric' });

    const { container } = render(<DecryptionTab />);
    await advanceThroughFileCheck(container, [file1, file2], 'SYMMETRIC_FILE');

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    setInputValue(passwordInput, 'wrong-password');

    let offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset);
    sw.dispatchReply('DECRYPTION_TEST_PASSED');
    await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset + 1);
    sw.dispatchReply('WRONG_PASSWORD');

    expect(screen.getByText('Wrong password. (second.pslpts)')).toBeTruthy();
    expect(passwordInput.getAttribute('aria-invalid')).toBe('true');
    expect(screen.queryByText('Cannot decrypt file')).toBeNull();

    // Typing clears credential error immediately
    setInputValue(passwordInput, 'another-password');
    expect(screen.queryByText(/Wrong password/)).toBeNull();
    expect(passwordInput.getAttribute('aria-invalid')).toBe('false');

    // INVALID_PASSWORD reply
    offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset);
    sw.dispatchReply('INVALID_PASSWORD');
    expect(screen.getByText('The decryption password is invalid.')).toBeTruthy();

    // INVALID_FILE reply renders Alert (not credential FieldError) with offending filename
    setInputValue(passwordInput, VALID_PASSWORD);
    offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset);
    sw.dispatchReply('INVALID_FILE');

    expect(screen.getByText('Cannot decrypt file')).toBeTruthy();
    expect(screen.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    expect(container.querySelector('strong')?.textContent).toBe('first.pslpts');
    expect(passwordInput.getAttribute('aria-invalid')).toBe('false');
    await act(async () => {});
  });

  test('Back from Step 1 returns to Step 0 while preserving selected files', async () => {
    const file = buildSyntheticEncryptedFile({ name: 'stay.pslpts', kind: 'symmetric' });
    const { container } = render(<DecryptionTab />);
    await advanceThroughFileCheck(container, [file], 'SYMMETRIC_FILE');

    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(screen.getByText('stay.pslpts')).toBeTruthy();
  });
});

describe('DecryptionTab — Step 1: Private key verification (DtKeySectionPrivate + useTestDecryptionFlow)', () => {
  test('validates private key format, toggles visibility, clears key, and loads .private files', async () => {
    const file = buildSyntheticEncryptedFile({ name: 'locked.pslpts', kind: 'asymmetric' });
    const { container } = render(<DecryptionTab />);
    await advanceThroughFileCheck(container, [file], 'ASYMMETRIC_FILE');

    const keyInput = screen.getByLabelText('Your private key') as HTMLInputElement;
    const nextBtn = screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement;
    const keyFileInput = container.querySelector('#dec-private-key-input-file') as HTMLInputElement;

    expect(keyInput.type).toBe('password');
    expect(nextBtn.disabled).toBe(true);
    expect(screen.queryByRole('button', { name: 'Show private key' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Clear private key' })).toBeNull();

    // Public key (raw or PEM) pasted into private key field is rejected
    setInputValue(keyInput, VALID_PUBLIC_KEY);
    expect(keyInput.getAttribute('aria-invalid')).toBe('true');
    expect(
      screen.getByText(
        'Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.',
      ),
    ).toBeTruthy();
    expect(nextBtn.disabled).toBe(true);

    setInputValue(keyInput, formatKeyToPem(VALID_PUBLIC_KEY, 'public'));
    expect(keyInput.getAttribute('aria-invalid')).toBe('true');
    expect(nextBtn.disabled).toBe(true);

    // Pasting single-line newline-stripped PEM private key normalizes to raw Base64
    setInputValue(keyInput, formatKeyToPem(VALID_SECRET_KEY, 'private').replace(/\r?\n/g, ''));
    expect(useDecryptionStore.getState().secretKey).toBe(VALID_SECRET_KEY);
    expect(keyInput.getAttribute('aria-invalid')).toBe('false');
    expect(screen.getByText('Valid private key')).toBeTruthy();
    expect(nextBtn.disabled).toBe(false);

    // Visibility toggle appears when non-empty
    const showBtn = screen.getByRole('button', { name: 'Show private key' });
    expect(showBtn.getAttribute('aria-pressed')).toBe('false');
    fireEvent.click(showBtn);
    expect(keyInput.type).toBe('text');
    const hideBtn = screen.getByRole('button', { name: 'Hide private key' });
    expect(hideBtn.getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(hideBtn);
    expect(keyInput.type).toBe('password');

    // Clear button clears input
    fireEvent.click(screen.getByRole('button', { name: 'Clear private key' }));
    expect(keyInput.value).toBe('');
    expect(useDecryptionStore.getState().secretKey).toBe('');

    // Load button clicks hidden file input
    const clickSpy = mock(() => {});
    keyFileInput.click = clickSpy;
    fireEvent.click(screen.getByRole('button', { name: 'Load private key from file' }));
    expect(clickSpy).toHaveBeenCalledTimes(1);

    // Oversized .private file (> 5000B)
    selectFilesInInput(keyFileInput, [createFile('too-big.private', 'A'.repeat(5001))]);
    await waitFor(() => {
      expect(screen.getByText('Key file is too large (max 5KB).')).toBeTruthy();
    });

    // Unreadable .private file
    selectFilesInInput(keyFileInput, [
      createFailingFile('broken.private', 128, new Error('Read failed')),
    ]);
    await waitFor(() => {
      expect(screen.getByText('Could not read the selected key file.')).toBeTruthy();
    });

    // Valid RFC 7468 .pem private key file extracts raw Base64
    selectFilesInInput(keyFileInput, [
      createFile('key.private.pem', formatKeyToPem(VALID_SECRET_KEY, 'private')),
    ]);
    await waitFor(() => {
      expect(useDecryptionStore.getState().secretKey).toBe(VALID_SECRET_KEY);
    });
    expect(screen.getByText('Valid private key')).toBeTruthy();
    expect(keyInput.getAttribute('aria-invalid')).toBe('false');
    expect(nextBtn.disabled).toBe(false);

    // Public key .pem file is rejected in private key input
    selectFilesInInput(keyFileInput, [
      createFile('key.public.pem', formatKeyToPem(VALID_PUBLIC_KEY, 'public')),
    ]);
    await waitFor(() => {
      expect(
        screen.getByText(
          'Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.',
        ),
      ).toBeTruthy();
    });

    // Legacy raw Base64 .private file with surrounding whitespace
    selectFilesInInput(keyFileInput, [createFile('my.private', `\n  ${VALID_SECRET_KEY}  \n`)]);
    await waitFor(() => {
      expect(useDecryptionStore.getState().secretKey).toBe(VALID_SECRET_KEY);
    });
    expect(screen.getByText('Valid private key')).toBeTruthy();
    expect(keyInput.getAttribute('aria-invalid')).toBe('false');
    expect(nextBtn.disabled).toBe(false);
  });

  test('verifies asymmetric private key across multiple files and handles WRONG_SECRET_KEY / INVALID_SECRET_KEY', async () => {
    const file1 = buildSyntheticEncryptedFile({
      name: 'a.pslpts',
      kind: 'asymmetric',
      extension: 'pdf',
    });
    const file2 = buildSyntheticEncryptedFile({
      name: 'b.pslpts',
      kind: 'asymmetric',
      extension: 'png',
    });

    const { container } = render(<DecryptionTab />);
    await advanceThroughFileCheck(container, [file1, file2], 'ASYMMETRIC_FILE');

    const keyInput = screen.getByLabelText('Your private key') as HTMLInputElement;
    setInputValue(keyInput, ` ${VALID_SECRET_KEY} `);

    let offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    const test1 = await sw.waitForCommand('TEST_ASYMMETRIC_DECRYPTION', offset);
    expect(test1.command.secretKey).toBe(VALID_SECRET_KEY);
    expect((test1.command.fileHeader as ArrayBuffer).byteLength).toBe(ASYMMETRIC_FILE_HEADER_BYTES);
    expect(test1.command.last).toBe(true);
    expect(test1.transfer).toEqual([test1.command.fileHeader, test1.command.chunk]);
    expect(screen.getByRole('button', { name: 'Testing key 1/2…' })).toBeTruthy();

    sw.dispatchReply('WRONG_SECRET_KEY');
    expect(screen.getByText('Wrong private key. (a.pslpts)')).toBeTruthy();
    expect(keyInput.getAttribute('aria-invalid')).toBe('true');

    // Retry and receive INVALID_SECRET_KEY
    offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await sw.waitForCommand('TEST_ASYMMETRIC_DECRYPTION', offset);
    sw.dispatchReply('INVALID_SECRET_KEY');
    expect(screen.getByText('Your private key is invalid.')).toBeTruthy();

    // Retry and succeed on both files
    offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await sw.waitForCommand('TEST_ASYMMETRIC_DECRYPTION', offset);
    sw.dispatchReply('DECRYPTION_TEST_PASSED');
    await sw.waitForCommand('TEST_ASYMMETRIC_DECRYPTION', offset + 1);
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Testing key 2/2…' })).toBeTruthy();
    });
    sw.dispatchReply('DECRYPTION_TEST_PASSED');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
    });
  });

  test('useTestDecryptionFlow validates missing files, missing password, and invalid secretKey directly', () => {
    const { result } = renderHook(() => useTestDecryptionFlow(() => {}));

    act(() => {
      result.current.startTest();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'No files selected for decryption.',
      kind: 'file',
    });

    useDecryptionFileStore
      .getState()
      .setFiles([buildSyntheticEncryptedFile({ name: 'a.pslpts', kind: 'symmetric' })]);
    useDecryptionStore.getState().setFileKind('symmetric');
    act(() => {
      result.current.startTest();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'Enter a password before continuing.',
      kind: 'credential',
    });

    useDecryptionStore.getState().setFileKind('asymmetric');
    useDecryptionStore.getState().setSecretKey('invalid-key');
    act(() => {
      result.current.startTest();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.',
      kind: 'credential',
    });
    expect(sw.posted).toHaveLength(0);
  });

  test('sends periodic PING keep-alive while testing credentials and stops after completion', async () => {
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
      const file = buildSyntheticEncryptedFile({ name: 'test.pslpts', kind: 'symmetric' });
      const { container } = render(<DecryptionTab />);
      await advanceThroughFileCheck(container, [file], 'SYMMETRIC_FILE');
      setInputValue(screen.getByLabelText('Password') as HTMLInputElement, VALID_PASSWORD);

      const offset = sw.posted.length;
      fireEvent.click(screen.getByRole('button', { name: 'Next' }));
      await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset);

      const pingTimer = intervals.find((item) => item.ms === 15_000);
      expect(pingTimer).toBeDefined();
      expect(pingTimer!.cleared).toBe(false);

      pingTimer!.cb();
      const ping = await sw.waitForCommand('PING', offset);
      expect(ping.command).toEqual({ cmd: 'PING' });

      sw.dispatchReply('DECRYPTION_TEST_PASSED');
      await waitFor(() => {
        expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
      });
      expect(pingTimer!.cleared).toBe(true);
    } finally {
      globalThis.setInterval = origSetInterval;
      globalThis.clearInterval = origClearInterval;
    }
  });
});

describe('DecryptionTab — Step 2: Review & Download Flow (DtDownloadSection + useDecryptionDownloadFlow)', () => {
  test('Review displays restored filenames, method label, and Back returns cleanly to Step 1 in one click', async () => {
    const file1 = buildSyntheticEncryptedFile({
      name: 'budget.pslpts',
      kind: 'symmetric',
      extension: 'xlsx',
    });
    const file2 = buildSyntheticEncryptedFile({
      name: 'notes.pslpts',
      kind: 'symmetric',
      extension: 'txt',
    });

    const { container } = render(<DecryptionTab />);
    await advanceToReviewSymmetric(container, [file1, file2]);

    expect(screen.getByText('2 files ready to decrypt')).toBeTruthy();
    expect(
      screen.getByText('Password-based decryption (Argon2id + XChaCha20-Poly1305)'),
    ).toBeTruthy();
    const list = screen.getByRole('list', { name: 'Files to decrypt' });
    expect(list.textContent).toContain('budget.xlsx');
    expect(list.textContent).toContain('notes.txt');

    // Back returns to Step 1 on a single click
    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();

    // Asymmetric Review check
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const asymFile = buildSyntheticEncryptedFile({
      name: 'contract.pslpts',
      kind: 'asymmetric',
      extension: 'pdf',
    });
    const { container: c2 } = render(<DecryptionTab />);
    await advanceToReviewAsymmetric(c2, [asymFile]);
    expect(screen.getByText('File is ready')).toBeTruthy();
    expect(
      screen.getByText('Public key decryption (ML-KEM-1024 + P-384 + XChaCha20-Poly1305)'),
    ).toBeTruthy();
    expect(screen.getByRole('list', { name: 'Files to decrypt' }).textContent).toContain(
      'contract.pdf',
    );

    fireEvent.click(screen.getByRole('button', { name: 'Back' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Enter private key' })).toBeTruthy();
  });

  test('executes full single-chunk symmetric decryption download flow and resets on Decrypt more files', async () => {
    const file = buildSyntheticEncryptedFile({
      name: 'diary.pslpts',
      kind: 'symmetric',
      extension: 'txt',
      payloadSize: STREAM_ABYTES + 64,
    });
    const { container } = render(<DecryptionTab />);
    await advanceToReviewSymmetric(container, [file], VALID_PASSWORD);

    const offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));

    const prep = await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', offset);
    expect(prep.command.filename).toBe('diary.pslpts');
    expect((prep.command.prefix as ArrayBuffer).byteLength).toBe(FILE_PREFIX_BYTES);
    expect(prep.transfer).toEqual([prep.command.prefix]);

    const busyBtn = screen.getByRole('button', { name: 'Decrypting…' }) as HTMLButtonElement;
    expect(busyBtn.disabled).toBe(true);
    expect(busyBtn.getAttribute('aria-busy')).toBe('true');
    expect((screen.getByRole('button', { name: 'Back' }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText('Decrypting diary.pslpts')).toBeTruthy();
    expect(screen.getByText('Working…')).toBeTruthy();
    expect(screen.getByText('Do not close this page until the download finishes.')).toBeTruthy();

    sw.dispatchReply('FILE_PREPARED_DECRYPTION');

    const init = await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION', offset);
    expect(downloadMock.calls).toHaveLength(1);
    expect(downloadMock.calls[0]!.url).toMatch(/^\/file\?download=[0-9a-f-]{36}$/);
    expect(downloadMock.calls[0]!.iframe.hidden).toBe(true);
    expect(init.command.password).toBe(VALID_PASSWORD);
    expect((init.command.fileHeader as ArrayBuffer).byteLength).toBe(SYMMETRIC_FILE_HEADER_BYTES);
    expect((init.command.chunk as ArrayBuffer).byteLength).toBe(STREAM_ABYTES + 64);
    expect(init.command.last).toBe(true);
    expect(init.transfer).toEqual([init.command.fileHeader, init.command.chunk]);

    // Malformed & unrelated messages are safely ignored
    sw.dispatchRawMessage(null);
    sw.dispatchReply('ENCRYPTION_FINISHED');
    expect(screen.getByText('Decrypting diary.pslpts')).toBeTruthy();

    sw.dispatchReply('DECRYPTION_FINISHED');

    expect(screen.getByText('Decryption complete')).toBeTruthy();
    expect(screen.getByText('Your decrypted file has been downloaded.')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt more files' }));
    expect(screen.getByRole('heading', { level: 2, name: 'Choose files' })).toBeTruthy();
    expect(useDecryptionFileStore.getState().files).toEqual([]);
    expect(useDecryptionStore.getState().fileKind).toBeNull();
    expect(useDecryptionStore.getState().decryptedNames).toEqual([]);
    expect(useDecryptionStore.getState().password).toBe('');
    expect(useDecryptionStore.getState().secretKey).toBe('');
  });

  test('executes full asymmetric decryption download flow with trimmed secret key', async () => {
    const file = buildSyntheticEncryptedFile({
      name: 'keys.pslpts',
      kind: 'asymmetric',
      extension: 'json',
      payloadSize: STREAM_ABYTES + 100,
    });
    const { container } = render(<DecryptionTab />);
    await advanceToReviewAsymmetric(container, [file], `  ${VALID_SECRET_KEY}  `);

    const offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', offset);
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');

    const init = await sw.waitForCommand('INIT_ASYMMETRIC_DECRYPTION', offset);
    expect(init.command.secretKey).toBe(VALID_SECRET_KEY);
    expect((init.command.fileHeader as ArrayBuffer).byteLength).toBe(ASYMMETRIC_FILE_HEADER_BYTES);
    expect((init.command.chunk as ArrayBuffer).byteLength).toBe(STREAM_ABYTES + 100);
    expect(init.command.last).toBe(true);
    expect(init.transfer).toEqual([init.command.fileHeader, init.command.chunk]);

    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Decryption complete')).toBeTruthy();
  });

  test('streams multi-chunk encrypted files (> 64 MiB + ABYTES) with accurate offsets, last flags, and progress %', async () => {
    const tailCipherBytes = 2048;
    const totalSize = SYMMETRIC_FILE_HEADER_BYTES + CIPHER_CHUNK_SPAN * 2 + tailCipherBytes;
    const bigFile = buildSyntheticEncryptedFile({
      name: 'archive.pslpts',
      kind: 'symmetric',
      extension: 'tar',
      virtualSize: totalSize,
    });

    const { container } = render(<DecryptionTab />);
    await advanceToReviewSymmetric(container, [bigFile]);

    const offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', offset);
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');

    const init = await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION', offset);
    expect((init.command.fileHeader as ArrayBuffer).byteLength).toBe(SYMMETRIC_FILE_HEADER_BYTES);
    expect((init.command.chunk as ArrayBuffer).byteLength).toBe(CIPHER_CHUNK_SPAN);
    expect(init.command.last).toBe(false);

    // Chunk 2 -> 50%
    sw.dispatchReply('DECRYPTION_CONTINUE');
    const proceed1 = await sw.waitForCommand('PROCEED_DECRYPTION', offset + 2);
    expect((proceed1.command.chunk as ArrayBuffer).byteLength).toBe(CIPHER_CHUNK_SPAN);
    expect(proceed1.command.last).toBe(false);
    expect(proceed1.transfer).toEqual([proceed1.command.chunk]);
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('50');

    // Chunk 3 (final) -> 99%
    sw.dispatchReply('DECRYPTION_CONTINUE');
    const proceed2 = await sw.waitForCommand('PROCEED_DECRYPTION', offset + 3);
    expect((proceed2.command.chunk as ArrayBuffer).byteLength).toBe(tailCipherBytes);
    expect(proceed2.command.last).toBe(true);
    expect(proceed2.transfer).toEqual([proceed2.command.chunk]);
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('99');

    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Decryption complete')).toBeTruthy();
  });

  test('decrypts multiple files sequentially with 500ms delay and plural completion copy', async () => {
    const file1 = buildSyntheticEncryptedFile({
      name: 'one.pslpts',
      kind: 'symmetric',
      extension: 'txt',
    });
    const file2 = buildSyntheticEncryptedFile({
      name: 'two.pslpts',
      kind: 'symmetric',
      extension: 'csv',
    });

    const { container } = render(<DecryptionTab />);
    await advanceToReviewSymmetric(container, [file1, file2]);

    const offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));

    const prep1 = await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', offset);
    expect(prep1.command.filename).toBe('one.pslpts');
    expect(screen.getByRole('button', { name: 'Decrypting 1/2…' })).toBeTruthy();
    expect(screen.getByText('Decrypting 1/2: one.pslpts')).toBeTruthy();

    sw.dispatchReply('FILE_PREPARED_DECRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION', offset);
    sw.dispatchReply('DECRYPTION_FINISHED');

    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('100');

    const prep2 = await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', offset + 2, 2000);
    expect(prep2.command.filename).toBe('two.pslpts');
    await waitFor(() => {
      expect(screen.getByRole('button', { name: 'Decrypting 2/2…' })).toBeTruthy();
      expect(screen.getByText('Decrypting 2/2: two.pslpts')).toBeTruthy();
    });

    sw.dispatchReply('FILE_PREPARED_DECRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION', offset + 3);
    expect(downloadMock.calls).toHaveLength(2);
    expect(downloadMock.calls[0]!.url).not.toBe(downloadMock.calls[1]!.url);
    expect(downloadMock.calls[0]!.iframe.isConnected).toBe(false);
    expect(downloadMock.calls[1]!.iframe.isConnected).toBe(true);

    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Decryption complete')).toBeTruthy();
    expect(screen.getByText('All 2 decrypted files have been downloaded.')).toBeTruthy();
  });

  test('maps every SW decryption error reply to the expected error alert and supports retrying', async () => {
    const errorCases: Array<{ reply: SwReply; expectedMessage: string }> = [
      { reply: 'INVALID_PASSWORD', expectedMessage: 'The decryption password is invalid.' },
      { reply: 'WRONG_PASSWORD', expectedMessage: 'Wrong password for this file.' },
      { reply: 'INVALID_SECRET_KEY', expectedMessage: 'Your private key is invalid.' },
      { reply: 'WRONG_SECRET_KEY', expectedMessage: 'Wrong private key for this file.' },
      { reply: 'INVALID_FILE', expectedMessage: 'This file is not encrypted or is corrupted.' },
      {
        reply: 'UNSUPPORTED_FILE_VERSION',
        expectedMessage: 'This file was encrypted with an unsupported version.',
      },
      {
        reply: 'DECRYPTION_FAILED',
        expectedMessage: 'Decryption failed. The file may be corrupted or tampered with.',
      },
      {
        reply: 'DOWNLOAD_STREAM_ERROR',
        expectedMessage:
          'Could not start the download stream. Check if your browser or an extension blocked the download, then try again.',
      },
    ];

    useDecryptionFileStore
      .getState()
      .setFiles([buildSyntheticEncryptedFile({ name: 'test.pslpts', kind: 'symmetric' })]);
    useDecryptionStore.getState().setFileKind('symmetric');
    useDecryptionStore.getState().setPassword(VALID_PASSWORD);

    render(<DtDownloadSection handleBack={() => {}} setStep={() => {}} />);

    for (let i = 0; i < errorCases.length; i++) {
      const { reply, expectedMessage } = errorCases[i]!;
      const btnName = i === 0 ? 'Decrypt and download' : 'Retry decryption';
      const startIndex = sw.posted.length;
      fireEvent.click(screen.getByRole('button', { name: btnName }));
      await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', startIndex);
      sw.dispatchReply(reply);

      expect(screen.getByText('Decryption failed')).toBeTruthy();
      expect(screen.getByText(expectedMessage)).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Retry decryption' })).toBeTruthy();
      expect((screen.getByRole('button', { name: 'Back' }) as HTMLButtonElement).disabled).toBe(
        false,
      );
    }

    // Final retry succeeds
    const finalIndex = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Retry decryption' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', finalIndex);
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION', finalIndex);
    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Decryption complete')).toBeTruthy();
  });

  test('handles file read failures during prepare, initial chunk, and continuation chunk, plus SW unavailability', async () => {
    // 1. Read failure during prepareCurrentFile
    useDecryptionFileStore
      .getState()
      .setFiles([createFailingFile('prep-fail.pslpts', 512, new Error('Prefix read failed'))]);
    useDecryptionStore.getState().setFileKind('symmetric');
    useDecryptionStore.getState().setPassword(VALID_PASSWORD);

    render(<DtDownloadSection handleBack={() => {}} setStep={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await waitFor(() => {
      expect(screen.getByText('Prefix read failed')).toBeTruthy();
    });

    // 2. Read failure during sendInitialChunk
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const failOnInit = buildSyntheticEncryptedFile({
      name: 'init-fail.pslpts',
      kind: 'symmetric',
      virtualSize: SYMMETRIC_FILE_HEADER_BYTES + 256,
      failAtOffset: SYMMETRIC_FILE_HEADER_BYTES,
      failError: new Error('Header/chunk read failed'),
    });
    useDecryptionFileStore.getState().setFiles([failOnInit]);
    useDecryptionStore.getState().setFileKind('symmetric');
    useDecryptionStore.getState().setPassword(VALID_PASSWORD);

    render(<DtDownloadSection handleBack={() => {}} setStep={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION');
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');
    await waitFor(() => {
      expect(screen.getByText('Header/chunk read failed')).toBeTruthy();
    });

    // 3. Read failure during sendNextChunk
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const failOnProceed = buildSyntheticEncryptedFile({
      name: 'proceed-fail.pslpts',
      kind: 'symmetric',
      virtualSize: SYMMETRIC_FILE_HEADER_BYTES + CIPHER_CHUNK_SPAN + 512,
      failAtOffset: SYMMETRIC_FILE_HEADER_BYTES + CIPHER_CHUNK_SPAN,
      failError: new Error('Second cipher chunk failed'),
    });
    useDecryptionFileStore.getState().setFiles([failOnProceed]);
    useDecryptionStore.getState().setFileKind('symmetric');
    useDecryptionStore.getState().setPassword(VALID_PASSWORD);

    render(<DtDownloadSection handleBack={() => {}} setStep={() => {}} />);
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION');
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');
    await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION');
    sw.dispatchReply('DECRYPTION_CONTINUE');
    await waitFor(() => {
      expect(screen.getByText('Second cipher chunk failed')).toBeTruthy();
    });

    // 4. Unsupported browser (no navigator.serviceWorker)
    cleanup();
    sw.restore();
    const restoreSwProp = removeServiceWorkerSupport();
    try {
      resetAllStores();
      useDecryptionFileStore
        .getState()
        .setFiles([buildSyntheticEncryptedFile({ name: 'a.pslpts', kind: 'symmetric' })]);
      useDecryptionStore.getState().setFileKind('symmetric');
      useDecryptionStore.getState().setPassword(VALID_PASSWORD);

      render(<DtDownloadSection handleBack={() => {}} setStep={() => {}} />);
      fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
      await waitFor(() => {
        expect(screen.getByText('Service Workers are not supported in this browser.')).toBeTruthy();
      });
    } finally {
      restoreSwProp();
      sw = installMockServiceWorker();
    }
  });

  test('uses event.source worker when provided and validates hook guards + unmount cleanup', async () => {
    // Direct hook guards
    const { result } = renderHook(() => useDecryptionDownloadFlow());
    act(() => {
      result.current.startDecryption();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'No files selected for decryption.',
      returnToKeys: false,
    });

    useDecryptionFileStore
      .getState()
      .setFiles([buildSyntheticEncryptedFile({ name: 'a.pslpts', kind: 'symmetric' })]);
    useDecryptionStore.getState().setFileKind('symmetric');
    act(() => {
      result.current.startDecryption();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'Enter a password before decrypting.',
      returnToKeys: true,
    });

    useDecryptionStore.getState().setFileKind('asymmetric');
    useDecryptionStore.getState().setSecretKey('   ');
    act(() => {
      result.current.startDecryption();
    });
    expect(result.current.status).toEqual({
      phase: 'error',
      message: 'Enter your private key before decrypting.',
      returnToKeys: true,
    });

    cleanup();
    resetAllStores();
    sw.clearPosted();

    // Custom event.source and unmount during 500ms inter-file delay
    const sourcePosts: unknown[] = [];
    const customSource = new FakeServiceWorker((entry) => sourcePosts.push(entry.command));

    useDecryptionFileStore
      .getState()
      .setFiles([
        buildSyntheticEncryptedFile({ name: 'f1.pslpts', kind: 'symmetric' }),
        buildSyntheticEncryptedFile({ name: 'f2.pslpts', kind: 'symmetric' }),
      ]);
    useDecryptionStore.getState().setFileKind('symmetric');
    useDecryptionStore.getState().setPassword(VALID_PASSWORD);

    const { unmount } = render(<DtDownloadSection handleBack={() => {}} setStep={() => {}} />);
    expect(sw.listenerCount('message')).toBe(1);

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION');
    sw.dispatchReply('FILE_PREPARED_DECRYPTION', {
      source: customSource as unknown as ServiceWorker,
    });
    await waitFor(() => {
      expect(sourcePosts).toHaveLength(1);
    });
    expect((sourcePosts[0] as { cmd: string }).cmd).toBe('INIT_SYMMETRIC_DECRYPTION');

    sw.dispatchReply('DECRYPTION_FINISHED');
    unmount();
    expect(sw.listenerCount('message')).toBe(0);

    await new Promise((resolve) => setTimeout(resolve, 650));
    expect(sw.posted).toHaveLength(1);
  });
});

describe('DecryptionTab — Digital Signature Verification & Ignore (DtKeySectionDs)', () => {
  test('detects SIGNED_SYMMETRIC_FILE / SIGNED_ASYMMETRIC_FILE, enforces signed minimum size, and rejects mixed signed/unsigned batches', async () => {
    // Signed symmetric file 1 byte too short (missing 1 byte of signature trailer)
    const tooShort = buildSyntheticEncryptedFile({
      name: 'short-signed.pslpts',
      kind: 'symmetric',
      signed: false,
      payloadSize: STREAM_ABYTES + DIGITAL_SIGNATURE_BYTES - 1,
    });
    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [tooShort]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('SIGNED_SYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByText('This file is not encrypted or is corrupted.')).toBeTruthy();
    });

    // Mixed signed and unsigned files rejected
    cleanup();
    resetAllStores();
    sw.clearPosted();
    const signedFile = buildSyntheticEncryptedFile({
      name: 'signed.pslpts',
      kind: 'symmetric',
      signed: true,
    });
    const unsignedFile = buildSyntheticEncryptedFile({
      name: 'unsigned.pslpts',
      kind: 'symmetric',
      signed: false,
    });
    const { container: c2 } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(c2), [signedFile, unsignedFile]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE', 0);
    sw.dispatchReply('SIGNED_SYMMETRIC_FILE');
    await sw.waitForCommand('CHECK_FILE', 1);
    sw.dispatchReply('SYMMETRIC_FILE');

    await waitFor(() => {
      expect(
        screen.getByText('Signed and unsigned files cannot be decrypted together.'),
      ).toBeTruthy();
    });
    expect(useDecryptionStore.getState().isSigned).toBe(false);
  });

  test('renders DtKeySectionDs inside DtKeySection for signed files, validates signing public key, and supports Ignore/Verify toggle', async () => {
    const signedFile = buildSyntheticEncryptedFile({
      name: 'contract.pslpts',
      kind: 'symmetric',
      extension: 'pdf',
      signed: true,
    });
    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [signedFile]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('SIGNED_SYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
    });
    expect(useDecryptionStore.getState().isSigned).toBe(true);

    const passwordInput = screen.getByLabelText('Password') as HTMLInputElement;
    const dsInput = screen.getByLabelText("Author's signing public key") as HTMLInputElement;
    const nextBtn = screen.getByRole('button', { name: 'Next' }) as HTMLButtonElement;

    // Entering password alone keeps Next disabled while signature verification is active
    setInputValue(passwordInput, VALID_PASSWORD);
    expect(nextBtn.disabled).toBe(true);

    // Invalid keys, KEM public key, and signing private key are rejected
    setInputValue(dsInput, 'not-a-key');
    expect(dsInput.getAttribute('aria-invalid')).toBe('true');
    expect(nextBtn.disabled).toBe(true);

    setInputValue(dsInput, VALID_PUBLIC_KEY);
    expect(nextBtn.disabled).toBe(true);

    setInputValue(dsInput, VALID_SIGNING_SECRET_KEY);
    expect(nextBtn.disabled).toBe(true);

    // Default PUBLIC KEY PEM label is rejected for signing public keys
    setInputValue(dsInput, formatKeyToPem(VALID_SIGNING_PUBLIC_KEY, 'public'));
    expect(nextBtn.disabled).toBe(true);

    // Valid PEM signing public key enables Next
    setInputValue(dsInput, formatKeyToPem(VALID_SIGNING_PUBLIC_KEY, 'signingPublic'));
    expect(useDecryptionStore.getState().signingPublicKey).toBe(VALID_SIGNING_PUBLIC_KEY);
    expect(screen.getByText('Valid ML-DSA-87 public key')).toBeTruthy();
    expect(nextBtn.disabled).toBe(false);

    // Clear button clears key and disables Next
    fireEvent.click(screen.getByRole('button', { name: 'Clear signing public key' }));
    expect(useDecryptionStore.getState().signingPublicKey).toBe('');
    expect(nextBtn.disabled).toBe(true);

    // Load signing public key from .pem file
    const dsFileInput = container.querySelector(
      '#dec-signing-public-key-input-file',
    ) as HTMLInputElement;
    selectFilesInInput(dsFileInput, [createFile('too-big.pem', 'A'.repeat(10_001))]);
    await waitFor(() => {
      expect(screen.getByText('Key file is too large (max 10KB).')).toBeTruthy();
    });

    selectFilesInInput(dsFileInput, [
      createFile('author.public.pem', formatKeyToPem(VALID_SIGNING_PUBLIC_KEY, 'signingPublic')),
    ]);
    await waitFor(() => {
      expect(screen.getByText('Valid ML-DSA-87 public key')).toBeTruthy();
    });
    expect(nextBtn.disabled).toBe(false);

    // Clicking Ignore dismisses DS input and enables traditional decryption without signing key
    fireEvent.click(screen.getByRole('button', { name: 'Ignore' }));
    expect(useDecryptionStore.getState().signatureIgnored).toBe(true);
    expect(screen.queryByLabelText("Author's signing public key")).toBeNull();
    expect(screen.getByText('Digital signature ignored')).toBeTruthy();
    expect(nextBtn.disabled).toBe(false);

    // Clicking Verify restores signing public key input
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    expect(useDecryptionStore.getState().signatureIgnored).toBe(false);
    expect(screen.getByLabelText("Author's signing public key")).toBeTruthy();
  });

  test('verifies signature before testing decryption, handles SIGNATURE_INVALID, and strips signature trailer during test & download', async () => {
    const payloadSize = STREAM_ABYTES + 64;
    const signedFile = buildSyntheticEncryptedFile({
      name: 'memo.pslpts',
      kind: 'asymmetric',
      extension: 'txt',
      payloadSize,
      signed: true,
    });
    const expectedSignedPayloadLen = ASYMMETRIC_FILE_HEADER_BYTES + payloadSize;
    expect(signedFile.size).toBe(expectedSignedPayloadLen + DIGITAL_SIGNATURE_BYTES);

    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [signedFile]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('SIGNED_ASYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter private key' })).toBeTruthy();
    });

    setInputValue(screen.getByLabelText('Your private key') as HTMLInputElement, VALID_SECRET_KEY);
    setInputValue(
      screen.getByLabelText("Author's signing public key") as HTMLInputElement,
      VALID_SIGNING_PUBLIC_KEY,
    );

    let offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // First command MUST be INIT_SIGNATURE_VERIFICATION with exact signature & signed payload slices
    const verifyCmd = await sw.waitForCommand('INIT_SIGNATURE_VERIFICATION', offset);
    expect(verifyCmd.command.signingPublicKey).toBe(VALID_SIGNING_PUBLIC_KEY);
    expect((verifyCmd.command.signature as ArrayBuffer).byteLength).toBe(DIGITAL_SIGNATURE_BYTES);
    expect((verifyCmd.command.chunk as ArrayBuffer).byteLength).toBe(expectedSignedPayloadLen);
    expect(verifyCmd.command.last).toBe(true);
    expect(screen.getByRole('button', { name: 'Verifying signature…' })).toBeTruthy();

    // SIGNATURE_INVALID error shows inline in DtKeySectionDs
    sw.dispatchReply('SIGNATURE_INVALID');
    await waitFor(() => {
      expect(
        screen.getByText(
          'Signature verification failed. This file may have been modified or signed with a different key.',
        ),
      ).toBeTruthy();
    });

    // Retry and succeed verification -> proceeds to TEST_ASYMMETRIC_DECRYPTION with signature stripped!
    offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    await sw.waitForCommand('INIT_SIGNATURE_VERIFICATION', offset);
    sw.dispatchReply('SIGNATURE_VERIFIED');

    const testCmd = await sw.waitForCommand('TEST_ASYMMETRIC_DECRYPTION', offset);
    expect((testCmd.command.chunk as ArrayBuffer).byteLength).toBe(payloadSize);
    expect(testCmd.command.last).toBe(true);

    sw.dispatchReply('DECRYPTION_TEST_PASSED');
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
    });
    expect(screen.getByText('Digital signature verified (ML-DSA-87 + SHA-512)')).toBeTruthy();

    // Download also strips the trailing signature from INIT_ASYMMETRIC_DECRYPTION
    offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', offset);
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');

    const initDec = await sw.waitForCommand('INIT_ASYMMETRIC_DECRYPTION', offset);
    expect((initDec.command.chunk as ArrayBuffer).byteLength).toBe(payloadSize);
    expect(initDec.command.last).toBe(true);

    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Decryption complete')).toBeTruthy();
    expect(screen.getByText('Author digital signature was verified.')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Decrypt more files' }));
    expect(useDecryptionStore.getState().isSigned).toBe(false);
    expect(useDecryptionStore.getState().signatureVerified).toBe(false);
    expect(useDecryptionStore.getState().signingPublicKey).toBe('');
  });

  test('Ignore button skips INIT_SIGNATURE_VERIFICATION and goes straight through traditional decryption with signature stripped', async () => {
    const payloadSize = STREAM_ABYTES + 48;
    const signedFile = buildSyntheticEncryptedFile({
      name: 'ignored.pslpts',
      kind: 'symmetric',
      extension: 'txt',
      payloadSize,
      signed: true,
    });

    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [signedFile]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('SIGNED_SYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
    });

    setInputValue(screen.getByLabelText('Password') as HTMLInputElement, VALID_PASSWORD);
    fireEvent.click(screen.getByRole('button', { name: 'Ignore' }));

    const offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    const testCmd = await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset);
    expect(
      sw.posted.slice(offset).some((p) => p.command.cmd === 'INIT_SIGNATURE_VERIFICATION'),
    ).toBe(false);
    expect((testCmd.command.chunk as ArrayBuffer).byteLength).toBe(payloadSize);
    expect(testCmd.command.last).toBe(true);

    sw.dispatchReply('DECRYPTION_TEST_PASSED');
    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Review' })).toBeTruthy();
    });
    expect(screen.getByText('Digital signature ignored (author not verified)')).toBeTruthy();

    const dlOffset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt and download' }));
    await sw.waitForCommand('PREPARE_FILE_NAME_DECRYPTION', dlOffset);
    sw.dispatchReply('FILE_PREPARED_DECRYPTION');

    const initDec = await sw.waitForCommand('INIT_SYMMETRIC_DECRYPTION', dlOffset);
    expect((initDec.command.chunk as ArrayBuffer).byteLength).toBe(payloadSize);
    expect(initDec.command.last).toBe(true);

    sw.dispatchReply('DECRYPTION_FINISHED');
    expect(screen.getByText('Digital signature verification was skipped.')).toBeTruthy();
  });

  test('streams multi-chunk signed file signature verification via PROCEED_SIGNATURE_VERIFICATION', async () => {
    const signedPayloadSize = CHUNK_SIZE + 512;
    const totalSize = signedPayloadSize + DIGITAL_SIGNATURE_BYTES;
    const bigSignedFile = buildSyntheticEncryptedFile({
      name: 'huge-signed.pslpts',
      kind: 'symmetric',
      extension: 'bin',
      signed: true,
      virtualSize: totalSize,
    });

    const { container } = render(<DecryptionTab />);
    selectFilesInInput(getDropzoneFileInput(container), [bigSignedFile]);
    fireEvent.click(screen.getByRole('button', { name: 'Start decryption' }));
    await sw.waitForCommand('CHECK_FILE');
    sw.dispatchReply('SIGNED_SYMMETRIC_FILE');

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 2, name: 'Enter password' })).toBeTruthy();
    });

    setInputValue(screen.getByLabelText('Password') as HTMLInputElement, VALID_PASSWORD);
    setInputValue(
      screen.getByLabelText("Author's signing public key") as HTMLInputElement,
      VALID_SIGNING_PUBLIC_KEY,
    );

    const offset = sw.posted.length;
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    const initVerify = await sw.waitForCommand('INIT_SIGNATURE_VERIFICATION', offset);
    expect((initVerify.command.signature as ArrayBuffer).byteLength).toBe(DIGITAL_SIGNATURE_BYTES);
    expect((initVerify.command.chunk as ArrayBuffer).byteLength).toBe(CHUNK_SIZE);
    expect(initVerify.command.last).toBe(false);

    sw.dispatchReply('VERIFICATION_CONTINUE');

    const proceedVerify = await sw.waitForCommand('PROCEED_SIGNATURE_VERIFICATION', offset);
    expect((proceedVerify.command.chunk as ArrayBuffer).byteLength).toBe(512);
    expect(proceedVerify.command.last).toBe(true);

    sw.dispatchReply('SIGNATURE_VERIFIED');
    const testCmd = await sw.waitForCommand('TEST_SYMMETRIC_DECRYPTION', offset);
    expect((testCmd.command.chunk as ArrayBuffer).byteLength).toBe(CIPHER_CHUNK_SPAN);
    expect(testCmd.command.last).toBe(false);
  });
});
