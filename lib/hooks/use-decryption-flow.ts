import { useEffect, useEffectEvent, useRef, useState } from 'react';
import { extractKeyBase64 } from '@/lib/utils';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  CHUNK_SIZE,
  DIGITAL_SIGNATURE_BYTES,
  FILE_PREFIX_BYTES,
  STREAM_ABYTES,
  SYMMETRIC_FILE_HEADER_BYTES,
} from '../constants';
import { validateSecretKey, validateSigningPublicKey } from '../crypto';
import { useDecryptionFileStore, useDecryptionStore } from '../store';
import {
  getActiveServiceWorker,
  postWorkerCommand,
  triggerServiceWorkerDownload,
} from '../sw-client';
import { extractExtensionFromPrefix, toDecryptedFilename } from '../utils';

import type {
  CheckFilesStatus,
  DecryptionDownloadStatus,
  TestDecryptionStatus,
} from '@/types/sw-client.types';
import type { FileKind, SwCommand, SwReply } from '@/types/sw.types';

const NEXT_FILE_DELAY_MS = 500;
const WORKER_PING_MS = 15_000;
const CIPHER_CHUNK_SPAN = CHUNK_SIZE + STREAM_ABYTES;

function headerBytesFor(kind: FileKind): number {
  return kind === 'symmetric' ? SYMMETRIC_FILE_HEADER_BYTES : ASYMMETRIC_FILE_HEADER_BYTES;
}

function cipherEndFor(file: File, isSigned: boolean): number {
  return isSigned ? Math.max(0, file.size - DIGITAL_SIGNATURE_BYTES) : file.size;
}

function replyOf(event: MessageEvent): SwReply | undefined {
  const data: unknown = event.data;
  if (typeof data !== 'object' || data === null || !('reply' in data)) return undefined;
  return typeof data.reply === 'string' ? (data.reply as SwReply) : undefined;
}

function sourceOf(event: MessageEvent): ServiceWorker | null {
  return typeof ServiceWorker !== 'undefined' && event.source instanceof ServiceWorker
    ? event.source
    : null;
}

function useWorkerKeepAlive(active: boolean) {
  useEffect(() => {
    if (!active || typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
      return;
    }

    const pingInterval = setInterval(() => {
      void navigator.serviceWorker.ready.then((registration) => {
        registration.active?.postMessage({ cmd: 'PING' } satisfies SwCommand);
      });
    }, WORKER_PING_MS);

    return () => clearInterval(pingInterval);
  }, [active]);
}

interface CheckFilesRun {
  id: number;
  files: File[];
  fileIndex: number;
  detectedKind: FileKind | null;
  detectedSigned: boolean | null;
  decryptedNames: string[];
  pendingName: string;
  cancelled: boolean;
}

export function useCheckFilesFlow(onSuccess: () => void) {
  const [status, setStatus] = useState<CheckFilesStatus>({ phase: 'idle' });
  const runRef = useRef<CheckFilesRun | null>(null);
  const runIdRef = useRef(0);

  function cancelCheck() {
    if (runRef.current) {
      runRef.current.cancelled = true;
      runRef.current = null;
    }
    setStatus({ phase: 'idle' });
  }

  function abortCheck(message: string, fileName?: string) {
    if (runRef.current) {
      runRef.current.cancelled = true;
      runRef.current = null;
    }
    setStatus({ phase: 'error', message, fileName });
  }

  async function checkCurrentFile(run: CheckFilesRun, source: ServiceWorker | null = null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    setStatus({
      phase: 'checking',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
    });

    try {
      const worker = source ?? (await getActiveServiceWorker());
      const prefix = await file.slice(0, FILE_PREFIX_BYTES).arrayBuffer();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const extension = extractExtensionFromPrefix(new Uint8Array(prefix));
      run.pendingName = toDecryptedFilename(file.name, extension);

      postWorkerCommand(worker, { cmd: 'CHECK_FILE', prefix }, [prefix]);
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message = error instanceof Error ? error.message : 'Failed to inspect file.';
      abortCheck(message, run.files.length > 1 ? file.name : undefined);
    }
  }

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const run = runRef.current;
    if (!run || run.cancelled) return;

    const reply = replyOf(event);
    if (!reply) return;

    const currentFile = run.files[run.fileIndex];
    const currentFileName = run.files.length > 1 ? currentFile?.name : undefined;

    switch (reply) {
      case 'SYMMETRIC_FILE':
      case 'ASYMMETRIC_FILE':
      case 'SIGNED_SYMMETRIC_FILE':
      case 'SIGNED_ASYMMETRIC_FILE': {
        const kind: FileKind =
          reply === 'SYMMETRIC_FILE' || reply === 'SIGNED_SYMMETRIC_FILE'
            ? 'symmetric'
            : 'asymmetric';
        const signed = reply === 'SIGNED_SYMMETRIC_FILE' || reply === 'SIGNED_ASYMMETRIC_FILE';
        const minSize =
          headerBytesFor(kind) + STREAM_ABYTES + (signed ? DIGITAL_SIGNATURE_BYTES : 0);
        if (!currentFile || currentFile.size < minSize) {
          abortCheck('This file is not encrypted or is corrupted.', currentFileName);
          return;
        }

        if (run.detectedKind && run.detectedKind !== kind) {
          abortCheck('Files encrypted with different methods cannot be decrypted together.');
          return;
        }

        if (run.detectedSigned !== null && run.detectedSigned !== signed) {
          abortCheck('Signed and unsigned files cannot be decrypted together.');
          return;
        }

        run.detectedKind = kind;
        run.detectedSigned = signed;
        run.decryptedNames.push(run.pendingName);

        const nextIndex = run.fileIndex + 1;
        if (nextIndex < run.files.length) {
          run.fileIndex = nextIndex;
          void checkCurrentFile(run, sourceOf(event));
          return;
        }

        runRef.current = null;
        const store = useDecryptionStore.getState();
        store.setFileKind(kind);
        store.setIsSigned(signed);
        store.setSignatureIgnored(false);
        store.setSignatureVerified(false);
        store.setDecryptedNames(run.decryptedNames);
        setStatus({ phase: 'idle' });
        onSuccess();
        break;
      }
      case 'INVALID_FILE':
        abortCheck('This file is not encrypted or is corrupted.', currentFileName);
        break;
      case 'UNSUPPORTED_FILE_VERSION':
        abortCheck('This file was encrypted with an unsupported version.', currentFileName);
        break;
      default:
        break;
    }
  });

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;

    const handleMessage = (event: Event) => {
      onWorkerMessage(event as MessageEvent);
    };
    navigator.serviceWorker.addEventListener('message', handleMessage);
    navigator.serviceWorker.startMessages?.();

    return () => {
      navigator.serviceWorker.removeEventListener('message', handleMessage);
      if (runRef.current) {
        runRef.current.cancelled = true;
        runRef.current = null;
      }
    };
  }, []);

  function startCheck() {
    if (runRef.current && !runRef.current.cancelled) return;

    const currentFiles = useDecryptionFileStore.getState().files;
    if (currentFiles.length === 0) {
      setStatus({ phase: 'error', message: 'No files selected for decryption.' });
      return;
    }

    runIdRef.current += 1;
    const run: CheckFilesRun = {
      id: runIdRef.current,
      files: [...currentFiles],
      fileIndex: 0,
      detectedKind: null,
      detectedSigned: null,
      decryptedNames: [],
      pendingName: '',
      cancelled: false,
    };
    runRef.current = run;
    void checkCurrentFile(run);
  }

  return {
    status,
    startCheck,
    cancelCheck,
  };
}

interface TestDecryptionRun {
  id: number;
  files: File[];
  fileKind: FileKind;
  isSigned: boolean;
  verifySignature: boolean;
  signingPublicKey: string;
  password: string;
  secretKey: string;
  stage: 'verifying' | 'testing';
  fileIndex: number;
  verifyOffset: number;
  cancelled: boolean;
}

export function useTestDecryptionFlow(onSuccess: () => void) {
  const [status, setStatus] = useState<TestDecryptionStatus>({ phase: 'idle' });
  const runRef = useRef<TestDecryptionRun | null>(null);
  const runIdRef = useRef(0);

  useWorkerKeepAlive(status.phase === 'testing' || status.phase === 'verifying');

  function clearError() {
    setStatus((current) => (current.phase === 'error' ? { phase: 'idle' } : current));
  }

  function abortTest(
    message: string,
    kind: 'credential' | 'signature' | 'file',
    fileName?: string,
  ) {
    if (runRef.current) {
      runRef.current.cancelled = true;
      runRef.current = null;
    }
    setStatus({ phase: 'error', message, kind, fileName });
  }

  async function verifyCurrentFile(run: TestDecryptionRun, source: ServiceWorker | null = null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    setStatus({
      phase: 'verifying',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
      percent: null,
    });

    try {
      const worker = source ?? (await getActiveServiceWorker());
      const signedEnd = cipherEndFor(file, true);
      const firstEnd = Math.min(CHUNK_SIZE, signedEnd);
      const [signature, chunk] = await Promise.all([
        file.slice(signedEnd, file.size).arrayBuffer(),
        file.slice(0, firstEnd).arrayBuffer(),
      ]);
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const last = firstEnd >= signedEnd;
      run.verifyOffset = firstEnd;

      postWorkerCommand(
        worker,
        {
          cmd: 'INIT_SIGNATURE_VERIFICATION',
          signingPublicKey: run.signingPublicKey,
          signature,
          chunk,
          last,
        },
        [signature, chunk],
      );
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message =
        error instanceof Error ? error.message : 'Failed to verify digital signature.';
      abortTest(message, 'file', run.files.length > 1 ? file.name : undefined);
    }
  }

  async function verifyNextChunk(run: TestDecryptionRun, source: ServiceWorker | null = null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    const signedEnd = cipherEndFor(file, true);
    const percent =
      signedEnd > 0 ? Math.min(99, Math.round((run.verifyOffset / signedEnd) * 100)) : 100;

    setStatus({
      phase: 'verifying',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
      percent,
    });

    try {
      const worker = source ?? (await getActiveServiceWorker());
      const start = run.verifyOffset;
      const chunkEnd = Math.min(start + CHUNK_SIZE, signedEnd);
      const chunk = await file.slice(start, chunkEnd).arrayBuffer();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const last = chunkEnd >= signedEnd;
      run.verifyOffset = chunkEnd;

      postWorkerCommand(worker, { cmd: 'PROCEED_SIGNATURE_VERIFICATION', chunk, last }, [chunk]);
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message =
        error instanceof Error ? error.message : 'Failed to continue signature verification.';
      abortTest(message, 'file', run.files.length > 1 ? file.name : undefined);
    }
  }

  async function testCurrentFile(run: TestDecryptionRun, source: ServiceWorker | null = null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    setStatus({
      phase: 'testing',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
    });

    try {
      const worker = source ?? (await getActiveServiceWorker());
      const headerSize = headerBytesFor(run.fileKind);
      const cipherEnd = cipherEndFor(file, run.isSigned);
      const chunkEnd = Math.min(headerSize + CIPHER_CHUNK_SPAN, cipherEnd);
      const [fileHeader, chunk] = await Promise.all([
        file.slice(0, headerSize).arrayBuffer(),
        file.slice(headerSize, chunkEnd).arrayBuffer(),
      ]);
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const last = chunkEnd >= cipherEnd;

      if (run.fileKind === 'asymmetric') {
        postWorkerCommand(
          worker,
          {
            cmd: 'TEST_ASYMMETRIC_DECRYPTION',
            secretKey: run.secretKey,
            fileHeader,
            chunk,
            last,
          },
          [fileHeader, chunk],
        );
        return;
      }

      postWorkerCommand(
        worker,
        {
          cmd: 'TEST_SYMMETRIC_DECRYPTION',
          password: run.password,
          fileHeader,
          chunk,
          last,
        },
        [fileHeader, chunk],
      );
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message = error instanceof Error ? error.message : 'Failed to verify decryption key.';
      abortTest(message, 'file', run.files.length > 1 ? file.name : undefined);
    }
  }

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const run = runRef.current;
    if (!run || run.cancelled) return;

    const reply = replyOf(event);
    if (!reply) return;

    const currentFile = run.files[run.fileIndex];
    const currentFileName = run.files.length > 1 ? currentFile?.name : undefined;

    if (run.stage === 'verifying') {
      switch (reply) {
        case 'VERIFICATION_CONTINUE':
          void verifyNextChunk(run, sourceOf(event));
          break;
        case 'SIGNATURE_VERIFIED': {
          const nextIndex = run.fileIndex + 1;
          if (nextIndex < run.files.length) {
            run.fileIndex = nextIndex;
            run.verifyOffset = 0;
            void verifyCurrentFile(run, sourceOf(event));
            return;
          }
          run.stage = 'testing';
          run.fileIndex = 0;
          void testCurrentFile(run, sourceOf(event));
          break;
        }
        case 'INVALID_SIGNING_PUBLIC_KEY':
          abortTest("The author's signing public key is invalid.", 'signature');
          break;
        case 'SIGNATURE_INVALID':
          abortTest(
            'Signature verification failed. This file may have been modified or signed with a different key.',
            'signature',
            currentFileName,
          );
          break;
        case 'INVALID_FILE':
          abortTest('This file is not encrypted or is corrupted.', 'file', currentFileName);
          break;
        default:
          break;
      }
      return;
    }

    switch (reply) {
      case 'DECRYPTION_TEST_PASSED': {
        const nextIndex = run.fileIndex + 1;
        if (nextIndex < run.files.length) {
          run.fileIndex = nextIndex;
          void testCurrentFile(run, sourceOf(event));
          return;
        }
        runRef.current = null;
        useDecryptionStore.getState().setSignatureVerified(run.verifySignature);
        setStatus({ phase: 'idle' });
        onSuccess();
        break;
      }
      case 'INVALID_PASSWORD':
        abortTest('The decryption password is invalid.', 'credential');
        break;
      case 'WRONG_PASSWORD':
        abortTest('Wrong password.', 'credential', currentFileName);
        break;
      case 'INVALID_SECRET_KEY':
        abortTest('Your private key is invalid.', 'credential');
        break;
      case 'WRONG_SECRET_KEY':
        abortTest('Wrong private key.', 'credential', currentFileName);
        break;
      case 'INVALID_FILE':
        abortTest('This file is not encrypted or is corrupted.', 'file', currentFileName);
        break;
      default:
        break;
    }
  });

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;

    const handleMessage = (event: Event) => {
      onWorkerMessage(event as MessageEvent);
    };
    navigator.serviceWorker.addEventListener('message', handleMessage);
    navigator.serviceWorker.startMessages?.();

    return () => {
      navigator.serviceWorker.removeEventListener('message', handleMessage);
      if (runRef.current) {
        runRef.current.cancelled = true;
        runRef.current = null;
      }
    };
  }, []);

  function startTest() {
    if (runRef.current && !runRef.current.cancelled) return;

    const currentFiles = useDecryptionFileStore.getState().files;
    const { fileKind, isSigned, signatureIgnored, signingPublicKey, password, secretKey } =
      useDecryptionStore.getState();

    if (currentFiles.length === 0 || !fileKind) {
      setStatus({
        phase: 'error',
        message: 'No files selected for decryption.',
        kind: 'file',
      });
      return;
    }

    const shouldVerify = isSigned && !signatureIgnored;
    const trimmedSigningPublicKey = signingPublicKey.trim();
    const resolvedSigningPublicKey =
      extractKeyBase64(trimmedSigningPublicKey, 'signingPublic') ?? trimmedSigningPublicKey;

    if (shouldVerify) {
      const parsedSigningKey = validateSigningPublicKey(trimmedSigningPublicKey);
      if (!parsedSigningKey) {
        setStatus({
          phase: 'error',
          message:
            'Invalid signing public key. Paste a valid ML-DSA-87 public key or load a .pem file.',
          kind: 'signature',
        });
        return;
      }
    }

    if (fileKind === 'symmetric' && !password) {
      setStatus({
        phase: 'error',
        message: 'Enter a password before continuing.',
        kind: 'credential',
      });
      return;
    }

    const trimmedSecretKey = secretKey.trim();
    const resolvedSecretKey = extractKeyBase64(trimmedSecretKey, 'private') ?? trimmedSecretKey;
    if (fileKind === 'asymmetric') {
      const parsed = validateSecretKey(trimmedSecretKey);
      if (!parsed) {
        setStatus({
          phase: 'error',
          message:
            'Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.',
          kind: 'credential',
        });
        return;
      }
      parsed.fill(0);
    }

    runIdRef.current += 1;
    const run: TestDecryptionRun = {
      id: runIdRef.current,
      files: [...currentFiles],
      fileKind,
      isSigned,
      verifySignature: shouldVerify,
      signingPublicKey: resolvedSigningPublicKey,
      password,
      secretKey: resolvedSecretKey,
      stage: shouldVerify ? 'verifying' : 'testing',
      fileIndex: 0,
      verifyOffset: 0,
      cancelled: false,
    };
    runRef.current = run;
    if (shouldVerify) {
      void verifyCurrentFile(run);
    } else {
      void testCurrentFile(run);
    }
  }

  return {
    status,
    startTest,
    clearError,
  };
}

interface DecryptionDownloadRun {
  id: number;
  files: File[];
  fileKind: FileKind;
  isSigned: boolean;
  password: string;
  secretKey: string;
  fileIndex: number;
  offset: number;
  cancelled: boolean;
}

export function useDecryptionDownloadFlow() {
  const [status, setStatus] = useState<DecryptionDownloadStatus>({ phase: 'idle' });
  const runRef = useRef<DecryptionDownloadRun | null>(null);
  const runIdRef = useRef(0);
  const nextFileTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const downloadCleanupRef = useRef<(() => void) | null>(null);

  useWorkerKeepAlive(status.phase === 'decrypting');

  function clearNextFileTimer() {
    if (nextFileTimerRef.current !== null) {
      clearTimeout(nextFileTimerRef.current);
      nextFileTimerRef.current = null;
    }
  }

  function clearDownloadFrame() {
    if (downloadCleanupRef.current !== null) {
      downloadCleanupRef.current();
      downloadCleanupRef.current = null;
    }
  }

  function abortRun(message: string, returnToKeys = false) {
    clearNextFileTimer();
    clearDownloadFrame();
    if (runRef.current) {
      runRef.current.cancelled = true;
      runRef.current = null;
    }
    setStatus({ phase: 'error', message, returnToKeys });
  }

  async function prepareCurrentFile(run: DecryptionDownloadRun) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    setStatus({
      phase: 'decrypting',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
      percent: null,
    });

    try {
      const worker = await getActiveServiceWorker();
      const prefix = await file.slice(0, FILE_PREFIX_BYTES).arrayBuffer();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      postWorkerCommand(
        worker,
        {
          cmd: 'PREPARE_FILE_NAME_DECRYPTION',
          filename: file.name,
          prefix,
        },
        [prefix],
      );
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message = error instanceof Error ? error.message : 'Failed to start decryption.';
      abortRun(message);
    }
  }

  async function sendInitialChunk(run: DecryptionDownloadRun, source: ServiceWorker | null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    try {
      const id = crypto.randomUUID();
      clearDownloadFrame();
      downloadCleanupRef.current = triggerServiceWorkerDownload(`/file?download=${id}`);

      const worker = source ?? (await getActiveServiceWorker());
      const headerSize = headerBytesFor(run.fileKind);
      const cipherEnd = cipherEndFor(file, run.isSigned);
      const chunkEnd = Math.min(headerSize + CIPHER_CHUNK_SPAN, cipherEnd);
      const [fileHeader, chunk] = await Promise.all([
        file.slice(0, headerSize).arrayBuffer(),
        file.slice(headerSize, chunkEnd).arrayBuffer(),
      ]);
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const nextOffset = chunkEnd;
      const last = nextOffset >= cipherEnd;
      run.offset = nextOffset;

      if (run.fileKind === 'asymmetric') {
        postWorkerCommand(
          worker,
          {
            cmd: 'INIT_ASYMMETRIC_DECRYPTION',
            secretKey: run.secretKey,
            fileHeader,
            chunk,
            last,
          },
          [fileHeader, chunk],
        );
        return;
      }

      postWorkerCommand(
        worker,
        {
          cmd: 'INIT_SYMMETRIC_DECRYPTION',
          password: run.password,
          fileHeader,
          chunk,
          last,
        },
        [fileHeader, chunk],
      );
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message =
        error instanceof Error ? error.message : 'Failed to read file for decryption.';
      abortRun(message);
    }
  }

  async function sendNextChunk(run: DecryptionDownloadRun, source: ServiceWorker | null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    const headerSize = headerBytesFor(run.fileKind);
    const cipherEnd = cipherEndFor(file, run.isSigned);
    const payloadSize = Math.max(0, cipherEnd - headerSize);
    const processed = Math.max(0, run.offset - headerSize);
    const percent =
      payloadSize > 0 ? Math.min(99, Math.round((processed / payloadSize) * 100)) : 100;

    setStatus({
      phase: 'decrypting',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
      percent,
    });

    try {
      const worker = source ?? (await getActiveServiceWorker());
      const start = run.offset;
      const chunkEnd = Math.min(start + CIPHER_CHUNK_SPAN, cipherEnd);
      const chunk = await file.slice(start, chunkEnd).arrayBuffer();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const nextOffset = chunkEnd;
      const last = nextOffset >= cipherEnd;
      run.offset = nextOffset;

      postWorkerCommand(worker, { cmd: 'PROCEED_DECRYPTION', chunk, last }, [chunk]);
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message = error instanceof Error ? error.message : 'Failed to continue decryption.';
      abortRun(message);
    }
  }

  function handleFileFinished(run: DecryptionDownloadRun) {
    if (run.cancelled || runRef.current?.id !== run.id) return;

    const nextIndex = run.fileIndex + 1;
    if (nextIndex < run.files.length) {
      const currentFile = run.files[run.fileIndex];
      if (currentFile) {
        setStatus({
          phase: 'decrypting',
          fileIndex: run.fileIndex,
          totalFiles: run.files.length,
          fileName: currentFile.name,
          percent: 100,
        });
      }

      run.fileIndex = nextIndex;
      run.offset = 0;

      clearNextFileTimer();
      nextFileTimerRef.current = setTimeout(() => {
        nextFileTimerRef.current = null;
        void prepareCurrentFile(run);
      }, NEXT_FILE_DELAY_MS);
      return;
    }

    runRef.current = null;
    setStatus({ phase: 'completed', decryptedCount: run.files.length });
  }

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const run = runRef.current;
    if (!run || run.cancelled) return;

    const reply = replyOf(event);
    if (!reply) return;

    const source = sourceOf(event);

    switch (reply) {
      case 'FILE_PREPARED_DECRYPTION':
        void sendInitialChunk(run, source);
        break;
      case 'DECRYPTION_CONTINUE':
        void sendNextChunk(run, source);
        break;
      case 'DECRYPTION_FINISHED':
        handleFileFinished(run);
        break;
      case 'INVALID_PASSWORD':
        abortRun('The decryption password is invalid.', true);
        break;
      case 'WRONG_PASSWORD':
        abortRun('Wrong password for this file.', true);
        break;
      case 'INVALID_SECRET_KEY':
        abortRun('Your private key is invalid.', true);
        break;
      case 'WRONG_SECRET_KEY':
        abortRun('Wrong private key for this file.', true);
        break;
      case 'INVALID_FILE':
        abortRun('This file is not encrypted or is corrupted.', false);
        break;
      case 'UNSUPPORTED_FILE_VERSION':
        abortRun('This file was encrypted with an unsupported version.', false);
        break;
      case 'DECRYPTION_FAILED':
        abortRun('Decryption failed. The file may be corrupted or tampered with.', false);
        break;
      case 'DOWNLOAD_STREAM_ERROR':
        abortRun(
          'Could not start the download stream. Check if your browser or an extension blocked the download, then try again.',
          false,
        );
        break;
      default:
        break;
    }
  });

  useEffect(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;

    const handleMessage = (event: Event) => {
      onWorkerMessage(event as MessageEvent);
    };
    navigator.serviceWorker.addEventListener('message', handleMessage);
    navigator.serviceWorker.startMessages?.();

    return () => {
      navigator.serviceWorker.removeEventListener('message', handleMessage);
      clearNextFileTimer();
      clearDownloadFrame();
      if (runRef.current) {
        runRef.current.cancelled = true;
        runRef.current = null;
      }
    };
  }, []);

  function startDecryption() {
    if (runRef.current && !runRef.current.cancelled) return;

    const currentFiles = useDecryptionFileStore.getState().files;
    const { fileKind, isSigned, password, secretKey } = useDecryptionStore.getState();

    if (currentFiles.length === 0 || !fileKind) {
      setStatus({
        phase: 'error',
        message: 'No files selected for decryption.',
        returnToKeys: false,
      });
      return;
    }

    const trimmedSecretKey = secretKey.trim();
    const resolvedSecretKey = extractKeyBase64(trimmedSecretKey, 'private') ?? trimmedSecretKey;
    if (fileKind === 'symmetric' && !password) {
      setStatus({
        phase: 'error',
        message: 'Enter a password before decrypting.',
        returnToKeys: true,
      });
      return;
    }
    if (fileKind === 'asymmetric' && !trimmedSecretKey) {
      setStatus({
        phase: 'error',
        message: 'Enter your private key before decrypting.',
        returnToKeys: true,
      });
      return;
    }

    clearNextFileTimer();
    runIdRef.current += 1;
    const run: DecryptionDownloadRun = {
      id: runIdRef.current,
      files: [...currentFiles],
      fileKind,
      isSigned,
      password,
      secretKey: resolvedSecretKey,
      fileIndex: 0,
      offset: 0,
      cancelled: false,
    };
    runRef.current = run;
    void prepareCurrentFile(run);
  }

  return {
    status,
    startDecryption,
  };
}
