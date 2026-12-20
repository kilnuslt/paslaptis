import { useCallback, useEffect, useRef, useState } from 'react';
import { extractKeyBase64 } from '@/lib/utils';
import { CHUNK_SIZE } from '../constants';
import { EncryptionMethod, useEncryptionStore, useFileStore } from '../store';
import {
  getActiveServiceWorker,
  postWorkerCommand,
  triggerServiceWorkerDownload,
} from '../sw-client';

import { DownloadStatus } from '@/types/sw-client.types';
import { SwCommand } from '@/types/sw.types';

const NEXT_FILE_DELAY_MS = 500;
const WORKER_PING_MS = 15_000;

interface EncryptionRun {
  id: number;
  files: File[];
  method: EncryptionMethod;
  password: string;
  publicKey: string;
  signingSecretKey?: string;
  fileIndex: number;
  offset: number;
  cancelled: boolean;
}

export function useEncryptionFlow() {
  const [status, setStatus] = useState<DownloadStatus>({ phase: 'idle' });

  const runRef = useRef<EncryptionRun | null>(null);
  const runIdRef = useRef(0);
  const nextFileTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const downloadCleanupRef = useRef<(() => void) | null>(null);

  const isEncrypting = status.phase === 'encrypting';

  const clearNextFileTimer = useCallback(() => {
    if (nextFileTimerRef.current !== null) {
      clearTimeout(nextFileTimerRef.current);
      nextFileTimerRef.current = null;
    }
  }, []);

  const clearDownloadFrame = useCallback(() => {
    if (downloadCleanupRef.current !== null) {
      downloadCleanupRef.current();
      downloadCleanupRef.current = null;
    }
  }, []);

  function abortRun(message: string, returnToKeys = false) {
    clearNextFileTimer();
    clearDownloadFrame();
    if (runRef.current) {
      runRef.current.cancelled = true;
      runRef.current = null;
    }
    setStatus({ phase: 'error', message, returnToKeys });
  }

  async function prepareCurrentFile(run: EncryptionRun) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    setStatus({
      phase: 'encrypting',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
      percent: null,
    });

    try {
      const worker = await getActiveServiceWorker();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      postWorkerCommand(worker, {
        cmd: 'PREPARE_FILE_NAME_ENCRYPTION',
        filename: file.name,
      });
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message = error instanceof Error ? error.message : 'Failed to start encryption.';
      abortRun(message);
    }
  }

  async function sendInitialChunk(run: EncryptionRun, source: ServiceWorker | null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    try {
      const id = crypto.randomUUID();
      clearDownloadFrame();
      downloadCleanupRef.current = triggerServiceWorkerDownload(`/file?download=${id}`);

      const worker = source ?? (await getActiveServiceWorker());
      const chunk = await file.slice(0, CHUNK_SIZE).arrayBuffer();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const nextOffset = CHUNK_SIZE;
      const last = nextOffset >= file.size;
      run.offset = nextOffset;

      if (run.method === 'publicKey') {
        postWorkerCommand(
          worker,
          {
            cmd: 'INIT_ASYMMETRIC_ENCRYPTION',
            remotePublicKey: run.publicKey,
            ...(run.signingSecretKey !== undefined
              ? { signingSecretKey: run.signingSecretKey }
              : {}),
            chunk,
            last,
          },
          [chunk],
        );
        return;
      }

      postWorkerCommand(
        worker,
        {
          cmd: 'INIT_SYMMETRIC_ENCRYPTION',
          password: run.password,
          ...(run.signingSecretKey !== undefined ? { signingSecretKey: run.signingSecretKey } : {}),
          chunk,
          last,
        },
        [chunk],
      );
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message =
        error instanceof Error ? error.message : 'Failed to read file for encryption.';
      abortRun(message);
    }
  }

  async function sendNextChunk(run: EncryptionRun, source: ServiceWorker | null) {
    const file = run.files[run.fileIndex];
    if (!file || run.cancelled || runRef.current?.id !== run.id) return;

    const percent = file.size > 0 ? Math.min(99, Math.round((run.offset / file.size) * 100)) : 100;
    setStatus({
      phase: 'encrypting',
      fileIndex: run.fileIndex,
      totalFiles: run.files.length,
      fileName: file.name,
      percent,
    });

    try {
      const worker = source ?? (await getActiveServiceWorker());
      const start = run.offset;
      const chunk = await file.slice(start, start + CHUNK_SIZE).arrayBuffer();
      if (run.cancelled || runRef.current?.id !== run.id) return;

      const nextOffset = start + CHUNK_SIZE;
      const last = nextOffset >= file.size;
      run.offset = nextOffset;

      postWorkerCommand(worker, { cmd: 'PROCEED_ENCRYPTION', chunk, last }, [chunk]);
    } catch (error) {
      if (run.cancelled || runRef.current?.id !== run.id) return;
      const message = error instanceof Error ? error.message : 'Failed to continue encryption.';
      abortRun(message);
    }
  }

  function handleFileFinished(run: EncryptionRun) {
    if (run.cancelled || runRef.current?.id !== run.id) return;

    const nextIndex = run.fileIndex + 1;
    if (nextIndex < run.files.length) {
      const currentFile = run.files[run.fileIndex];
      if (currentFile) {
        setStatus({
          phase: 'encrypting',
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
    setStatus({ phase: 'completed', encryptedCount: run.files.length });
  }

  useEffect(() => {
    if (!isEncrypting || typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
      return;
    }

    const pingInterval = setInterval(() => {
      void navigator.serviceWorker.ready.then((registration) => {
        registration.active?.postMessage({ cmd: 'PING' } satisfies SwCommand);
      });
    }, WORKER_PING_MS);

    return () => clearInterval(pingInterval);
  }, [isEncrypting]);

  function startEncryption() {
    if (runRef.current && !runRef.current.cancelled) return;

    const currentFiles = useFileStore.getState().files;
    const {
      encryptionMethod: method,
      password,
      publicKey,
      signingEnabled,
      signingSecretKey,
    } = useEncryptionStore.getState();

    if (currentFiles.length === 0) {
      setStatus({
        phase: 'error',
        message: 'No files selected for encryption.',
        returnToKeys: false,
      });
      return;
    }

    const trimmedPublicKey = publicKey.trim();
    const resolvedPublicKey = extractKeyBase64(trimmedPublicKey, 'public') ?? trimmedPublicKey;
    if (method === 'passwordKey' && !password) {
      setStatus({
        phase: 'error',
        message: 'Enter a password before encrypting.',
        returnToKeys: true,
      });
      return;
    }
    if (method === 'publicKey' && !trimmedPublicKey) {
      setStatus({
        phase: 'error',
        message: "Enter the recipient's public key before encrypting.",
        returnToKeys: true,
      });
      return;
    }

    const trimmedSigningKey = signingSecretKey.trim();
    const resolvedSigningKey =
      extractKeyBase64(trimmedSigningKey, 'signingPrivate') ?? trimmedSigningKey;
    if (signingEnabled && !trimmedSigningKey) {
      setStatus({
        phase: 'error',
        message: 'Enter your signing private key before encrypting.',
        returnToKeys: true,
      });
      return;
    }

    clearNextFileTimer();
    runIdRef.current += 1;
    const run: EncryptionRun = {
      id: runIdRef.current,
      files: [...currentFiles],
      method,
      password,
      publicKey: resolvedPublicKey,
      signingSecretKey: signingEnabled ? resolvedSigningKey : undefined,
      fileIndex: 0,
      offset: 0,
      cancelled: false,
    };
    runRef.current = run;
    void prepareCurrentFile(run);
  }

  return {
    status,
    startEncryption,
    abortRun,
    runRef,
    clearNextFileTimer,
    clearDownloadFrame,
    sendInitialChunk,
    sendNextChunk,
    handleFileFinished,
  };
}
