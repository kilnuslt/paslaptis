'use client';

import { Dispatch, SetStateAction, useEffect, useEffectEvent, useRef, useState } from 'react';
import { AlertCircleIcon, DownloadIcon, LoaderCircleIcon } from 'lucide-react';
import { CHUNK_SIZE } from '@/lib/constants';
import { useEncryptionStore, useFileStore, type EncryptionMethod } from '@/lib/store';
import EtDownloadSectionCompleted from './et-download-section-completed';
import EtDownloadSectionEncrypting from './et-download-section-encrypting';
import EtDownloadSectionOverview from './et-download-section-overview';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';

import { DownloadStatus } from '@/types/sw-client.types';
import type { SwCommand, SwReply } from '@/types/sw.types';

const NEXT_FILE_DELAY_MS = 500;
const WORKER_PING_MS = 15_000;
const CONTROLLER_WAIT_MS = 2000;

interface EncryptionRun {
  id: number;
  files: File[];
  method: EncryptionMethod;
  password: string;
  publicKey: string;
  fileIndex: number;
  offset: number;
  cancelled: boolean;
}

function waitForController(timeoutMs: number): Promise<void> {
  if (!('serviceWorker' in navigator) || navigator.serviceWorker.controller) {
    return Promise.resolve();
  }

  return new Promise((resolve) => {
    const sw = navigator.serviceWorker;
    const onChange = () => {
      clearTimeout(timer);
      sw.removeEventListener('controllerchange', onChange);
      resolve();
    };
    const timer = setTimeout(() => {
      sw.removeEventListener('controllerchange', onChange);
      resolve();
    }, timeoutMs);
    sw.addEventListener('controllerchange', onChange, { once: true });
  });
}

async function getActiveServiceWorker(): Promise<ServiceWorker> {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    throw new Error('Service Workers are not supported in this browser.');
  }

  const registration = await navigator.serviceWorker.ready;
  if (!registration.active) {
    throw new Error('Encryption service worker is not active. Reload the page and try again.');
  }

  await waitForController(CONTROLLER_WAIT_MS);
  const controller = navigator.serviceWorker.controller;
  if (!controller) {
    throw new Error(
      'Encryption service worker is not controlling this tab yet. Do a normal reload and try again.',
    );
  }

  return controller;
}
export default function EtDownloadSection({
  onBack,
  setStep,
}: {
  onBack: () => void;
  setStep: Dispatch<SetStateAction<number>>;
}) {
  const files = useFileStore((s) => s.files);

  const [status, setStatus] = useState<DownloadStatus>({ phase: 'idle' });

  const runRef = useRef<EncryptionRun | null>(null);
  const runIdRef = useRef(0);
  const nextFileTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const run = runRef.current;
    if (!run || run.cancelled) return;

    const source =
      typeof ServiceWorker !== 'undefined' && event.source instanceof ServiceWorker
        ? event.source
        : null;

    switch (event.data.reply as SwReply) {
      case 'FILE_PREPARED_ENCRYPTION':
        void sendInitialChunk(run, source);
        break;
      case 'ENCRYPTION_CONTINUE':
        void sendNextChunk(run, source);
        break;
      case 'ENCRYPTION_FINISHED':
        handleFileFinished(run);
        break;
      case 'INVALID_REMOTE_PUBLIC_KEY':
        abortRun("The recipient's public key is invalid.", true);
        break;
      case 'INVALID_PASSWORD':
        abortRun('The encryption password is invalid.', true);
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

    return () => {
      navigator.serviceWorker.removeEventListener('message', handleMessage);
      clearNextFileTimer();
      if (runRef.current) {
        runRef.current.cancelled = true;
        runRef.current = null;
      }
    };
  }, []);

  const isEncrypting = status.phase === 'encrypting';

  function clearNextFileTimer() {
    if (nextFileTimerRef.current !== null) {
      clearTimeout(nextFileTimerRef.current);
      nextFileTimerRef.current = null;
    }
  }

  function abortRun(message: string, returnToKeys = false) {
    clearNextFileTimer();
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

    const id = crypto.randomUUID();
    window.open(`/file?download=${id}`, '_self');

    try {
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
    const { encryptionMethod: method, password, publicKey } = useEncryptionStore.getState();

    if (currentFiles.length === 0) {
      setStatus({
        phase: 'error',
        message: 'No files selected for encryption.',
        returnToKeys: false,
      });
      return;
    }

    const trimmedPublicKey = publicKey.trim();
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

    clearNextFileTimer();
    runIdRef.current += 1;
    const run: EncryptionRun = {
      id: runIdRef.current,
      files: [...currentFiles],
      method,
      password,
      publicKey: trimmedPublicKey,
      fileIndex: 0,
      offset: 0,
      cancelled: false,
    };
    runRef.current = run;
    void prepareCurrentFile(run);
  }

  if (status.phase === 'completed')
    return <EtDownloadSectionCompleted status={status} setStep={setStep} />;

  return (
    <div className="flex flex-col gap-4">
      <EtDownloadSectionOverview />
      <EtDownloadSectionEncrypting status={status} />
      {status.phase === 'error' ? (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertTitle>Encryption failed</AlertTitle>
          <AlertDescription>{status.message}</AlertDescription>
        </Alert>
      ) : null}

      <div className="flex gap-xs">
        <Button type="button" variant="ghost" disabled={isEncrypting} onClick={onBack}>
          Back
        </Button>
        <Button
          type="button"
          variant="secondary"
          className="grow"
          disabled={isEncrypting || files.length === 0}
          aria-busy={isEncrypting}
          onClick={startEncryption}
        >
          {isEncrypting ? (
            <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
          ) : (
            <DownloadIcon aria-hidden="true" />
          )}
          {isEncrypting
            ? status.totalFiles > 1
              ? `Encrypting ${status.fileIndex + 1}/${status.totalFiles}…`
              : 'Encrypting…'
            : status.phase === 'error'
              ? 'Retry encryption'
              : 'Encrypt and download'}
        </Button>
      </div>
    </div>
  );
}

function postWorkerCommand(
  worker: ServiceWorker,
  command: SwCommand,
  transfer?: Transferable[],
): void {
  if (transfer) {
    worker.postMessage(command, transfer);
    return;
  }
  worker.postMessage(command);
}
