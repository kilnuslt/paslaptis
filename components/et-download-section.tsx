'use client';

import { formatFileSize } from '@ui-sdk/react/file-input';
import {
  Progress,
  ProgressIndicator,
  ProgressLabel,
  ProgressTrack,
  ProgressValue,
} from '@ui-sdk/react/progress';
import {
  AlertCircleIcon,
  CheckCircle2Icon,
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  FileIcon,
  KeyRoundIcon,
  LinkIcon,
  LoaderCircleIcon,
  LockIcon,
  RotateCcwIcon,
} from 'lucide-react';
import { Dispatch, SetStateAction, useEffect, useEffectEvent, useRef, useState } from 'react';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { CHUNK_SIZE, ENCRYPTED_FILE_EXTENSION } from '@/lib/constants';
import { useEncryptionStore, useFileStore, type EncryptionMethod } from '@/lib/store';
import { toEncryptedFilename } from '@/lib/utils';

import type { SwCommand, SwReply } from '@/types/sw.types';

const NEXT_FILE_DELAY_MS = 1000;
const WORKER_PING_MS = 15_000;
const CONTROLLER_WAIT_MS = 2000;
const COPY_FEEDBACK_MS = 2000;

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

type DownloadStatus =
  | { phase: 'idle' }
  | {
      phase: 'encrypting';
      fileIndex: number;
      totalFiles: number;
      fileName: string;
      percent: number | null;
    }
  | { phase: 'completed'; encryptedCount: number }
  | { phase: 'error'; message: string; returnToKeys: boolean };

function parseSwReply(event: MessageEvent): SwReply | undefined {
  const data: unknown = event.data;
  if (typeof data !== 'object' || data === null || !('reply' in data)) return undefined;
  return typeof data.reply === 'string' ? (data.reply as SwReply) : undefined;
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

function triggerFileDownload(): void {
  const id =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  window.open(`/file?download=${id}`, '_self');
}

interface EtDownloadSectionProps {
  onBack: () => void;
  setStep: Dispatch<SetStateAction<number>>;
}

export default function EtDownloadSection({ onBack, setStep }: EtDownloadSectionProps) {
  const files = useFileStore((s) => s.files);
  const encryptionMethod = useEncryptionStore((s) => s.encryptionMethod);

  const [status, setStatus] = useState<DownloadStatus>({ phase: 'idle' });
  const [copiedAction, setCopiedAction] = useState<'password' | 'link' | null>(null);

  const runRef = useRef<EncryptionRun | null>(null);
  const runIdRef = useRef(0);
  const nextFileTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const totalBytes = files.reduce((sum, file) => sum + file.size, 0);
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

    // Triggering /file before posting INIT_* lets the SW fetch handler register the stream controller during CHUNK_DELAY_MS.
    triggerFileDownload();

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

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const run = runRef.current;
    if (!run || run.cancelled) return;

    const source =
      typeof ServiceWorker !== 'undefined' && event.source instanceof ServiceWorker
        ? event.source
        : null;

    switch (parseSwReply(event)) {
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
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      if (runRef.current) {
        runRef.current.cancelled = true;
        runRef.current = null;
      }
    };
  }, []);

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

  async function copyToClipboard(kind: 'password' | 'link') {
    if (typeof navigator === 'undefined' || !navigator.clipboard) return;

    const { password, publicKey } = useEncryptionStore.getState();
    const text =
      kind === 'password'
        ? password
        : `${window.location.origin}/?tab=encryption&publicKey=${encodeURIComponent(publicKey.trim())}`;

    if (!text) return;

    try {
      await navigator.clipboard.writeText(text);
      setCopiedAction(kind);
      if (copyTimerRef.current !== null) clearTimeout(copyTimerRef.current);
      copyTimerRef.current = setTimeout(() => {
        copyTimerRef.current = null;
        setCopiedAction(null);
      }, COPY_FEEDBACK_MS);
    } catch {
      setCopiedAction(null);
    }
  }

  if (status.phase === 'completed') {
    return (
      <div className="flex flex-col gap-4">
        <Alert>
          <CheckCircle2Icon className="text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
          <AlertTitle>Encryption complete</AlertTitle>
          <AlertDescription>
            <p>
              {status.encryptedCount === 1
                ? 'Your encrypted file has been downloaded.'
                : `All ${status.encryptedCount} encrypted files have been downloaded.`}
            </p>
            {encryptionMethod === 'publicKey' ? (
              <p className="mt-1">
                Send the encrypted <code>{ENCRYPTED_FILE_EXTENSION}</code>{' '}
                {status.encryptedCount === 1 ? 'file' : 'files'} to the recipient. Only the matching
                private key can decrypt {status.encryptedCount === 1 ? 'it' : 'them'}.
              </p>
            ) : (
              <p className="mt-1">
                Share the password with the recipient through a separate secure channel.
              </p>
            )}
          </AlertDescription>
        </Alert>

        <div className="grid gap-xs sm:grid-cols-2">
          {encryptionMethod === 'passwordKey' ? (
            <Button
              type="button"
              variant="outline"
              className="w-full"
              onClick={() => void copyToClipboard('password')}
            >
              {copiedAction === 'password' ? (
                <CheckIcon aria-hidden="true" />
              ) : (
                <CopyIcon aria-hidden="true" />
              )}
              {copiedAction === 'password' ? 'Password copied' : 'Copy password'}
            </Button>
          ) : (
            <Button
              type="button"
              variant="outline"
              className="w-full"
              onClick={() => void copyToClipboard('link')}
            >
              {copiedAction === 'link' ? (
                <CheckIcon aria-hidden="true" />
              ) : (
                <LinkIcon aria-hidden="true" />
              )}
              {copiedAction === 'link' ? 'Link copied' : 'Copy public key link'}
            </Button>
          )}

          <Button
            type="button"
            variant="secondary"
            className="w-full"
            onClick={() => {
              useFileStore.getState().resetFiles();
              useEncryptionStore.getState().resetEncryption();
              setStep(0);
            }}
          >
            <RotateCcwIcon aria-hidden="true" />
            Encrypt more files
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 rounded-xl border bg-card p-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
          <span className="font-medium">
            {files.length === 1
              ? '1 file ready to encrypt'
              : `${files.length} files ready to encrypt`}
          </span>
          <span className="text-xs text-muted-foreground tabular-nums">
            {formatFileSize(totalBytes)}
          </span>
        </div>

        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          {encryptionMethod === 'publicKey' ? (
            <>
              <KeyRoundIcon className="size-3.5 shrink-0" aria-hidden="true" />
              <span>Public key encryption (ML-KEM-1024 + P-384 + XChaCha20-Poly1305)</span>
            </>
          ) : (
            <>
              <LockIcon className="size-3.5 shrink-0" aria-hidden="true" />
              <span>Password-based encryption (Argon2id + XChaCha20-Poly1305)</span>
            </>
          )}
        </div>

        <ul
          aria-label="Files to encrypt"
          className="max-h-48 overflow-y-auto rounded-lg border bg-background text-sm"
        >
          {files.map((file) => (
            <li
              key={`${file.name}:${file.size}:${file.lastModified}`}
              className="flex items-center gap-2.5 border-t px-3 py-2 first:border-t-0"
            >
              <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span className="min-w-0 flex-1 truncate font-medium">
                {toEncryptedFilename(file.name)}
              </span>
              <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
                {formatFileSize(file.size)}
              </span>
            </li>
          ))}
        </ul>
      </div>

      {status.phase === 'encrypting' ? (
        <div className="flex flex-col gap-3">
          <Progress
            value={status.percent}
            min={0}
            max={100}
            getValueLabel={(val, details) =>
              val === null
                ? `Encrypting ${status.fileName}`
                : `Encrypting ${status.fileName}, ${details.formatted}`
            }
            className="flex flex-col gap-1.5"
          >
            <div className="flex items-center justify-between gap-2 text-xs">
              <ProgressLabel className="min-w-0 truncate font-medium">
                {status.totalFiles > 1
                  ? `Encrypting ${status.fileIndex + 1}/${status.totalFiles}: ${status.fileName}`
                  : `Encrypting ${status.fileName}`}
              </ProgressLabel>
              <ProgressValue className="shrink-0 text-muted-foreground tabular-nums">
                {(state) => (state.value === null ? 'Working…' : state.text)}
              </ProgressValue>
            </div>
            <ProgressTrack className="h-2 w-full overflow-hidden rounded-full bg-muted">
              <ProgressIndicator className="h-full rounded-full bg-primary transition-[width] duration-200 data-indeterminate:w-1/3 data-indeterminate:animate-pulse" />
            </ProgressTrack>
          </Progress>

          <Alert>
            <AlertDescription>Do not close this page until the download finishes.</AlertDescription>
          </Alert>
        </div>
      ) : null}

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
