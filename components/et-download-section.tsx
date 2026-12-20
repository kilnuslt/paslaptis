'use client';

import { Dispatch, SetStateAction, useEffect, useEffectEvent } from 'react';
import { AlertCircleIcon, DownloadIcon, LoaderCircleIcon } from 'lucide-react';
import { useEncryptionFlow } from '@/lib/hooks/use-encryption-flow';
import { useFileStore } from '@/lib/store';
import EtDownloadSectionCompleted from './et-download-section-completed';
import EtDownloadSectionEncrypting from './et-download-section-encrypting';
import EtDownloadSectionReview from './et-download-section-review';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';

import { SwReply } from '@/types/sw.types';

export default function EtDownloadSection({
  handleBack,
  setStep,
}: {
  handleBack: () => void;
  setStep: Dispatch<SetStateAction<number>>;
}) {
  const files = useFileStore((s) => s.files);

  const {
    status,
    startEncryption,
    abortRun,
    runRef,
    clearNextFileTimer,
    clearDownloadFrame,
    sendInitialChunk,
    sendNextChunk,
    handleFileFinished,
  } = useEncryptionFlow();

  const isEncrypting = status.phase === 'encrypting';

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const run = runRef.current;
    if (!run || run.cancelled) return;

    const data: unknown = event.data;
    if (typeof data !== 'object' || data === null || !('reply' in data)) return;
    if (typeof data.reply !== 'string') return;
    const reply = data.reply as SwReply;

    const source =
      typeof ServiceWorker !== 'undefined' && event.source instanceof ServiceWorker
        ? event.source
        : null;

    switch (reply) {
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
      case 'INVALID_SIGNING_SECRET_KEY':
        abortRun('Your signing private key is invalid.', true);
        break;
      case 'INVALID_PASSWORD':
        abortRun('The encryption password is invalid.', true);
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
  }, [clearNextFileTimer, clearDownloadFrame, runRef]);

  if (status.phase === 'completed')
    return <EtDownloadSectionCompleted status={status} setStep={setStep} />;

  return (
    <div className="flex flex-col gap-4">
      <EtDownloadSectionReview />
      <EtDownloadSectionEncrypting status={status} />
      {status.phase === 'error' ? (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertTitle>Encryption failed</AlertTitle>
          <AlertDescription>{status.message}</AlertDescription>
        </Alert>
      ) : null}

      <div className="flex gap-xs">
        <Button type="button" variant="ghost" disabled={isEncrypting} onClick={handleBack}>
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
