'use client';

import { Dispatch, SetStateAction } from 'react';
import { AlertCircleIcon, DownloadIcon, LoaderCircleIcon } from 'lucide-react';
import { useDecryptionDownloadFlow } from '@/lib/hooks/use-decryption-flow';
import { useDecryptionFileStore } from '@/lib/store';
import DtDownloadSectionCompleted from './dt-download-section-completed';
import DtDownloadSectionDecrypting from './dt-download-section-decrypting';
import DtDownloadSectionReview from './dt-download-section-review';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';

export default function DtDownloadSection({
  handleBack,
  setStep,
}: {
  handleBack: () => void;
  setStep: Dispatch<SetStateAction<number>>;
}) {
  const files = useDecryptionFileStore((s) => s.files);
  const { status, startDecryption } = useDecryptionDownloadFlow();

  const isDecrypting = status.phase === 'decrypting';

  if (status.phase === 'completed') {
    return <DtDownloadSectionCompleted status={status} setStep={setStep} />;
  }

  return (
    <div className="flex flex-col gap-4">
      <DtDownloadSectionReview />
      <DtDownloadSectionDecrypting status={status} />
      {status.phase === 'error' ? (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertTitle>Decryption failed</AlertTitle>
          <AlertDescription>{status.message}</AlertDescription>
        </Alert>
      ) : null}

      <div className="flex gap-xs">
        <Button type="button" variant="ghost" disabled={isDecrypting} onClick={handleBack}>
          Back
        </Button>
        <Button
          type="button"
          variant="secondary"
          className="grow"
          disabled={isDecrypting || files.length === 0}
          aria-busy={isDecrypting}
          onClick={startDecryption}
        >
          {isDecrypting ? (
            <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
          ) : (
            <DownloadIcon aria-hidden="true" />
          )}
          {isDecrypting
            ? status.totalFiles > 1
              ? `Decrypting ${status.fileIndex + 1}/${status.totalFiles}…`
              : 'Decrypting…'
            : status.phase === 'error'
              ? 'Retry decryption'
              : 'Decrypt and download'}
        </Button>
      </div>
    </div>
  );
}
