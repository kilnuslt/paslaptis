'use client';

import { Dispatch, SetStateAction } from 'react';
import { CheckCircle2Icon, RotateCcwIcon } from 'lucide-react';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import { Alert, AlertDescription, AlertTitle } from './ui/alert';
import { Button } from './ui/button';

import type { DecryptionDownloadStatus } from '@/types/sw-client.types';

export default function DtDownloadSectionCompleted({
  status,
  setStep,
}: {
  status: DecryptionDownloadStatus;
  setStep: Dispatch<SetStateAction<number>>;
}) {
  const isSigned = useDecryptionStore((s) => s.isSigned);
  const signatureVerified = useDecryptionStore((s) => s.signatureVerified);

  if (status.phase !== 'completed') return null;

  return (
    <div className="flex flex-col gap-4">
      <Alert className="text-success">
        <CheckCircle2Icon aria-hidden="true" />
        <AlertTitle>Decryption complete</AlertTitle>
        <AlertDescription>
          <p>
            {status.decryptedCount === 1
              ? 'Your decrypted file has been downloaded.'
              : `All ${status.decryptedCount} decrypted files have been downloaded.`}
          </p>
          {isSigned ? (
            <p className="mt-1">
              {signatureVerified
                ? 'Author digital signature was verified.'
                : 'Digital signature verification was skipped.'}
            </p>
          ) : null}
        </AlertDescription>
      </Alert>

      <Button
        type="button"
        variant="secondary"
        className="w-full"
        onClick={() => {
          useDecryptionFileStore.getState().resetFiles();
          useDecryptionStore.getState().resetDecryption();
          setStep(0);
        }}
      >
        <RotateCcwIcon aria-hidden="true" />
        Decrypt more files
      </Button>
    </div>
  );
}
