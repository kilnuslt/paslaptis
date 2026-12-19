import { Dispatch, SetStateAction, useState } from 'react';
import { CheckCircle2Icon, CheckIcon, CopyIcon, RotateCcwIcon } from 'lucide-react';
import { ENCRYPTED_FILE_EXTENSION } from '@/lib/constants';
import { useEncryptionStore, useFileStore } from '@/lib/store';
import { cn } from '@/lib/utils';
import { Alert, AlertDescription, AlertTitle } from './ui/alert';
import { Button } from './ui/button';

import { DownloadStatus } from '@/types/sw-client.types';

export default function EtDownloadSectionCompleted({
  status,
  setStep,
}: {
  status: DownloadStatus;
  setStep: Dispatch<SetStateAction<number>>;
}) {
  const password = useEncryptionStore((s) => s.password);
  const encryptionMethod = useEncryptionStore((s) => s.encryptionMethod);
  const signingEnabled = useEncryptionStore((s) => s.signingEnabled);
  const [isCopied, setIsCopied] = useState(false);

  if (!(status.phase === 'completed')) return null;

  return (
    <div className="flex flex-col gap-4">
      <Alert className="text-success">
        <CheckCircle2Icon aria-hidden="true" />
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
          {signingEnabled ? (
            <p className="mt-1">
              Share your public signing key so the recipient can verify your digital signature.
            </p>
          ) : null}
        </AlertDescription>
      </Alert>

      <div
        className={cn(
          'gap-xs',
          encryptionMethod === 'passwordKey' && 'grid-cols1 grid sm:grid-cols-2',
        )}
      >
        {encryptionMethod === 'passwordKey' ? (
          <>
            <Button
              type="button"
              variant="outline"
              className="w-full"
              onClick={() => {
                void navigator.clipboard.writeText(password).then(() => {
                  setIsCopied(true);
                  setTimeout(() => setIsCopied(false), 1000);
                });
              }}
            >
              {isCopied ? <CheckIcon aria-hidden="true" /> : <CopyIcon aria-hidden="true" />}
              {isCopied ? 'Password copied' : 'Copy password'}
            </Button>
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
          </>
        ) : (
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
        )}
      </div>
    </div>
  );
}
