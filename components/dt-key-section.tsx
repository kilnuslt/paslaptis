'use client';

import { useMemo } from 'react';
import { AlertCircleIcon, LoaderCircleIcon } from 'lucide-react';
import { MIN_PASSWORD_LENGTH } from '@/lib/constants';
import { validateSigningPublicKey } from '@/lib/crypto';
import { useTestDecryptionFlow } from '@/lib/hooks/use-decryption-flow';
import { useDecryptionStore } from '@/lib/store';
import DtKeySectionDs from './dt-key-section-ds';
import DtKeySectionPassword from './dt-key-section-password';
import DtKeySectionPrivate, { isValidSecretKeyFormat } from './dt-key-section-private';
import SharedNavigationButtons from './shared-navigation-buttons';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { FieldGroup } from '@/components/ui/field';

export default function DtKeySection({
  handleBack,
  handleNext,
}: {
  handleBack: () => void;
  handleNext: () => void;
}) {
  const fileKind = useDecryptionStore((s) => s.fileKind);
  const isSigned = useDecryptionStore((s) => s.isSigned);
  const password = useDecryptionStore((s) => s.password);
  const secretKey = useDecryptionStore((s) => s.secretKey);
  const signingPublicKey = useDecryptionStore((s) => s.signingPublicKey);
  const signatureIgnored = useDecryptionStore((s) => s.signatureIgnored);

  const { status, startTest, clearError } = useTestDecryptionFlow(handleNext);

  const isVerifying = status.phase === 'verifying';
  const isTesting = status.phase === 'testing';
  const isBusy = isVerifying || isTesting;
  const hasFileError = status.phase === 'error' && status.kind === 'file';

  const isCredentialValid = useMemo(() => {
    if (fileKind === 'asymmetric') {
      return secretKey.trim().length > 0 && isValidSecretKeyFormat(secretKey);
    }
    return password.length >= MIN_PASSWORD_LENGTH;
  }, [fileKind, password, secretKey]);

  const isSignatureReady = useMemo(() => {
    if (!isSigned || signatureIgnored) return true;
    return (
      signingPublicKey.trim().length > 0 && Boolean(validateSigningPublicKey(signingPublicKey))
    );
  }, [isSigned, signatureIgnored, signingPublicKey]);

  const nextLabel = isVerifying ? (
    <>
      <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
      {status.totalFiles > 1
        ? `Verifying signature ${status.fileIndex + 1}/${status.totalFiles}…`
        : status.percent !== null
          ? `Verifying signature (${status.percent}%)…`
          : 'Verifying signature…'}
    </>
  ) : isTesting ? (
    <>
      <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
      {fileKind === 'asymmetric'
        ? status.totalFiles > 1
          ? `Testing key ${status.fileIndex + 1}/${status.totalFiles}…`
          : 'Testing key…'
        : status.totalFiles > 1
          ? `Testing password ${status.fileIndex + 1}/${status.totalFiles}…`
          : 'Testing password…'}
    </>
  ) : (
    'Next'
  );

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        startTest();
      }}
      noValidate
    >
      <FieldGroup className="gap-5">
        {fileKind === 'asymmetric' ? (
          <DtKeySectionPrivate status={status} onClearError={clearError} />
        ) : (
          <DtKeySectionPassword status={status} onClearError={clearError} />
        )}

        <DtKeySectionDs status={status} onClearError={clearError} />

        {hasFileError ? (
          <Alert variant="destructive">
            <AlertCircleIcon aria-hidden="true" />
            <AlertTitle>Cannot decrypt file</AlertTitle>
            <AlertDescription>
              {status.message}
              {status.fileName ? (
                <>
                  <br />
                  <strong>{status.fileName}</strong>
                </>
              ) : null}
            </AlertDescription>
          </Alert>
        ) : null}

        <SharedNavigationButtons
          back={handleBack}
          disabled={!isCredentialValid || !isSignatureReady || isBusy}
          backDisabled={isBusy}
          busy={isBusy}
          nextLabel={nextLabel}
        />
      </FieldGroup>
    </form>
  );
}
