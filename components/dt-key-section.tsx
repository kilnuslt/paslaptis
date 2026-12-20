'use client';

import { useMemo } from 'react';
import { LoaderCircleIcon } from 'lucide-react';
import { MIN_PASSWORD_LENGTH } from '@/lib/constants';
import { isValidSecretKeyFormat, validateSigningPublicKey } from '@/lib/crypto';
import { useTestDecryptionFlow } from '@/lib/hooks/use-decryption-flow';
import { useDecryptionStore } from '@/lib/store';
import { getBusyButtonText } from '@/lib/utils';
import DtKeySectionDs from './dt-key-section-ds';
import DtKeySectionFileErrorAlert from './dt-key-section-file-error-alert';
import DtKeySectionPassword from './dt-key-section-password';
import DtKeySectionPrivate from './dt-key-section-private';
import SharedNavigationButtons from './shared-navigation-buttons';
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

  const busyButtonText = getBusyButtonText(status, fileKind);
  const isBusy = busyButtonText !== null;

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

  const nextLabel = busyButtonText ? (
    <>
      <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
      {busyButtonText}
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

        <DtKeySectionFileErrorAlert status={status} />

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
