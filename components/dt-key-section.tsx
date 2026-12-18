'use client';

import { useTestDecryptionFlow } from '@/lib/hooks/use-decryption-flow';
import { useDecryptionStore } from '@/lib/store';
import DtKeySectionPassword from './dt-key-section-password';
import DtKeySectionPrivate from './dt-key-section-private';
import { FieldGroup } from '@/components/ui/field';

export default function DtKeySection({
  handleBack,
  handleNext,
}: {
  handleBack: () => void;
  handleNext: () => void;
}) {
  const fileKind = useDecryptionStore((s) => s.fileKind);
  const { status, startTest, clearError } = useTestDecryptionFlow(handleNext);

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
          <DtKeySectionPrivate status={status} handleBack={handleBack} onClearError={clearError} />
        ) : (
          <DtKeySectionPassword status={status} handleBack={handleBack} onClearError={clearError} />
        )}
      </FieldGroup>
    </form>
  );
}
