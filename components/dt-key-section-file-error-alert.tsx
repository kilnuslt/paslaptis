import { AlertCircleIcon } from 'lucide-react';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

export default function DtKeySectionFileErrorAlert({ status }: { status: TestDecryptionStatus }) {
  if (status.phase !== 'error' || status.kind !== 'file') return null;

  return (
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
  );
}
