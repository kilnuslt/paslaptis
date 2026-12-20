import { CheckIcon, XIcon } from 'lucide-react';
import { FieldDescription, FieldError } from './ui/field';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

export default function DtKeySectionPrivateFeedback({
  keyFileError,
  status,
  hasSecretKey,
  isSecretKeyValid,
}: {
  keyFileError: string | null;
  status: TestDecryptionStatus;
  hasSecretKey: boolean;
  isSecretKeyValid: boolean;
}) {
  if (keyFileError) {
    return <FieldError>{keyFileError}</FieldError>;
  }
  if (status.phase === 'error' && status.kind === 'credential') {
    return (
      <FieldError>
        {status.message}
        {status.fileName ? ` (${status.fileName})` : ''}
      </FieldError>
    );
  }
  if (!hasSecretKey) {
    return (
      <FieldDescription className="flex">
        Enter the private key matching the public key used to encrypt these files.
      </FieldDescription>
    );
  }
  if (isSecretKeyValid) {
    return (
      <FieldDescription className="flex items-center gap-1.5 text-success">
        <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
        Valid private key
      </FieldDescription>
    );
  }
  return (
    <FieldError className="flex items-center gap-1.5">
      <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
      Invalid private key. Paste a valid MLKEM1024-P384 private key or load a .pem file.
    </FieldError>
  );
}
