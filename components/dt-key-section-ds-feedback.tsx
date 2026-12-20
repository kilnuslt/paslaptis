import { CheckIcon, XIcon } from 'lucide-react';
import { FieldDescription, FieldError } from './ui/field';

import type { TestDecryptionStatus } from '@/types/sw-client.types';

export default function DtKeySectionDsFeedback({
  keyFileError,
  status,
  hasSigningKey,
  isSigningKeyValid,
  fileCount,
}: {
  keyFileError: string | null;
  status: TestDecryptionStatus;
  hasSigningKey: boolean;
  isSigningKeyValid: boolean;
  fileCount: number;
}) {
  if (keyFileError) {
    return <FieldError>{keyFileError}</FieldError>;
  }
  if (status.phase === 'error' && status.kind === 'signature') {
    return (
      <FieldError>
        {status.message}
        {status.fileName ? ` (${status.fileName})` : ''}
      </FieldError>
    );
  }
  if (!hasSigningKey) {
    return (
      <FieldDescription className="text-sm">
        {fileCount === 1 ? 'This file is' : 'These files are'} digitally signed. Enter the
        author&apos;s ML-DSA-87 public key to verify authenticity, or click Ignore to skip.
      </FieldDescription>
    );
  }
  if (isSigningKeyValid) {
    return (
      <FieldDescription className="flex items-center gap-1.5 text-success">
        <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
        Valid ML-DSA-87 public key
      </FieldDescription>
    );
  }
  return (
    <FieldError className="flex items-center gap-1.5">
      <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
      Invalid signing public key. Paste a valid ML-DSA-87 public key or load a .pem file.
    </FieldError>
  );
}
