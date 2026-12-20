import { CheckIcon, XIcon } from 'lucide-react';
import { FieldDescription, FieldError } from './ui/field';

export default function EtKeySectionDsFeedback({
  keyFileError,
  hasSigningKey,
  isSigningKeyValid,
}: {
  keyFileError: string | null;
  hasSigningKey: boolean;
  isSigningKeyValid: boolean;
}) {
  if (keyFileError) {
    return <FieldError>{keyFileError}</FieldError>;
  }
  if (!hasSigningKey) {
    return (
      <FieldDescription className="flex">
        Sign encrypted files with your ML-DSA-87 private key so recipients can verify you created
        them.
      </FieldDescription>
    );
  }
  if (isSigningKeyValid) {
    return (
      <FieldDescription className="flex items-center gap-1.5 text-success">
        <CheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
        Valid signing private key
      </FieldDescription>
    );
  }
  return (
    <FieldError className="flex items-center gap-1.5">
      <XIcon className="size-3.5 shrink-0" aria-hidden="true" />
      Invalid signing private key. Paste a valid ML-DSA-87 private key or load a .pem file.
    </FieldError>
  );
}
