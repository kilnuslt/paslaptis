import { KeyRoundIcon, LockIcon } from 'lucide-react';

interface SharedCryptoMethodSummaryProps {
  method: 'publicKey' | 'password';
  mode: 'encryption' | 'decryption';
}

export default function SharedCryptoMethodSummary({
  method,
  mode,
}: SharedCryptoMethodSummaryProps) {
  return (
    <div className="flex items-center gap-2">
      {method === 'publicKey' ? (
        <>
          <KeyRoundIcon className="size-3.5 shrink-0" aria-hidden="true" />
          <span>{`Public key ${mode} (ML-KEM-1024 + P-384 + XChaCha20-Poly1305)`}</span>
        </>
      ) : (
        <>
          <LockIcon className="size-3.5 shrink-0" aria-hidden="true" />
          <span>{`Password-based ${mode} (Argon2id + XChaCha20-Poly1305)`}</span>
        </>
      )}
    </div>
  );
}
