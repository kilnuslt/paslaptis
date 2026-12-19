import { formatFileSize } from '@ui-sdk/core/file-input';
import { FileIcon, KeyRoundIcon, LockIcon, ShieldCheckIcon } from 'lucide-react';
import { useEncryptionStore, useFileStore } from '@/lib/store';
import { toEncryptedFilename } from '@/lib/utils';

export default function EtDownloadSectionReview() {
  const files = useFileStore((s) => s.files);
  const encryptionMethod = useEncryptionStore((s) => s.encryptionMethod);
  const signingEnabled = useEncryptionStore((s) => s.signingEnabled);

  const totalBytes = files.reduce((sum, file) => sum + file.size, 0);

  return (
    <div className="flex flex-col gap-3 rounded-xl border bg-card p-4 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="font-medium">
          {files.length === 1 ? 'File is ready' : `${files.length} files ready to encrypt`}
        </span>
        <span className="text-xs text-muted-foreground tabular-nums">
          {formatFileSize(totalBytes)}
        </span>
      </div>

      <div className="flex flex-col gap-1.5 text-xs text-muted-foreground">
        <div className="flex items-center gap-2">
          {encryptionMethod === 'publicKey' ? (
            <>
              <KeyRoundIcon className="size-3.5 shrink-0" aria-hidden="true" />
              <span>Public key encryption (ML-KEM-1024 + P-384 + XChaCha20-Poly1305)</span>
            </>
          ) : (
            <>
              <LockIcon className="size-3.5 shrink-0" aria-hidden="true" />
              <span>Password-based encryption (Argon2id + XChaCha20-Poly1305)</span>
            </>
          )}
        </div>
        {signingEnabled ? (
          <div className="flex items-center gap-2">
            <ShieldCheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
            <span>Digital signature (ML-DSA-87 + SHA-512)</span>
          </div>
        ) : null}
      </div>

      <ul
        aria-label="Files to encrypt"
        className="max-h-48 overflow-y-auto rounded-lg border bg-background text-sm"
      >
        {files.map((file, index) => (
          <li
            key={`${file.name}:${file.size}:${file.lastModified}:${index}`}
            className="flex items-center gap-2.5 border-t px-3 py-2 first:border-t-0"
          >
            <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            <span className="min-w-0 flex-1 truncate font-medium">
              {toEncryptedFilename(file.name)}
            </span>
            <span className="shrink-0 text-xs text-muted-foreground tabular-nums">
              {formatFileSize(file.size)}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
