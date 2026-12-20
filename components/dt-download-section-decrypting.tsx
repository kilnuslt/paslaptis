'use client';

import SharedDownloadProgress from './shared-download-progress';

import type { DecryptionDownloadStatus } from '@/types/sw-client.types';

export default function DtDownloadSectionDecrypting({
  status,
}: {
  status: DecryptionDownloadStatus;
}) {
  if (status.phase !== 'decrypting') return null;

  return (
    <SharedDownloadProgress
      actionLabel="Decrypting"
      fileName={status.fileName}
      fileIndex={status.fileIndex}
      totalFiles={status.totalFiles}
      percent={status.percent}
    />
  );
}
