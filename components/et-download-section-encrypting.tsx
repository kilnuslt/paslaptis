import SharedDownloadProgress from './shared-download-progress';

import type { DownloadStatus } from '@/types/sw-client.types';

export default function EtDownloadSectionEncrypting({ status }: { status: DownloadStatus }) {
  if (status.phase !== 'encrypting') return null;

  return (
    <SharedDownloadProgress
      actionLabel="Encrypting"
      fileName={status.fileName}
      fileIndex={status.fileIndex}
      totalFiles={status.totalFiles}
      percent={status.percent}
    />
  );
}
