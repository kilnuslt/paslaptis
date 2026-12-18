'use client';

import {
  Progress,
  ProgressIndicator,
  ProgressLabel,
  ProgressTrack,
  ProgressValue,
} from '@ui-sdk/react/progress';
import { Alert, AlertDescription } from './ui/alert';

import type { DecryptionDownloadStatus } from '@/types/sw-client.types';

export default function DtDownloadSectionDecrypting({
  status,
}: {
  status: DecryptionDownloadStatus;
}) {
  if (status.phase !== 'decrypting') return null;

  return (
    <div className="flex flex-col gap-3">
      <Progress
        value={status.percent}
        min={0}
        max={100}
        getValueLabel={(val, details) =>
          val === null
            ? `Decrypting ${status.fileName}`
            : `Decrypting ${status.fileName}, ${details.formatted}`
        }
        className="flex flex-col gap-1.5"
      >
        <div className="flex items-center justify-between gap-2 text-xs">
          <ProgressLabel className="min-w-0 truncate font-medium">
            {status.totalFiles > 1
              ? `Decrypting ${status.fileIndex + 1}/${status.totalFiles}: ${status.fileName}`
              : `Decrypting ${status.fileName}`}
          </ProgressLabel>
          <ProgressValue className="shrink-0 text-muted-foreground tabular-nums">
            {(state) => (state.value === null ? 'Working…' : state.text)}
          </ProgressValue>
        </div>
        <ProgressTrack className="h-2 w-full overflow-hidden rounded-full bg-muted">
          <ProgressIndicator className="h-full rounded-full bg-primary transition-[width] duration-200 data-indeterminate:w-1/3 data-indeterminate:animate-pulse" />
        </ProgressTrack>
      </Progress>

      <Alert>
        <AlertDescription>Do not close this page until the download finishes.</AlertDescription>
      </Alert>
    </div>
  );
}
