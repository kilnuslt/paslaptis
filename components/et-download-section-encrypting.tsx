import {
  Progress,
  ProgressIndicator,
  ProgressLabel,
  ProgressTrack,
  ProgressValue,
} from '@ui-sdk/react/progress';
import { useFileStore } from '@/lib/store';
import { Alert, AlertDescription } from './ui/alert';

import { DownloadStatus } from '@/types/sw-client.types';

export default function EtDownloadSectionEncrypting({ status }: { status: DownloadStatus }) {
  if (!(status.phase === 'encrypting')) return null;

  const files = useFileStore((s) => s.files);

  return (
    <div className="flex flex-col gap-3">
      <Progress
        value={status.percent}
        min={0}
        max={100}
        getValueLabel={(val, details) =>
          val === null
            ? `Encrypting ${status.fileName}`
            : `Encrypting ${status.fileName}, ${details.formatted}`
        }
        className="flex flex-col gap-1.5"
      >
        <div className="flex items-center justify-between gap-2 text-xs">
          <ProgressLabel className="min-w-0 truncate font-medium">
            {status.totalFiles > 1
              ? `Encrypting ${status.fileIndex + 1}/${status.totalFiles}: ${status.fileName}`
              : `Encrypting ${status.fileName}`}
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
