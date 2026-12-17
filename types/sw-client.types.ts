export type DownloadStatus =
  | { phase: 'idle' }
  | {
      phase: 'encrypting';
      fileIndex: number;
      totalFiles: number;
      fileName: string;
      percent: number | null;
    }
  | { phase: 'completed'; encryptedCount: number }
  | { phase: 'error'; message: string; returnToKeys: boolean };
