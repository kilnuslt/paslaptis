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

export type CheckFilesStatus =
  | { phase: 'idle' }
  | { phase: 'checking'; fileIndex: number; totalFiles: number; fileName: string }
  | { phase: 'error'; message: string; fileName?: string };

export type TestDecryptionStatus =
  | { phase: 'idle' }
  | {
      phase: 'verifying';
      fileIndex: number;
      totalFiles: number;
      fileName: string;
      percent: number | null;
    }
  | { phase: 'testing'; fileIndex: number; totalFiles: number; fileName: string }
  | {
      phase: 'error';
      message: string;
      fileName?: string;
      kind: 'credential' | 'signature' | 'file';
    };

export type DecryptionDownloadStatus =
  | { phase: 'idle' }
  | {
      phase: 'decrypting';
      fileIndex: number;
      totalFiles: number;
      fileName: string;
      percent: number | null;
    }
  | { phase: 'completed'; decryptedCount: number }
  | { phase: 'error'; message: string; returnToKeys: boolean };
