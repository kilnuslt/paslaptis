'use client';

import { createFileInputController, type FileInputController } from '@ui-sdk/react/file-input';
import { create } from 'zustand';

import type { FileKind } from '@/types/sw.types';

export type EncryptionMethod = 'passwordKey' | 'publicKey';

interface FileStore {
  files: File[];
  controller: FileInputController;
  setFiles: (files: readonly File[]) => void;
  resetFiles: () => void;
}

export const useFileStore = create<FileStore>()((set, get) => ({
  files: [],
  controller: createFileInputController(),
  setFiles: (files) => set({ files: [...files] }),
  resetFiles: () => {
    get().controller.clear();
    set({ files: [] });
  },
}));

export const useDecryptionFileStore = create<FileStore>()((set, get) => ({
  files: [],
  controller: createFileInputController(),
  setFiles: (files) => set({ files: [...files] }),
  resetFiles: () => {
    get().controller.clear();
    set({ files: [] });
  },
}));

interface EncryptionStore {
  encryptionMethod: EncryptionMethod;
  password: string;
  publicKey: string;
  setEncryptionMethod: (method: EncryptionMethod) => void;
  setPassword: (password: string) => void;
  setPublicKey: (publicKey: string) => void;
  resetEncryption: () => void;
}

export const useEncryptionStore = create<EncryptionStore>()((set) => ({
  encryptionMethod: 'passwordKey',
  password: '',
  publicKey: '',
  setEncryptionMethod: (encryptionMethod) => set({ encryptionMethod }),
  setPassword: (password) => set({ password }),
  setPublicKey: (publicKey) => set({ publicKey }),
  resetEncryption: () =>
    set({
      encryptionMethod: 'passwordKey',
      password: '',
      publicKey: '',
    }),
}));

interface DecryptionStore {
  fileKind: FileKind | null;
  decryptedNames: string[];
  password: string;
  secretKey: string;
  setFileKind: (fileKind: FileKind | null) => void;
  setDecryptedNames: (decryptedNames: string[]) => void;
  setPassword: (password: string) => void;
  setSecretKey: (secretKey: string) => void;
  resetDecryption: () => void;
}

export const useDecryptionStore = create<DecryptionStore>()((set) => ({
  fileKind: null,
  decryptedNames: [],
  password: '',
  secretKey: '',
  setFileKind: (fileKind) => set({ fileKind }),
  setDecryptedNames: (decryptedNames) => set({ decryptedNames }),
  setPassword: (password) => set({ password }),
  setSecretKey: (secretKey) => set({ secretKey }),
  resetDecryption: () =>
    set({
      fileKind: null,
      decryptedNames: [],
      password: '',
      secretKey: '',
    }),
}));
