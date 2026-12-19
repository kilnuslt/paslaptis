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
  signingEnabled: boolean;
  signingSecretKey: string;
  setEncryptionMethod: (method: EncryptionMethod) => void;
  setPassword: (password: string) => void;
  setPublicKey: (publicKey: string) => void;
  setSigningEnabled: (signingEnabled: boolean) => void;
  setSigningSecretKey: (signingSecretKey: string) => void;
  resetEncryption: () => void;
}

export const useEncryptionStore = create<EncryptionStore>()((set) => ({
  encryptionMethod: 'passwordKey',
  password: '',
  publicKey: '',
  signingEnabled: false,
  signingSecretKey: '',
  setEncryptionMethod: (encryptionMethod) => set({ encryptionMethod }),
  setPassword: (password) => set({ password }),
  setPublicKey: (publicKey) => set({ publicKey }),
  setSigningEnabled: (signingEnabled) => set({ signingEnabled }),
  setSigningSecretKey: (signingSecretKey) => set({ signingSecretKey }),
  resetEncryption: () =>
    set({
      encryptionMethod: 'passwordKey',
      password: '',
      publicKey: '',
      signingEnabled: false,
      signingSecretKey: '',
    }),
}));

interface DecryptionStore {
  fileKind: FileKind | null;
  isSigned: boolean;
  decryptedNames: string[];
  password: string;
  secretKey: string;
  signingPublicKey: string;
  signatureIgnored: boolean;
  signatureVerified: boolean;
  setFileKind: (fileKind: FileKind | null) => void;
  setIsSigned: (isSigned: boolean) => void;
  setDecryptedNames: (decryptedNames: string[]) => void;
  setPassword: (password: string) => void;
  setSecretKey: (secretKey: string) => void;
  setSigningPublicKey: (signingPublicKey: string) => void;
  setSignatureIgnored: (signatureIgnored: boolean) => void;
  setSignatureVerified: (signatureVerified: boolean) => void;
  resetDecryption: () => void;
}

export const useDecryptionStore = create<DecryptionStore>()((set) => ({
  fileKind: null,
  isSigned: false,
  decryptedNames: [],
  password: '',
  secretKey: '',
  signingPublicKey: '',
  signatureIgnored: false,
  signatureVerified: false,
  setFileKind: (fileKind) => set({ fileKind }),
  setIsSigned: (isSigned) => set({ isSigned }),
  setDecryptedNames: (decryptedNames) => set({ decryptedNames }),
  setPassword: (password) => set({ password }),
  setSecretKey: (secretKey) => set({ secretKey }),
  setSigningPublicKey: (signingPublicKey) => set({ signingPublicKey }),
  setSignatureIgnored: (signatureIgnored) => set({ signatureIgnored }),
  setSignatureVerified: (signatureVerified) => set({ signatureVerified }),
  resetDecryption: () =>
    set({
      fileKind: null,
      isSigned: false,
      decryptedNames: [],
      password: '',
      secretKey: '',
      signingPublicKey: '',
      signatureIgnored: false,
      signatureVerified: false,
    }),
}));
