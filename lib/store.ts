'use client';

import { createFileInputController, type FileInputController } from '@ui-sdk/react/file-input';
import { create } from 'zustand';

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
