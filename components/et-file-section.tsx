'use client';

import { Button, buttonVariants } from '@/components/ui/button';
import { useFileStore } from '@/lib/store';
import {
  FileInput,
  FileInputDropzone,
  FileInputItem,
  FileInputItemRemove,
  FileInputList,
  FileInputTrigger,
  formatFileSize,
} from '@ui-sdk/react/file-input';
import { cn } from 'cn';
import {
  FileIcon,
  UploadIcon,
  TrashIcon,
  RotateCcwIcon,
  ArrowUpToLine,
  FileSearchCorner,
  PaperclipIcon,
} from 'lucide-react';

export default function EtFileSection() {
  const { files, setFiles, resetFiles, controller } = useFileStore();

  return (
    <FileInput
      multiple
      controller={controller}
      aria-label="Attach files"
      className="flex w-full items-start gap-md"
      value={files}
      onValueChange={(value) => setFiles(value)}
    >
      <FileInputDropzone
        target="document"
        data-variant="overlay"
        className={cn(
          'group/dropzone flex w-full h-64 flex-col items-center justify-center gap-1 rounded-xl border-2 border-dashed border-foreground/25 bg-background p-6 text-center transition-colors',
          'hover:border-foreground/45 hover:bg-muted/70',
          'focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/40',
          'data-[dragging]:border-foreground data-[dragging]:bg-accent',
          'data-[drag-reject]:border-destructive data-[drag-reject]:bg-destructive/5',
          'data-[disabled]:pointer-events-none data-[disabled]:opacity-50',
        )}
      >
        <PaperclipIcon className="size-8 text-muted-foreground" aria-hidden="true" />
        <p
          className="font-medium text-lg group-data-[drag-reject]/dropzone:text-destructive"
          data-slot="hint"
        >
          Add files
        </p>
        <p className="text-sm text-muted-foreground">
          Drag files, click browse, or paste from clibboard
        </p>
        <div className="flex gap-xs mt-xs">
          <FileInputTrigger className={cn(buttonVariants({ size: 'sm' }))}>
            <FileSearchCorner aria-hidden="true" />
            Browse Files
          </FileInputTrigger>
          {files.length > 0 && (
            <Button size="sm" variant="destructive" onClick={() => resetFiles()}>
              <RotateCcwIcon aria-hidden="true" />
              Reset
            </Button>
          )}
        </div>
        <p className="text-xs text-muted-foreground">Your files never leave your device</p>
      </FileInputDropzone>
      <FileInputList
        aria-label="Files"
        className="hidden h-64 w-full flex-col overflow-scroll rounded-xl border bg-card text-sm shadow-xs has-[[data-slot=file-input-item]]:flex"
      >
        <FileInputItem className="flex h-10 items-center gap-2.5 border-t px-3 py-2 outline-none first:border-t-0 focus-visible:bg-muted">
          {({ file }) => (
            <>
              <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span className="min-w-0 flex-1 truncate font-medium">{file.name}</span>
              <span
                className="shrink-0 text-xs text-muted-foreground tabular-nums"
                data-slot="hint"
              >
                {formatFileSize(file.size)}
              </span>
              <FileInputItemRemove
                className={cn(
                  buttonVariants({ variant: 'ghost', size: 'icon-sm' }),
                  'text-muted-foreground hover:text-red-300',
                )}
              >
                <TrashIcon aria-hidden="true" />
              </FileInputItemRemove>
            </>
          )}
        </FileInputItem>
      </FileInputList>
    </FileInput>
  );
}
