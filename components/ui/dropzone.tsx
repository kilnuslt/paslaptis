'use client';

import { buttonVariants } from '@/components/ui/button';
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
import { FileIcon, UploadIcon, XIcon } from 'lucide-react';

function Dropzone() {
  return (
    <FileInput multiple className="flex w-full flex-col gap-3">
      <FileInputDropzone
        className={cn(
          'group/dropzone flex w-full flex-col items-center justify-center gap-1 rounded-xl border-2 border-dotted border-foreground/25 bg-muted/40 px-6 py-12 text-center transition-colors',
          'hover:border-foreground/45 hover:bg-muted/70',
          'focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/40',
          'data-[dragging]:border-foreground data-[dragging]:bg-accent',
          'data-[drag-reject]:border-destructive data-[drag-reject]:bg-destructive/5',
          'data-[disabled]:pointer-events-none data-[disabled]:opacity-50',
        )}
      >
        <span className="mb-2 flex size-11 items-center justify-center rounded-full bg-background text-foreground shadow-xs ring-1 ring-foreground/10 transition-colors group-data-[dragging]/dropzone:bg-foreground group-data-[dragging]/dropzone:text-background group-data-[drag-reject]/dropzone:bg-destructive/10 group-data-[drag-reject]/dropzone:text-destructive group-data-[drag-reject]/dropzone:ring-destructive/30">
          <UploadIcon className="size-5" aria-hidden="true" />
        </span>
        <p className="text-sm font-medium text-foreground group-data-[drag-reject]/dropzone:text-destructive">
          Drag and drop files here
        </p>
        <p className="text-sm text-muted-foreground" data-slot="hint">
          Or paste them from your clipboard.
        </p>
        <FileInputTrigger
          className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'mt-3')}
        >
          Browse Files
        </FileInputTrigger>
      </FileInputDropzone>
      <FileInputList
        aria-label="Files"
        className="hidden w-full flex-col overflow-hidden rounded-xl border bg-card text-sm shadow-xs has-[[data-slot=file-input-item]]:flex"
      >
        <FileInputItem className="flex min-h-11 items-center gap-2.5 border-t px-3 py-2 outline-none first:border-t-0 focus-visible:bg-muted">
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
                  buttonVariants({ variant: 'ghost', size: 'icon-xs' }),
                  'text-muted-foreground',
                )}
              >
                <XIcon aria-hidden="true" />
              </FileInputItemRemove>
            </>
          )}
        </FileInputItem>
      </FileInputList>
    </FileInput>
  );
}

export { Dropzone };
