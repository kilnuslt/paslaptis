'use client';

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
import { FileIcon, TrashIcon, RotateCcwIcon, FileSearchCorner, PaperclipIcon } from 'lucide-react';
import { AnimatePresence, MotionConfig, motion } from 'motion/react';
import { TRANSFORM_TRANSITION } from '@/lib/constants';
import { useFileStore } from '@/lib/store';
import { Button, buttonVariants } from '@/components/ui/button';

export default function EtFileSection({ handleNext }: { handleNext: () => void }) {
  const { files, setFiles, resetFiles, controller } = useFileStore();
  const hasFiles = files.length > 0;

  return (
    <div>
      <MotionConfig reducedMotion="user">
        <FileInput
          multiple
          controller={controller}
          aria-label="Attach files"
          className="flex w-full flex-col items-start sm:flex-row"
          value={files}
          onValueChange={(value) => setFiles(value)}
        >
          <motion.div
            className="w-full min-w-0 shrink-0 sm:w-(--dropzone-width) sm:pe-(--dropzone-pe)"
            initial={false}
            animate={{
              '--dropzone-width': hasFiles ? '50%' : '100%',
              '--dropzone-pe': hasFiles ? '0.75rem' : '0rem',
            }}
            transition={TRANSFORM_TRANSITION}
          >
            <FileInputDropzone
              target="document"
              data-variant="overlay"
              className={cn(
                'group/dropzone flex h-48 w-full flex-col items-center justify-center gap-1 rounded-xl border-2 border-dashed border-border bg-background p-6 text-center transition-colors sm:h-64',
                'hover:border-foreground/45 hover:bg-muted/70',
                'focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/40',
                'data-[dragging]:border-foreground data-[dragging]:bg-accent',
                'data-[drag-reject]:border-destructive data-[drag-reject]:bg-destructive/5',
                'data-[disabled]:pointer-events-none data-[disabled]:opacity-50',
              )}
            >
              <div className="flex flex-col items-center gap-xs">
                <PaperclipIcon className="size-8 text-muted-foreground" aria-hidden="true" />
                <div>
                  <p
                    className="text-base font-medium group-data-[drag-reject]/dropzone:text-destructive"
                    data-slot="hint"
                  >
                    Drop, browse, or paste a file
                  </p>
                  <p className="w-50 text-sm text-balance text-muted-foreground">
                    Files never leave your device
                  </p>
                </div>
              </div>
              <div className="mt-md flex gap-xs">
                <FileInputTrigger className={cn(buttonVariants({}))}>
                  <FileSearchCorner aria-hidden="true" />
                  Browse Files
                </FileInputTrigger>
                {hasFiles && (
                  <Button variant="destructive" onClick={() => resetFiles()}>
                    <RotateCcwIcon aria-hidden="true" />
                    Reset
                  </Button>
                )}
              </div>
            </FileInputDropzone>
          </motion.div>
          <AnimatePresence initial={false}>
            {hasFiles && (
              <motion.div
                key="file-list"
                className="mt-(--list-mt) h-(--list-height) w-full min-w-0 overflow-clip sm:mt-0 sm:h-auto sm:w-auto sm:flex-1 sm:overflow-y-visible sm:ps-(--list-ps)"
                initial={{
                  opacity: 0,
                  '--list-ps': '0rem',
                  '--list-mt': '0rem',
                  '--list-height': '0rem',
                }}
                animate={{
                  opacity: 1,
                  '--list-ps': '0.75rem',
                  '--list-mt': '1.5rem',
                  '--list-height': '12rem',
                }}
                exit={{
                  opacity: 0,
                  '--list-ps': '0rem',
                  '--list-mt': '0rem',
                  '--list-height': '0rem',
                }}
                transition={TRANSFORM_TRANSITION}
              >
                <FileInputList
                  aria-label="Files"
                  className="flex h-48 w-full flex-col overflow-x-hidden overflow-y-auto rounded-xl border bg-card text-sm shadow-xs sm:h-64"
                >
                  <FileInputItem className="flex h-10 items-center gap-2.5 border-t px-3 py-2 outline-none first:border-t-0 focus-visible:bg-muted">
                    {({ file }) => (
                      <>
                        <FileIcon
                          className="size-4 shrink-0 text-muted-foreground"
                          aria-hidden="true"
                        />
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
                            'text-muted-foreground hover:text-destructive',
                          )}
                        >
                          <TrashIcon aria-hidden="true" />
                        </FileInputItemRemove>
                      </>
                    )}
                  </FileInputItem>
                </FileInputList>
              </motion.div>
            )}
          </AnimatePresence>
        </FileInput>
      </MotionConfig>
      <Button
        type="button"
        className="mt-md w-full"
        variant="secondary"
        onClick={handleNext}
        disabled={!files.length}
      >
        Start encryption
      </Button>
    </div>
  );
}
