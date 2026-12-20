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
import {
  AlertCircleIcon,
  FileKey,
  FileSearchCorner,
  LoaderCircleIcon,
  PaperclipIcon,
  RotateCcwIcon,
  TrashIcon,
} from 'lucide-react';
import { AnimatePresence, LazyMotion, MotionConfig, domAnimation } from 'motion/react';
import * as m from 'motion/react-m';
import { TRANSFORM_TRANSITION } from '@/lib/constants';
import { useCheckFilesFlow } from '@/lib/hooks/use-decryption-flow';
import { useDecryptionFileStore, useDecryptionStore } from '@/lib/store';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button, buttonVariants } from '@/components/ui/button';

export default function DtFileSection({ handleNext }: { handleNext: () => void }) {
  const { files, setFiles, resetFiles, controller } = useDecryptionFileStore();
  const { status, startCheck, cancelCheck } = useCheckFilesFlow(handleNext);

  const hasFiles = files.length > 0;
  const isChecking = status.phase === 'checking';

  return (
    <LazyMotion features={domAnimation} strict>
      <div>
        <MotionConfig reducedMotion="user">
          <FileInput
            accept=".pslpts"
            multiple
            disabled={isChecking}
            controller={controller}
            aria-label="Attach files to decrypt"
            className="flex w-full flex-col items-start sm:flex-row"
            value={files}
            onValueChange={(value) => {
              cancelCheck();
              const store = useDecryptionStore.getState();
              store.setFileKind(null);
              store.setIsSigned(false);
              store.setSignatureIgnored(false);
              store.setSignatureVerified(false);
              store.setDecryptedNames([]);
              setFiles(value);
            }}
          >
            <m.div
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
                  'hover:bg-accent/70',
                  'focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/40',
                  'data-dragging:border-foreground data-[dragging]:bg-accent',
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
                    <Button
                      type="button"
                      variant="destructive"
                      disabled={isChecking}
                      onClick={() => {
                        cancelCheck();
                        useDecryptionStore.getState().resetDecryption();
                        resetFiles();
                      }}
                    >
                      <RotateCcwIcon aria-hidden="true" />
                      Reset
                    </Button>
                  )}
                </div>
              </FileInputDropzone>
            </m.div>
            <AnimatePresence initial={false}>
              {hasFiles && (
                <m.div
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
                          <FileKey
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
                </m.div>
              )}
            </AnimatePresence>
          </FileInput>
        </MotionConfig>

        <Button
          type="button"
          className="mt-md w-full"
          variant="secondary"
          onClick={startCheck}
          disabled={!hasFiles || isChecking}
          aria-busy={isChecking}
        >
          {isChecking ? <LoaderCircleIcon className="animate-spin" aria-hidden="true" /> : null}
          {isChecking
            ? status.totalFiles > 1
              ? `Checking ${status.fileIndex + 1}/${status.totalFiles}…`
              : 'Checking file…'
            : 'Start decryption'}
        </Button>
        <MotionConfig reducedMotion="user">
          <AnimatePresence initial={false}>
            {status.phase === 'error' ? (
              <m.div
                initial={{ opacity: 0 }}
                animate={{
                  opacity: 1,
                }}
                exit={{
                  opacity: 0,
                }}
                transition={TRANSFORM_TRANSITION}
              >
                <Alert variant="destructive" className="mt-md">
                  <AlertCircleIcon aria-hidden="true" />
                  <AlertTitle>Cannot decrypt file</AlertTitle>
                  <AlertDescription>
                    {status.message}
                    {status.fileName ? (
                      <>
                        <br />
                        <strong>{status.fileName}</strong>
                      </>
                    ) : null}
                  </AlertDescription>
                </Alert>
              </m.div>
            ) : null}
          </AnimatePresence>
        </MotionConfig>
      </div>
    </LazyMotion>
  );
}
