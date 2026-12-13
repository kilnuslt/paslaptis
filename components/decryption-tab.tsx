'use client';

import {
  Suspense,
  useEffect,
  useEffectEvent,
  useReducer,
  useRef,
  type DragEvent,
  type ReactNode,
} from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import {
  CheckIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  FileIcon,
  LoaderCircleIcon,
  LockOpenIcon,
  PaperclipIcon,
  PlusIcon,
  RotateCcwIcon,
  Trash2Icon,
  UploadIcon,
  XIcon,
} from 'lucide-react';
import { Alert, AlertAction, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Button, buttonVariants } from '@/components/ui/button';
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field';
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import {
  CHUNK_SIZE,
  SIGNATURES,
  crypto_secretstream_xchacha20poly1305_ABYTES,
} from '@/lib/constants';
import { cn } from '@/lib/utils';
import type { WorkerCommand } from '@/types/sw.types';

const KEY_FILE_LIMIT = 1_000_000;
const NEXT_FILE_DELAY_MS = 1000;
const STEP_FILES = 0;
const STEP_SECRET = 1;
const STEP_DOWNLOAD = 2;
const STEP_DONE = 3;
// The worker writes the hex signature as UTF-8, then a 16-byte salt and a 24-byte header.
const SALT_BYTES = 16;
const HEADER_BYTES = 24;
const SIGNATURE_BYTES = SIGNATURES.symmetric.length;
const LEGACY_BYTES = 22;
const SALT_START = SIGNATURE_BYTES;
const SALT_END = SALT_START + SALT_BYTES;
const SECRET_HEADER_START = SALT_END;
const SECRET_HEADER_END = SECRET_HEADER_START + HEADER_BYTES;
const PUBLIC_HEADER_START = SIGNATURE_BYTES;
const PUBLIC_HEADER_END = PUBLIC_HEADER_START + HEADER_BYTES;
const CHUNK_SPAN = CHUNK_SIZE + crypto_secretstream_xchacha20poly1305_ABYTES;
const PARENTHETICAL = / *\([^)]*\) */g;
const BYTE_UNITS = ['Bytes', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;

const copy = {
  dropFile: 'Drop your file to decrypt it',
  chooseFiles: 'Choose files to decrypt',
  dragFiles: 'Drag and drop files here',
  browseFiles: 'Browse files',
  addFiles: 'Add files',
  reset: 'Reset',
  file: 'file',
  files: 'files',
  removeFile: 'Remove file',
  offline: 'Your files are decrypted locally. They never leave this device.',
  checkingFile: 'Checking file',
  next: 'Next',
  back: 'Back',
  fileNotEncrypted: 'This file is not encrypted or is corrupted.',
  oldVersion: 'This file was encrypted with an older version. You can decrypt it at',
  oldVersionLink: 'https://v1.hat.sh/',
  oldVersionHref: 'https://v1.hat.sh',
  fileMixUp: 'Files encrypted with different methods cannot be decrypted together.',
  enterPassword: 'Enter the decryption password',
  enterKeys: 'Enter the decryption keys',
  required: 'Required',
  error: 'Error',
  password: 'Password',
  showPassword: 'Show password',
  hidePassword: 'Hide password',
  wrongPassword: 'Wrong password',
  senderPublicKey: "Sender's public key",
  enterSenderPublicKey: "Enter the sender's public key",
  wrongPublicKey: 'Wrong public key',
  yourPrivateKey: 'Your private key',
  enterPrivateKey: 'Enter your private key',
  wrongPrivateKey: 'Wrong private key',
  showPrivateKey: 'Show private key',
  hidePrivateKey: 'Hide private key',
  loadPublicKey: 'Load public key',
  loadPrivateKey: 'Load private key',
  testingPassword: 'Testing password',
  testingKeys: 'Testing keys',
  fileHasWrongPassword: 'has the wrong password',
  invalidKeyPair: 'Invalid key pair',
  invalidKeys: 'Invalid keys',
  fileHasWrongKeys: 'has the wrong keys',
  downloadFiles: 'Download decrypted files',
  fileReady: 'is ready to download',
  filesReady: 'files are ready to download',
  downloadDecrypted: 'Download decrypted file(s)',
  downloadingFile: 'Downloading file',
  keepOpen: 'Do not close this page until the download finishes.',
  success: 'Success',
  downloaded: 'You have downloaded the decrypted file(s).',
  decryptMore: 'Decrypt other files',
  keyLoaded: "Sender's public key loaded",
  close: 'Close',
} as const;

type DecryptionMethod = 'secretKey' | 'publicKey';

type DecryptSession = {
  files: File[];
  file: File | null;
  index: number | null;
  currFile: number;
  numberOfFiles: number;
  password: string;
  privateKey: string;
  publicKey: string;
  method: DecryptionMethod | null;
};

type FileMarker = string | true | null;

type FlowState = {
  activeStep: number;
  files: File[];
  password: string;
  publicKey: string;
  privateKey: string;
  showPassword: boolean;
  showPrivateKey: boolean;
  method: DecryptionMethod;
  wrongPublicKey: boolean;
  wrongPrivateKey: boolean;
  keysError: string | null;
  wrongPassword: boolean;
  badFile: FileMarker;
  oldVersion: FileMarker;
  fileMixUp: boolean;
  isCheckingFile: boolean;
  isTestingPassword: boolean;
  isTestingKeys: boolean;
  isDownloading: boolean;
  currentFile: number;
  fileTotal: number;
  keyLoaded: boolean;
  dragActive: boolean;
};

type FlowAction =
  | { type: 'replaceFiles'; files: File[] }
  | { type: 'back' }
  | { type: 'checking' }
  | { type: 'badFile'; file: string | true }
  | { type: 'oldVersion'; file: string | true }
  | { type: 'mixUp' }
  | { type: 'methodCursor'; method: DecryptionMethod; currentFile: number }
  | { type: 'identified'; method: DecryptionMethod }
  | { type: 'currentFile'; currentFile: number }
  | { type: 'testingPassword'; fileTotal: number }
  | { type: 'testingKeys'; fileTotal: number }
  | { type: 'wrongPassword' }
  | { type: 'wrongPublicKey' }
  | { type: 'wrongPrivateKey' }
  | { type: 'wrongBothKeys' }
  | { type: 'keysError'; message: string }
  | { type: 'testPassed' }
  | { type: 'fileTotal'; total: number }
  | { type: 'downloading' }
  | { type: 'downloadFinished' }
  | { type: 'password'; password: string }
  | { type: 'publicKey'; publicKey: string }
  | { type: 'privateKey'; privateKey: string }
  | { type: 'loadedPublicKey'; publicKey: string }
  | { type: 'loadedPrivateKey'; privateKey: string }
  | { type: 'togglePassword' }
  | { type: 'togglePrivateKey' }
  | { type: 'sharedKey'; publicKey: string }
  | { type: 'dismissKeyLoaded' }
  | { type: 'drag'; active: boolean }
  | { type: 'reset' };

type Step = {
  id: string;
  title: string;
};

function createSession(): DecryptSession {
  return {
    files: [],
    file: null,
    index: null,
    currFile: 0,
    numberOfFiles: 0,
    password: '',
    privateKey: '',
    publicKey: '',
    method: null,
  };
}

function createFlowState(): FlowState {
  return {
    activeStep: STEP_FILES,
    files: [],
    password: '',
    publicKey: '',
    privateKey: '',
    showPassword: false,
    showPrivateKey: false,
    method: 'secretKey',
    wrongPublicKey: false,
    wrongPrivateKey: false,
    keysError: null,
    wrongPassword: false,
    badFile: null,
    oldVersion: null,
    fileMixUp: false,
    isCheckingFile: false,
    isTestingPassword: false,
    isTestingKeys: false,
    isDownloading: false,
    currentFile: 0,
    fileTotal: 0,
    keyLoaded: false,
    dragActive: false,
  };
}

function flowReducer(state: FlowState, action: FlowAction): FlowState {
  switch (action.type) {
    case 'replaceFiles':
      return {
        ...state,
        files: action.files,
        badFile: null,
        oldVersion: null,
        fileMixUp: false,
        currentFile: 0,
      };
    case 'back':
      return {
        ...state,
        activeStep: state.activeStep - 1,
        wrongPassword: false,
        wrongPublicKey: false,
        wrongPrivateKey: false,
        keysError: null,
        isTestingKeys: false,
        isTestingPassword: false,
      };
    case 'checking':
      if (state.isCheckingFile && !state.badFile && !state.oldVersion && !state.fileMixUp) {
        return state;
      }
      return {
        ...state,
        isCheckingFile: true,
        badFile: null,
        oldVersion: null,
        fileMixUp: false,
      };
    case 'badFile':
      return { ...state, badFile: action.file, isCheckingFile: false };
    case 'oldVersion':
      return { ...state, oldVersion: action.file, isCheckingFile: false };
    case 'mixUp':
      return state.fileMixUp && !state.isCheckingFile
        ? state
        : { ...state, fileMixUp: true, isCheckingFile: false };
    case 'methodCursor':
      return {
        ...state,
        method: action.method,
        currentFile: action.currentFile,
      };
    case 'identified':
      if (
        state.activeStep === STEP_SECRET &&
        !state.isCheckingFile &&
        state.currentFile === 0 &&
        state.method === action.method
      ) {
        return state;
      }
      return {
        ...state,
        method: action.method,
        activeStep: STEP_SECRET,
        isCheckingFile: false,
        currentFile: 0,
      };
    case 'currentFile':
      return state.currentFile === action.currentFile
        ? state
        : { ...state, currentFile: action.currentFile };
    case 'testingPassword':
      if (state.isTestingPassword && !state.wrongPassword && state.fileTotal === action.fileTotal) {
        return state;
      }
      return {
        ...state,
        isTestingPassword: true,
        wrongPassword: false,
        fileTotal: action.fileTotal,
      };
    case 'testingKeys':
      return {
        ...state,
        isTestingKeys: true,
        keysError: null,
        wrongPrivateKey: false,
        wrongPublicKey: false,
        fileTotal: action.fileTotal,
      };
    case 'wrongPassword':
      return { ...state, wrongPassword: true, isTestingPassword: false };
    case 'wrongPublicKey':
      return { ...state, wrongPublicKey: true, isTestingKeys: false };
    case 'wrongPrivateKey':
      return { ...state, wrongPrivateKey: true, isTestingKeys: false };
    case 'wrongBothKeys':
      return {
        ...state,
        wrongPublicKey: true,
        wrongPrivateKey: true,
        isTestingKeys: false,
      };
    case 'keysError':
      return state.keysError === action.message && !state.isTestingKeys
        ? state
        : { ...state, keysError: action.message, isTestingKeys: false };
    case 'testPassed':
      return {
        ...state,
        isTestingPassword: false,
        isTestingKeys: false,
        activeStep: state.activeStep + 1,
        currentFile: 0,
      };
    case 'fileTotal':
      return state.fileTotal === action.total ? state : { ...state, fileTotal: action.total };
    case 'downloading':
      return state.isDownloading ? state : { ...state, isDownloading: true };
    case 'downloadFinished':
      return { ...state, isDownloading: false, activeStep: state.activeStep + 1 };
    case 'password':
      if (state.password === action.password && !state.wrongPassword) return state;
      return { ...state, password: action.password, wrongPassword: false };
    case 'publicKey':
      if (state.publicKey === action.publicKey && !state.wrongPublicKey) return state;
      return { ...state, publicKey: action.publicKey, wrongPublicKey: false };
    case 'privateKey':
      if (state.privateKey === action.privateKey && !state.wrongPrivateKey) return state;
      return { ...state, privateKey: action.privateKey, wrongPrivateKey: false };
    case 'loadedPublicKey':
      return state.publicKey === action.publicKey
        ? state
        : { ...state, publicKey: action.publicKey };
    case 'loadedPrivateKey':
      return state.privateKey === action.privateKey
        ? state
        : { ...state, privateKey: action.privateKey };
    case 'togglePassword':
      return { ...state, showPassword: !state.showPassword };
    case 'togglePrivateKey':
      return { ...state, showPrivateKey: !state.showPrivateKey };
    case 'sharedKey':
      if (state.method === 'publicKey' && state.publicKey === action.publicKey && state.keyLoaded) {
        return state;
      }
      return {
        ...state,
        method: 'publicKey',
        publicKey: action.publicKey,
        keyLoaded: true,
      };
    case 'dismissKeyLoaded':
      return state.keyLoaded ? { ...state, keyLoaded: false } : state;
    case 'drag':
      return state.dragActive === action.active ? state : { ...state, dragActive: action.active };
    case 'reset':
      return {
        ...createFlowState(),
        method: state.method,
        showPassword: state.showPassword,
        showPrivateKey: state.showPrivateKey,
      };
    default: {
      const unreachable: never = action;
      void unreachable;
      return state;
    }
  }
}

function formatName(fileName: string) {
  return fileName.replace('.enc', '').replace(PARENTHETICAL, '');
}

function formatBytes(bytes: number) {
  if (bytes <= 0) return '0 Bytes';
  const unit = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), BYTE_UNITS.length - 1);
  const value = bytes / 1024 ** unit;
  return `${Number(value.toFixed(2))} ${BYTE_UNITS[unit]}`;
}

function dedupeFiles(list: File[]) {
  const seen = new Set<string>();
  const unique: File[] = [];
  for (const file of list) {
    const key = `${file.name}\0${file.size}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(file);
  }
  return unique;
}

function mergeFiles(current: File[], incoming: FileList) {
  const selected = Array.from(incoming);
  if (current.length === 0) return selected;
  return dedupeFiles(current.concat(selected));
}

function isFileDrag(event: DragEvent<HTMLElement>) {
  return event.dataTransfer.types.includes('Files');
}

function replyOf(event: MessageEvent) {
  const data: unknown = event.data;
  if (typeof data !== 'object' || data === null || !('reply' in data)) return;
  const reply = data.reply;
  return typeof reply === 'string' ? reply : undefined;
}

function clearTimer(timerRef: { current: number | null }) {
  if (timerRef.current === null) return;
  window.clearTimeout(timerRef.current);
  timerRef.current = null;
}

function progressLabel(currentFile: number, fileTotal: number, action: string) {
  return `${currentFile + 1}/${fileTotal} ${action}`;
}

async function activeWorker() {
  const registration = await navigator.serviceWorker.ready;
  if (!registration.active) throw new Error('Decryption worker is not active');
  return registration.active;
}

function postTo(worker: ServiceWorker, message: WorkerCommand, transfer?: Transferable[]) {
  if (transfer) {
    worker.postMessage(message, transfer);
    return;
  }
  worker.postMessage(message);
}

function readCheckBuffers(file: File) {
  return Promise.all([
    file.slice(0, SIGNATURE_BYTES).arrayBuffer(),
    file.slice(0, LEGACY_BYTES).arrayBuffer(),
  ]);
}

function readSecretBuffers(file: File) {
  return Promise.all([
    file.slice(0, SIGNATURE_BYTES).arrayBuffer(),
    file.slice(SALT_START, SALT_END).arrayBuffer(),
    file.slice(SECRET_HEADER_START, SECRET_HEADER_END).arrayBuffer(),
    file.slice(SECRET_HEADER_END, SECRET_HEADER_END + CHUNK_SPAN).arrayBuffer(),
  ]);
}

function readPublicBuffers(file: File) {
  return Promise.all([
    file.slice(PUBLIC_HEADER_START, PUBLIC_HEADER_END).arrayBuffer(),
    file.slice(PUBLIC_HEADER_END, PUBLIC_HEADER_END + CHUNK_SPAN).arrayBuffer(),
  ]);
}

function IconTooltip({
  label,
  pressed,
  onClick,
  children,
}: {
  label: string;
  pressed?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Tooltip>
      <TooltipTrigger
        aria-label={label}
        aria-pressed={pressed}
        render={<InputGroupButton size="icon-xs" />}
        onClick={onClick}
      >
        {children}
      </TooltipTrigger>
      <TooltipContent side="left">{label}</TooltipContent>
    </Tooltip>
  );
}

function KeyFileButton({
  id,
  accept,
  label,
  onFile,
}: {
  id: string;
  accept: string;
  label: string;
  onFile: (file: File | undefined) => void;
}) {
  return (
    <>
      <input
        accept={accept}
        className="sr-only"
        id={id}
        type="file"
        onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = '';
          onFile(file);
        }}
      />
      <Tooltip>
        <TooltipTrigger
          aria-label={label}
          render={
            <label
              htmlFor={id}
              className={cn(buttonVariants({ variant: 'ghost', size: 'icon-xs' }))}
            />
          }
        >
          <PaperclipIcon aria-hidden="true" />
        </TooltipTrigger>
        <TooltipContent side="left">{label}</TooltipContent>
      </Tooltip>
    </>
  );
}

function DropOverlay() {
  return (
    <div className="fixed inset-0 z-50 flex flex-col items-center justify-center gap-3 bg-foreground/80 px-6 text-center text-background">
      <UploadIcon className="size-12" aria-hidden="true" />
      <p className="text-2xl font-semibold">{copy.dropFile}</p>
    </div>
  );
}

function Stepper({
  activeStep,
  steps,
  children,
}: {
  activeStep: number;
  steps: readonly Step[];
  children: ReactNode;
}) {
  return (
    <ol className="flex flex-col" aria-label="Decrypt files">
      {steps.map((step, index) => {
        const complete = index < activeStep;
        const current = index === activeStep;
        return (
          <li key={step.id} aria-current={current ? 'step' : undefined} className="flex gap-3">
            <div className="flex flex-col items-center">
              <span
                className={cn(
                  'flex size-7 shrink-0 items-center justify-center rounded-full border text-xs font-medium',
                  complete && 'border-foreground bg-foreground text-background',
                  current && 'border-foreground',
                  !complete && !current && 'border-border text-muted-foreground',
                )}
              >
                {complete ? <CheckIcon className="size-3.5" aria-hidden="true" /> : index + 1}
              </span>
              {index < steps.length - 1 ? <span className="my-1 w-px flex-1 bg-border" /> : null}
            </div>
            <div className={cn('min-w-0 flex-1', index < steps.length - 1 && 'pb-8')}>
              <p
                className={cn(
                  'text-sm font-medium',
                  !complete && !current && 'text-muted-foreground',
                )}
              >
                {step.title}
              </p>
              {current ? <div className="mt-3">{children}</div> : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function FileProblem({
  marker,
  files,
  children,
}: {
  marker: FileMarker;
  files: File[];
  children: ReactNode;
}) {
  if (marker === null) return null;
  const name = files.length > 1 && typeof marker === 'string' ? marker : null;
  return (
    <Alert variant="destructive">
      <AlertDescription>
        {children}
        {name ? (
          <>
            <br />
            <strong>{name}</strong>
          </>
        ) : null}
      </AlertDescription>
    </Alert>
  );
}

function FilesStep({
  files,
  isCheckingFile,
  badFile,
  oldVersion,
  fileMixUp,
  onAdd,
  onRemove,
  onReset,
  onCheck,
}: {
  files: File[];
  isCheckingFile: boolean;
  badFile: FileMarker;
  oldVersion: FileMarker;
  fileMixUp: boolean;
  onAdd: (list: FileList | null) => void;
  onRemove: (index: number) => void;
  onReset: () => void;
  onCheck: () => void;
}) {
  const hasFiles = files.length > 0;
  const hasProblem = badFile !== null || oldVersion !== null || fileMixUp;
  return (
    <div id="decFileWrapper" className="flex flex-col gap-3 p-1">
      <div
        id="decFileArea"
        className="flex w-full flex-col gap-3 rounded-xl border-2 border-dotted border-foreground/25 bg-muted/40 p-3"
      >
        {hasFiles ? (
          <ul className="flex flex-col" aria-label="Files">
            {files.map((file, index) => (
              <li
                key={`${file.name}:${file.size}:${index}`}
                className="flex min-h-11 items-center gap-2.5 border-t py-2 first:border-t-0"
              >
                <FileIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-medium">{file.name}</span>
                  <span className="text-xs text-muted-foreground tabular-nums">
                    {formatBytes(file.size)}
                  </span>
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`${copy.removeFile} ${file.name}`}
                  onClick={() => onRemove(index)}
                >
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="px-3 py-8 text-center text-sm text-muted-foreground">{copy.dragFiles}</p>
        )}

        <input
          className="sr-only"
          id="dec-file"
          type="file"
          multiple
          onChange={(event) => {
            onAdd(event.currentTarget.files);
            event.currentTarget.value = '';
          }}
        />
        <div className="flex flex-wrap items-center gap-2">
          <label
            htmlFor="dec-file"
            className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'cursor-pointer')}
          >
            {hasFiles ? <PlusIcon aria-hidden="true" /> : <FileIcon aria-hidden="true" />}
            {hasFiles ? copy.addFiles : copy.browseFiles}
          </label>
          {hasFiles ? (
            <Button type="button" variant="outline" size="sm" onClick={onReset}>
              <RotateCcwIcon aria-hidden="true" />
              {copy.reset}
            </Button>
          ) : null}
          {hasFiles ? (
            <p className="text-xs text-muted-foreground">
              {files.length} {files.length > 1 ? copy.files : copy.file}
            </p>
          ) : null}
        </div>
      </div>

      <Button
        type="button"
        className="nextBtnHs submitFileDec w-full"
        disabled={isCheckingFile || !hasFiles}
        aria-busy={isCheckingFile}
        onClick={onCheck}
      >
        {isCheckingFile ? <LoaderCircleIcon className="animate-spin" aria-hidden="true" /> : null}
        {isCheckingFile ? copy.checkingFile : copy.next}
      </Button>

      <FileProblem marker={badFile} files={files}>
        {copy.fileNotEncrypted}
      </FileProblem>
      <FileProblem marker={oldVersion} files={files}>
        {copy.oldVersion}{' '}
        <a href={copy.oldVersionLink} target="_blank" rel="noreferrer">
          {copy.oldVersionHref}
        </a>
      </FileProblem>
      {fileMixUp ? (
        <Alert variant="destructive">
          <AlertDescription>{copy.fileMixUp}</AlertDescription>
        </Alert>
      ) : null}
      {hasProblem ? null : <p className="text-sm text-muted-foreground">{copy.offline}</p>}
    </div>
  );
}

function PasswordField({
  password,
  revealed,
  invalid,
  onChange,
  onToggle,
}: {
  password: string;
  revealed: boolean;
  invalid: boolean;
  onChange: (value: string) => void;
  onToggle: () => void;
}) {
  const label = revealed ? copy.hidePassword : copy.showPassword;
  return (
    <Field data-invalid={invalid || undefined}>
      <FieldLabel htmlFor="decPasswordInput">{invalid ? copy.error : copy.required}</FieldLabel>
      <InputGroup>
        <InputGroupInput
          id="decPasswordInput"
          required
          type={revealed ? 'text' : 'password'}
          placeholder={copy.password}
          value={password}
          aria-invalid={invalid}
          autoComplete="off"
          className="decPasswordInput"
          onChange={(event) => onChange(event.currentTarget.value)}
        />
        <InputGroupAddon align="inline-end">
          <IconTooltip label={label} pressed={revealed} onClick={onToggle}>
            {revealed ? <EyeOffIcon aria-hidden="true" /> : <EyeIcon aria-hidden="true" />}
          </IconTooltip>
        </InputGroupAddon>
      </InputGroup>
      {invalid ? <FieldDescription>{copy.wrongPassword}</FieldDescription> : null}
    </Field>
  );
}

function KeyField({
  id,
  fileId,
  accept,
  label,
  placeholder,
  value,
  invalid,
  error,
  revealed,
  onChange,
  onToggle,
  onFile,
  fileLabel,
  toggleLabel,
}: {
  id: string;
  fileId: string;
  accept: string;
  label: string;
  placeholder: string;
  value: string;
  invalid: boolean;
  error: string;
  revealed?: boolean;
  onChange: (value: string) => void;
  onToggle?: () => void;
  onFile: (file: File | undefined) => void;
  fileLabel: string;
  toggleLabel?: { show: string; hide: string };
}) {
  const hidden = revealed === false;
  const showToggle = Boolean(onToggle && toggleLabel && value);
  return (
    <Field data-invalid={invalid || undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <InputGroup>
        <InputGroupInput
          id={id}
          required
          type={hidden ? 'password' : 'text'}
          placeholder={placeholder}
          value={value}
          aria-invalid={invalid}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          onChange={(event) => onChange(event.currentTarget.value)}
        />
        <InputGroupAddon align="inline-end">
          {showToggle && onToggle && toggleLabel ? (
            <IconTooltip
              label={revealed ? toggleLabel.hide : toggleLabel.show}
              pressed={revealed}
              onClick={onToggle}
            >
              {revealed ? <EyeOffIcon aria-hidden="true" /> : <EyeIcon aria-hidden="true" />}
            </IconTooltip>
          ) : null}
          <KeyFileButton id={fileId} accept={accept} label={fileLabel} onFile={onFile} />
        </InputGroupAddon>
      </InputGroup>
      {error ? <FieldDescription>{error}</FieldDescription> : null}
    </Field>
  );
}

function useDecryptionFlow() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const tab = searchParams.get('tab');
  const publicKeyParam = searchParams.get('publicKey');

  // Chunk index, keys, and the file in flight are read from worker replies between renders.
  const sessionRef = useRef(createSession());
  const activeStepRef = useRef(STEP_FILES);
  const dragDepthRef = useRef(0);
  const nextFileTimerRef = useRef<number | null>(null);
  const [state, dispatch] = useReducer(flowReducer, createFlowState());

  activeStepRef.current = state.activeStep;

  function commitFileList(next: File[]) {
    const session = sessionRef.current;
    session.files = next;
    session.method = null;
    session.currFile = 0;
    dispatch({ type: 'replaceFiles', files: next });
  }

  function prepareFile() {
    const session = sessionRef.current;
    const current = session.files[session.currFile];
    if (!current) return;
    const fileName = encodeURIComponent(formatName(current.name));
    void activeWorker().then((worker) => {
      postTo(worker, { cmd: 'prepareFileNameDec', fileName });
    });
  }

  async function checkFile(file: File) {
    const worker = await activeWorker();
    dispatch({ type: 'checking' });
    const [signature, legacy] = await readCheckBuffers(file);
    postTo(worker, { cmd: 'checkFile', signature, legacy });
  }

  function checkFiles() {
    const session = sessionRef.current;
    session.numberOfFiles = session.files.length;
    if (session.currFile > session.numberOfFiles - 1) return;
    const current = session.files[session.currFile];
    if (!current) return;
    void checkFile(current);
  }

  function acceptCheckedMethod(method: DecryptionMethod) {
    const session = sessionRef.current;
    if (session.numberOfFiles > 1) {
      if (session.method && session.method !== method) {
        dispatch({ type: 'mixUp' });
        return;
      }
      session.method = method;
      session.currFile += 1;
      if (session.currFile <= session.numberOfFiles - 1) {
        dispatch({ type: 'methodCursor', method, currentFile: session.currFile });
        checkFiles();
        return;
      }
      session.currFile = 0;
      dispatch({ type: 'identified', method });
      return;
    }

    session.method = method;
    session.currFile = 0;
    dispatch({ type: 'identified', method });
  }

  async function testDecryption(file: File) {
    const method = sessionRef.current.method;
    if (method !== 'secretKey' && method !== 'publicKey') return;
    const worker = await activeWorker();
    const session = sessionRef.current;

    if (method === 'secretKey') {
      dispatch({ type: 'testingPassword', fileTotal: session.numberOfFiles });
      const [signature, salt, header, decFileBuff] = await readSecretBuffers(file);
      postTo(worker, {
        cmd: 'requestTestDecryption',
        password: session.password,
        signature,
        salt,
        header,
        decFileBuff,
      });
      return;
    }

    dispatch({ type: 'testingKeys', fileTotal: session.numberOfFiles });
    const [header, decFileBuff] = await readPublicBuffers(file);
    postTo(worker, {
      cmd: 'requestDecKeyPair',
      privateKey: session.privateKey,
      publicKey: session.publicKey,
      header,
      decFileBuff,
      mode: 'test',
    });
  }

  function testFilesDecryption() {
    const session = sessionRef.current;
    session.numberOfFiles = session.files.length;
    if (session.currFile > session.numberOfFiles - 1) return;
    const current = session.files[session.currFile];
    if (!current) return;
    void testDecryption(current);
  }

  function advanceTestQueue() {
    const session = sessionRef.current;
    if (session.numberOfFiles <= 1) return;
    session.currFile += 1;
    if (session.currFile <= session.numberOfFiles - 1) {
      dispatch({ type: 'currentFile', currentFile: session.currFile });
      testFilesDecryption();
      return;
    }
    session.currFile = 0;
    dispatch({ type: 'testPassed' });
  }

  async function requestSecretDecryption(file: File) {
    const worker = await activeWorker();
    const [signature, salt, header] = await readSecretBuffers(file);
    postTo(worker, {
      cmd: 'requestDecryption',
      password: sessionRef.current.password,
      signature,
      salt,
      header,
    });
  }

  async function requestPublicDecryption(file: File) {
    const worker = await activeWorker();
    const [header, decFileBuff] = await readPublicBuffers(file);
    const session = sessionRef.current;
    postTo(worker, {
      cmd: 'requestDecKeyPair',
      privateKey: session.privateKey,
      publicKey: session.publicKey,
      header,
      decFileBuff,
      mode: 'derive',
    });
  }

  function kickOffDecryption() {
    const session = sessionRef.current;
    if (session.currFile > session.numberOfFiles - 1) return;
    const current = session.files[session.currFile];
    if (!current) return;

    session.file = current;
    window.open('file', '_self');
    dispatch({ type: 'downloading' });

    if (session.method === 'secretKey') void requestSecretDecryption(current);
    if (session.method === 'publicKey') void requestPublicDecryption(current);
  }

  async function startDecryption(method: DecryptionMethod) {
    const session = sessionRef.current;
    const current = session.files[session.currFile];
    if (!current) return;
    session.file = current;

    let startIndex = 0;
    if (method === 'secretKey') startIndex = SECRET_HEADER_END;
    if (method === 'publicKey') startIndex = PUBLIC_HEADER_END;

    const worker = await activeWorker();
    const chunk = await current.slice(startIndex, startIndex + CHUNK_SPAN).arrayBuffer();
    const index = startIndex + CHUNK_SPAN;
    session.index = index;
    postTo(worker, { cmd: 'decryptFirstChunk', chunk, last: index >= current.size }, [chunk]);
  }

  async function continueDecryption(source: ServiceWorker) {
    await navigator.serviceWorker.ready;
    const session = sessionRef.current;
    const current = session.files[session.currFile];
    if (!current) return;
    session.file = current;

    const start = session.index ?? 0;
    const chunk = await current.slice(start, start + CHUNK_SPAN).arrayBuffer();
    const index = start + CHUNK_SPAN;
    session.index = index;
    source.postMessage({ cmd: 'decryptRestOfChunks', chunk, last: index >= current.size }, [chunk]);
  }

  function finishCurrentFile() {
    const session = sessionRef.current;
    if (session.numberOfFiles > 1) {
      session.currFile += 1;
      session.file = null;
      session.index = null;
      if (session.currFile <= session.numberOfFiles - 1) {
        dispatch({ type: 'currentFile', currentFile: session.currFile });
        clearTimer(nextFileTimerRef);
        nextFileTimerRef.current = window.setTimeout(() => {
          nextFileTimerRef.current = null;
          prepareFile();
        }, NEXT_FILE_DELAY_MS);
        return;
      }
    }

    dispatch({ type: 'downloadFinished' });
  }

  function markerFor(multiple: boolean) {
    const current = sessionRef.current.files[sessionRef.current.currFile];
    if (multiple && current) return current.name;
    return true as const;
  }

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    const multiple = sessionRef.current.numberOfFiles > 1;
    switch (replyOf(event)) {
      case 'badFile':
        dispatch({ type: 'badFile', file: markerFor(multiple) });
        break;
      case 'oldVersion':
        dispatch({ type: 'oldVersion', file: markerFor(multiple) });
        break;
      case 'secretKeyEncryption':
        acceptCheckedMethod('secretKey');
        break;
      case 'publicKeyEncryption':
        acceptCheckedMethod('publicKey');
        break;
      case 'wrongDecPrivateKey':
        dispatch({ type: 'wrongPrivateKey' });
        break;
      case 'wrongDecPublicKey':
        dispatch({ type: 'wrongPublicKey' });
        break;
      case 'wrongDecKeys':
        dispatch({ type: 'wrongBothKeys' });
        break;
      case 'wrongDecKeyPair':
        dispatch({ type: 'keysError', message: copy.invalidKeyPair });
        break;
      case 'wrongDecKeyInput':
        dispatch({ type: 'keysError', message: copy.invalidKeys });
        break;
      case 'wrongPassword':
        dispatch({ type: 'wrongPassword' });
        break;
      case 'filePreparedDec':
        kickOffDecryption();
        break;
      case 'readyToDecrypt':
        if (multiple) advanceTestQueue();
        else {
          sessionRef.current.currFile = 0;
          dispatch({ type: 'testPassed' });
        }
        break;
      case 'decKeyPairGenerated':
        void startDecryption('publicKey');
        break;
      case 'decKeysGenerated':
        void startDecryption('secretKey');
        break;
      case 'continueDecryption':
        if (event.source instanceof ServiceWorker) void continueDecryption(event.source);
        break;
      case 'decryptionFinished':
        finishCurrentFile();
        break;
      default:
        break;
    }
  });

  useEffect(() => {
    if (!('serviceWorker' in navigator)) return;

    const onMessage = (event: Event) => {
      onWorkerMessage(event as MessageEvent);
    };
    navigator.serviceWorker.addEventListener('message', onMessage);

    return () => {
      clearTimer(nextFileTimerRef);
      navigator.serviceWorker.removeEventListener('message', onMessage);
    };
  }, []);

  useEffect(() => {
    if (tab !== 'decryption' || !publicKeyParam) return;
    sessionRef.current.publicKey = publicKeyParam;
    sessionRef.current.method = 'publicKey';
    dispatch({ type: 'sharedKey', publicKey: publicKeyParam });
  }, [publicKeyParam, tab]);

  function addFiles(list: FileList | null) {
    if (!list || list.length === 0) return;
    commitFileList(mergeFiles(sessionRef.current.files, list));
  }

  function onDragEnter(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return;
    event.preventDefault();
    if (activeStepRef.current !== STEP_FILES) return;
    dragDepthRef.current += 1;
    dispatch({ type: 'drag', active: true });
  }

  function onDragOver(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return;
    event.preventDefault();
  }

  function onDragLeave() {
    if (dragDepthRef.current === 0) return;
    dragDepthRef.current -= 1;
    if (dragDepthRef.current === 0) dispatch({ type: 'drag', active: false });
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return;
    event.preventDefault();
    dragDepthRef.current = 0;
    dispatch({ type: 'drag', active: false });
    if (activeStepRef.current !== STEP_FILES) return;
    addFiles(event.dataTransfer.files);
  }

  async function loadKey(file: File | undefined, kind: 'public' | 'private') {
    if (!file || file.size > KEY_FILE_LIMIT) return;
    const text = await file.text();
    if (kind === 'public') {
      sessionRef.current.publicKey = text;
      dispatch({ type: 'loadedPublicKey', publicKey: text });
      return;
    }
    sessionRef.current.privateKey = text;
    dispatch({ type: 'loadedPrivateKey', privateKey: text });
  }

  const credentialsMissing =
    state.method === 'secretKey'
      ? state.password.length === 0
      : state.publicKey.length === 0 || state.privateKey.length === 0;
  const testBlocked = credentialsMissing || state.isTestingPassword || state.isTestingKeys;
  const downloadBlocked =
    state.isDownloading ||
    (!state.password && !state.publicKey && !state.privateKey) ||
    state.files.length === 0;
  const current = state.files[state.currentFile];
  const currentName = state.files.length > 1 && current ? current.name : null;

  return {
    activeStep: state.activeStep,
    files: state.files,
    password: state.password,
    publicKey: state.publicKey,
    privateKey: state.privateKey,
    showPassword: state.showPassword,
    showPrivateKey: state.showPrivateKey,
    method: state.method,
    wrongPublicKey: state.wrongPublicKey,
    wrongPrivateKey: state.wrongPrivateKey,
    keysError: state.keysError,
    wrongPassword: state.wrongPassword,
    badFile: state.badFile,
    oldVersion: state.oldVersion,
    fileMixUp: state.fileMixUp,
    isCheckingFile: state.isCheckingFile,
    isTestingPassword: state.isTestingPassword,
    isTestingKeys: state.isTestingKeys,
    isDownloading: state.isDownloading,
    currentFile: state.currentFile,
    fileTotal: state.fileTotal,
    keyLoaded: state.keyLoaded,
    dragActive: state.dragActive,
    currentName,
    testBlocked,
    downloadBlocked,
    backBlocked: state.activeStep === STEP_FILES || state.isTestingPassword || state.isTestingKeys,
    onDragEnter,
    onDragOver,
    onDragLeave,
    onDrop,
    addFiles,
    removeFile: (index: number) => {
      commitFileList(sessionRef.current.files.filter((_, fileIndex) => fileIndex !== index));
    },
    resetFiles: () => commitFileList([]),
    checkFiles,
    goBack: () => dispatch({ type: 'back' }),
    changePassword: (value: string) => {
      sessionRef.current.password = value;
      dispatch({ type: 'password', password: value });
    },
    togglePassword: () => dispatch({ type: 'togglePassword' }),
    changePublicKey: (value: string) => {
      sessionRef.current.publicKey = value;
      dispatch({ type: 'publicKey', publicKey: value });
    },
    changePrivateKey: (value: string) => {
      sessionRef.current.privateKey = value;
      dispatch({ type: 'privateKey', privateKey: value });
    },
    togglePrivateKey: () => dispatch({ type: 'togglePrivateKey' }),
    loadPublicKey: (file: File | undefined) => {
      void loadKey(file, 'public');
    },
    loadPrivateKey: (file: File | undefined) => {
      void loadKey(file, 'private');
    },
    testFiles: testFilesDecryption,
    download: () => {
      const total = sessionRef.current.files.length;
      sessionRef.current.numberOfFiles = total;
      dispatch({ type: 'fileTotal', total });
      prepareFile();
    },
    dismissKeyLoaded: () => dispatch({ type: 'dismissKeyLoaded' }),
    reset: () => {
      clearTimer(nextFileTimerRef);
      const method = sessionRef.current.method;
      sessionRef.current = createSession();
      sessionRef.current.method = method;
      dragDepthRef.current = 0;
      dispatch({ type: 'reset' });
      router.replace(pathname);
    },
  };
}

function DecryptionFlow() {
  const flow = useDecryptionFlow();
  const steps: readonly Step[] = [
    { id: 'files', title: copy.chooseFiles },
    {
      id: 'secret',
      title: flow.method === 'secretKey' ? copy.enterPassword : copy.enterKeys,
    },
    { id: 'download', title: copy.downloadFiles },
  ];

  let stepContent: ReactNode = null;
  if (flow.activeStep === STEP_FILES) {
    stepContent = (
      <FilesStep
        files={flow.files}
        isCheckingFile={flow.isCheckingFile}
        badFile={flow.badFile}
        oldVersion={flow.oldVersion}
        fileMixUp={flow.fileMixUp}
        onAdd={flow.addFiles}
        onRemove={flow.removeFile}
        onReset={flow.resetFiles}
        onCheck={flow.checkFiles}
      />
    );
  } else if (flow.activeStep === STEP_SECRET) {
    const testing = flow.isTestingPassword || flow.isTestingKeys;
    stepContent = (
      <div className="flex flex-col gap-4">
        {flow.method === 'secretKey' ? (
          <PasswordField
            password={flow.password}
            revealed={flow.showPassword}
            invalid={flow.wrongPassword}
            onChange={flow.changePassword}
            onToggle={flow.togglePassword}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <KeyField
              id="public-key-input-dec"
              fileId="dec-public-key-file"
              accept=".public"
              label={copy.senderPublicKey}
              placeholder={copy.enterSenderPublicKey}
              value={flow.publicKey}
              invalid={flow.wrongPublicKey || flow.keysError !== null}
              error={flow.wrongPublicKey ? copy.wrongPublicKey : ''}
              fileLabel={copy.loadPublicKey}
              onChange={flow.changePublicKey}
              onFile={flow.loadPublicKey}
            />
            <KeyField
              id="private-key-input-dec"
              fileId="dec-private-key-file"
              accept=".private"
              label={copy.yourPrivateKey}
              placeholder={copy.enterPrivateKey}
              value={flow.privateKey}
              invalid={flow.wrongPrivateKey || flow.keysError !== null}
              error={flow.wrongPrivateKey ? copy.wrongPrivateKey : ''}
              revealed={flow.showPrivateKey}
              toggleLabel={{ show: copy.showPrivateKey, hide: copy.hidePrivateKey }}
              fileLabel={copy.loadPrivateKey}
              onChange={flow.changePrivateKey}
              onToggle={flow.togglePrivateKey}
              onFile={flow.loadPrivateKey}
            />
          </div>
        )}

        <div className="flex gap-2">
          <Button type="button" variant="outline" disabled={flow.backBlocked} onClick={flow.goBack}>
            {copy.back}
          </Button>
          <Button
            type="button"
            className="nextBtnHs submitKeysDec flex-1"
            disabled={flow.testBlocked}
            aria-busy={testing}
            onClick={flow.testFiles}
          >
            {testing ? <LoaderCircleIcon className="animate-spin" aria-hidden="true" /> : null}
            {flow.isTestingPassword
              ? progressLabel(flow.currentFile, flow.fileTotal, copy.testingPassword)
              : flow.isTestingKeys
                ? progressLabel(flow.currentFile, flow.fileTotal, copy.testingKeys)
                : copy.next}
          </Button>
        </div>

        {flow.method === 'secretKey' &&
        flow.currentName &&
        flow.wrongPassword &&
        !flow.isTestingPassword ? (
          <Alert variant="destructive">
            <AlertDescription>
              <strong>{flow.currentName}</strong> {copy.fileHasWrongPassword}
            </AlertDescription>
          </Alert>
        ) : null}

        {flow.method === 'publicKey' && flow.keysError ? (
          <Alert variant="destructive">
            <AlertDescription>{flow.keysError}</AlertDescription>
          </Alert>
        ) : null}

        {flow.method === 'publicKey' &&
        flow.currentName &&
        (flow.wrongPrivateKey || flow.wrongPublicKey) &&
        !flow.isTestingKeys &&
        !flow.keysError ? (
          <Alert variant="destructive">
            <AlertDescription>
              <strong>{flow.currentName}</strong> {copy.fileHasWrongKeys}
            </AlertDescription>
          </Alert>
        ) : null}
      </div>
    );
  } else if (flow.activeStep === STEP_DOWNLOAD) {
    const readyName = flow.files.length > 1 ? flow.files.length : flow.files[0]?.name;
    stepContent = (
      <div className="flex flex-col gap-4">
        {flow.files.length > 0 && readyName ? (
          <Alert>
            <LockOpenIcon />
            <AlertDescription>
              <strong>{readyName}</strong>{' '}
              {flow.files.length > 1 ? copy.filesReady : copy.fileReady}
            </AlertDescription>
          </Alert>
        ) : null}
        <div className="flex gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={flow.isDownloading}
            onClick={flow.goBack}
          >
            {copy.back}
          </Button>
          <Button
            type="button"
            className="downloadFileDec nextBtnHs flex-1"
            disabled={flow.downloadBlocked}
            aria-busy={flow.isDownloading}
            onClick={flow.download}
          >
            {flow.isDownloading ? (
              <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
            ) : (
              <DownloadIcon aria-hidden="true" />
            )}
            {flow.isDownloading
              ? progressLabel(flow.currentFile, flow.fileTotal, copy.downloadingFile)
              : copy.downloadDecrypted}
          </Button>
        </div>
        {flow.isDownloading ? (
          <Alert>
            <AlertDescription>{copy.keepOpen}</AlertDescription>
          </Alert>
        ) : null}
      </div>
    );
  }

  return (
    <div
      className="flex flex-col gap-3"
      onDragEnter={flow.onDragEnter}
      onDragOver={flow.onDragOver}
      onDragLeave={flow.onDragLeave}
      onDrop={flow.onDrop}
    >
      {flow.dragActive ? <DropOverlay /> : null}
      {flow.keyLoaded ? (
        <Alert>
          <AlertDescription>{copy.keyLoaded}</AlertDescription>
          <AlertAction>
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label={copy.close}
              onClick={flow.dismissKeyLoaded}
            >
              <XIcon />
            </Button>
          </AlertAction>
        </Alert>
      ) : null}

      <Stepper activeStep={flow.activeStep} steps={steps}>
        {stepContent}
      </Stepper>

      {flow.activeStep === STEP_DONE ? (
        <div className="flex flex-col gap-4">
          <Alert>
            <AlertTitle>{copy.success}</AlertTitle>
            <AlertDescription>{copy.downloaded}</AlertDescription>
          </Alert>
          <Button type="button" variant="outline" className="w-full" onClick={flow.reset}>
            <RotateCcwIcon aria-hidden="true" />
            {copy.decryptMore}
          </Button>
        </div>
      ) : null}
    </div>
  );
}

export default function DecryptionTab() {
  return (
    <Suspense fallback={null}>
      <DecryptionFlow />
    </Suspense>
  );
}
