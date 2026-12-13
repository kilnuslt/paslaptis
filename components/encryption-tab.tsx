'use client';

import {
  Suspense,
  useEffect,
  useEffectEvent,
  useRef,
  useState,
  type DragEvent,
  type ReactNode,
} from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import {
  CheckIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  EyeOffIcon,
  FileIcon,
  LinkIcon,
  LoaderCircleIcon,
  LockIcon,
  PaperclipIcon,
  PlusIcon,
  RefreshCwIcon,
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
import { KeyPairGeneration } from '@/components/key-pair-generation';
import { CHUNK_SIZE } from '@/lib/constants';
import { cn } from '@/lib/utils';
import type { WorkerCommand } from '@/types/sw.types';

const MIN_PASSWORD_LENGTH = 12;
const KEY_FILE_LIMIT = 1_000_000;
const NEXT_FILE_DELAY_MS = 1000;
const WORKER_PING_MS = 15_000;
const NOTICE_MS = 2000;
const PASSWORD_LENGTH = 20;
const PASSWORD_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const BYTE_UNITS = ['Bytes', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;
const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'] as const;
const LOWERCASE = /[a-z]/;
const UPPERCASE = /[A-Z]/;
const DIGIT = /\d/;
const SYMBOL = /[^A-Za-z0-9]/;

const copy = {
  dropFile: 'Drop your file to encrypt it',
  chooseFiles: 'Choose files',
  dragFiles: 'Drag and drop files here',
  browseFiles: 'Browse files',
  addFiles: 'Add files',
  reset: 'Reset',
  file: 'file',
  files: 'files',
  removeFile: 'Remove file',
  offline: 'Your files are encrypted locally. They never leave this device.',
  enterPassword: 'Enter a password',
  enterKeys: 'Enter public and private keys',
  encryptionOptions: 'Encryption options',
  password: 'Password',
  publicKey: 'Public key',
  required: 'Required',
  chooseStrongPassword: 'Choose a strong password',
  passwordStrength: 'Password strength',
  crackTime: 'Estimated crack time:',
  showPassword: 'Show password',
  hidePassword: 'Hide password',
  generatePassword: 'Generate password',
  recipientPublicKey: "Recipient's public key",
  enterRecipientPublicKey: "Enter the recipient's public key",
  wrongPublicKey: 'Wrong public key',
  yourPrivateKey: 'Your private key',
  enterPrivateKey: 'Enter your private key',
  wrongPrivateKey: 'Wrong private key',
  showPrivateKey: 'Show private key',
  hidePrivateKey: 'Hide private key',
  loadPublicKey: 'Load public key',
  loadPrivateKey: 'Load private key',
  back: 'Back',
  next: 'Next',
  error: 'Error',
  invalidKeyPair: 'Invalid key pair',
  invalidKeys: 'Invalid keys',
  shortPassword: 'Password must contain at least 12 characters',
  downloadFiles: 'Download encrypted files',
  fileReady: 'is ready to download',
  filesReady: 'files are ready to download',
  downloadEncrypted: 'Download encrypted file(s)',
  downloadingFile: 'Downloading file',
  keepOpen: 'Do not close this page until the download finishes.',
  success: 'Success',
  downloaded: 'You have downloaded the encrypted file(s).',
  afterEncryptOne: 'Send the encrypted file and your public key to the recipient.',
  afterEncryptTwo: 'The recipient decrypts the file with their private key.',
  copyPassword: 'Copy password',
  passwordCopied: 'Password copied',
  createLink: 'Create a shareable link',
  createLinkHint: 'Create a link that includes the public key',
  linkCopied: 'Link copied',
  copyLink: 'Copy link',
  shareNote: 'This link was created offline and contains the public key.',
  encryptMore: 'Encrypt more files',
  keyLoaded: "Recipient's public key loaded",
  close: 'Close',
} as const;

type EncryptionMethod = 'secretKey' | 'publicKey';

type EncryptSession = {
  files: File[];
  file: File | null;
  index: number | null;
  currFile: number;
  numberOfFiles: number;
  password: string;
  privateKey: string;
  publicKey: string;
  method: EncryptionMethod;
};

type Notice = {
  id: number;
  message: string;
};

type Step = {
  id: string;
  title: string;
};

function createSession(): EncryptSession {
  return {
    files: [],
    file: null,
    index: null,
    currFile: 0,
    numberOfFiles: 0,
    password: '',
    privateKey: '',
    publicKey: '',
    method: 'secretKey',
  };
}

function formatBytes(bytes: number) {
  if (bytes <= 0) return '0 Bytes';
  const unit = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), BYTE_UNITS.length - 1);
  const value = bytes / 1024 ** unit;
  return `${Number(value.toFixed(2))} ${BYTE_UNITS[unit]}`;
}

function formatCrackTime(seconds: number) {
  if (seconds < 1) return 'less than a second';

  const divisions: Array<[number, string]> = [
    [60, 'second'],
    [60, 'minute'],
    [24, 'hour'],
    [365, 'day'],
    [Number.POSITIVE_INFINITY, 'year'],
  ];
  let amount = seconds;
  let unit = 'second';

  for (const [size, name] of divisions) {
    unit = name;
    if (amount < size) break;
    amount /= size;
  }

  if (unit === 'year' && amount >= 100) return 'centuries';
  const rounded = Math.max(1, Math.round(amount));
  return `${rounded} ${unit}${rounded === 1 ? '' : 's'}`;
}

function passwordStrength(password: string): readonly [string, string] {
  let charset = 0;
  if (LOWERCASE.test(password)) charset += 26;
  if (UPPERCASE.test(password)) charset += 26;
  if (DIGIT.test(password)) charset += 10;
  if (SYMBOL.test(password)) charset += 32;

  const bits = password.length * Math.log2(charset || 1);
  const score = bits < 28 ? 0 : bits < 36 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const seconds = 2 ** Math.min(bits, 200) / 10_000;
  return [STRENGTH_LABELS[score] ?? 'Very weak', formatCrackTime(seconds)];
}

async function generatePassword() {
  const values = new Uint32Array(PASSWORD_LENGTH);
  crypto.getRandomValues(values);
  let password = '';
  for (const value of values) {
    password += PASSWORD_ALPHABET[value % PASSWORD_ALPHABET.length] ?? '';
  }
  return password;
}

async function computePublicKey(privateKey: string) {
  const { default: sodium } = await import('libsodium-wrappers');
  await sodium.ready;
  return sodium.to_base64(sodium.crypto_scalarmult_base(sodium.from_base64(privateKey)));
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

async function readyWorker() {
  const registration = await navigator.serviceWorker.ready;
  if (!registration.active) throw new Error('Encryption worker is not active');
  return registration.active;
}

function postTo(worker: ServiceWorker, message: WorkerCommand, transfer?: Transferable[]) {
  if (transfer) {
    worker.postMessage(message, transfer);
    return;
  }
  worker.postMessage(message);
}

async function postToWorker(message: WorkerCommand, transfer?: Transferable[]) {
  postTo(await readyWorker(), message, transfer);
}

function IconTooltip({
  label,
  className,
  pressed,
  onClick,
  children,
}: {
  label: string;
  className?: string;
  pressed?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Tooltip>
      <TooltipTrigger
        aria-label={label}
        aria-pressed={pressed}
        render={<InputGroupButton size="icon-xs" className={className} />}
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

function NoticeToast({ notice, onClose }: { notice: Notice; onClose: () => void }) {
  return (
    <div className="fixed bottom-4 left-4 z-50 w-72">
      <Alert>
        <AlertDescription>{notice.message}</AlertDescription>
        <AlertAction>
          <Button
            type="button"
            variant="ghost"
            size="icon-xs"
            aria-label={copy.close}
            onClick={onClose}
          >
            <XIcon />
          </Button>
        </AlertAction>
      </Alert>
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
    <ol className="flex flex-col" aria-label="Encrypt files">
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

function FilesStep({
  files,
  totalBytes,
  onAdd,
  onRemove,
  onReset,
  onNext,
}: {
  files: File[];
  totalBytes: number;
  onAdd: (list: FileList | null) => void;
  onRemove: (index: number) => void;
  onReset: () => void;
  onNext: () => void;
}) {
  const hasFiles = files.length > 0;
  return (
    <div id="encFileWrapper" className="flex flex-col gap-3 p-1">
      <div
        id="encFileArea"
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
          id="enc-file"
          type="file"
          multiple
          onChange={(event) => {
            onAdd(event.currentTarget.files);
            event.currentTarget.value = '';
          }}
        />
        <div className="flex flex-wrap items-center gap-2">
          <label
            htmlFor="enc-file"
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
              {files.length > 1 ? `, ${formatBytes(totalBytes)}` : ''}
            </p>
          ) : null}
        </div>
      </div>

      <Button
        type="button"
        className="nextBtnHs submitFile w-full"
        disabled={!hasFiles}
        onClick={onNext}
      >
        {copy.next}
      </Button>
      <p className="text-sm text-muted-foreground">{copy.offline}</p>
    </div>
  );
}

function PasswordField({
  password,
  revealed,
  invalid,
  onChange,
  onToggle,
  onGenerate,
}: {
  password: string;
  revealed: boolean;
  invalid: boolean;
  onChange: (value: string) => void;
  onToggle: () => void;
  onGenerate: () => void;
}) {
  const strength = password ? passwordStrength(password) : null;
  return (
    <Field data-invalid={invalid || undefined}>
      <FieldLabel htmlFor="encPasswordInput">{copy.required}</FieldLabel>
      <InputGroup>
        <InputGroupInput
          id="encPasswordInput"
          required
          type={revealed ? 'text' : 'password'}
          placeholder={copy.password}
          value={password}
          aria-invalid={invalid}
          autoComplete="off"
          onChange={(event) => onChange(event.currentTarget.value)}
        />
        <InputGroupAddon align="inline-end">
          {password ? (
            <IconTooltip
              label={revealed ? copy.hidePassword : copy.showPassword}
              pressed={revealed}
              onClick={onToggle}
            >
              {revealed ? <EyeOffIcon aria-hidden="true" /> : <EyeIcon aria-hidden="true" />}
            </IconTooltip>
          ) : null}
          <IconTooltip
            label={copy.generatePassword}
            className="generatePasswordBtn"
            onClick={onGenerate}
          >
            <RefreshCwIcon aria-hidden="true" />
          </IconTooltip>
        </InputGroupAddon>
      </InputGroup>
      <FieldDescription>
        {strength ? (
          <Tooltip>
            <TooltipTrigger render={<span className="cursor-default" />}>
              {`${copy.passwordStrength}: `}
              <strong>{strength[0]}</strong>
            </TooltipTrigger>
            <TooltipContent side="right">
              {copy.crackTime} {strength[1]}
            </TooltipContent>
          </Tooltip>
        ) : (
          copy.chooseStrongPassword
        )}
      </FieldDescription>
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
  return (
    <Field data-invalid={invalid || undefined}>
      <FieldLabel htmlFor={id}>{invalid ? copy.error : label}</FieldLabel>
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
          {onToggle && toggleLabel && value ? (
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
      {invalid ? <FieldDescription>{error}</FieldDescription> : null}
    </Field>
  );
}

function useEncryptionFlow() {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const tab = searchParams.get('tab');
  const publicKeyParam = searchParams.get('publicKey');

  // Chunk offset, keys, and the file in flight are read from the worker callback between renders.
  const sessionRef = useRef(createSession());
  const dragDepthRef = useRef(0);
  const nextFileTimerRef = useRef<number | null>(null);
  const noticeIdRef = useRef(0);

  const [activeStep, setActiveStep] = useState(0);
  const [files, setFiles] = useState<File[]>([]);
  const [password, setPassword] = useState('');
  const [publicKey, setPublicKey] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [method, setMethod] = useState<EncryptionMethod>('secretKey');
  const [wrongPublicKey, setWrongPublicKey] = useState(false);
  const [wrongPrivateKey, setWrongPrivateKey] = useState(false);
  const [keysError, setKeysError] = useState<string | null>(null);
  const [shortPassword, setShortPassword] = useState(false);
  const [isDownloading, setIsDownloading] = useState(false);
  const [currentFile, setCurrentFile] = useState(0);
  const [fileTotal, setFileTotal] = useState(0);
  const [shareableLink, setShareableLink] = useState<string | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [keyLoaded, setKeyLoaded] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  function commitFiles(next: File[]) {
    sessionRef.current.files = next;
    setFiles(next);
  }

  function clearNextFileTimer() {
    if (nextFileTimerRef.current === null) return;
    window.clearTimeout(nextFileTimerRef.current);
    nextFileTimerRef.current = null;
  }

  function notify(message: string) {
    noticeIdRef.current += 1;
    setNotice({ id: noticeIdRef.current, message });
  }

  function prepareFile() {
    const session = sessionRef.current;
    const current = session.files[session.currFile];
    if (!current) return;
    void postToWorker({
      cmd: 'prepareFileNameEnc',
      fileName: encodeURIComponent(`${current.name}.enc`),
    });
  }

  function kickOffEncryption() {
    const session = sessionRef.current;
    if (session.currFile > session.numberOfFiles - 1) return;
    const current = session.files[session.currFile];
    if (!current) return;

    session.file = current;
    window.open('file', '_self');
    setIsDownloading(true);

    if (session.method === 'publicKey') {
      void postToWorker({
        cmd: 'requestEncKeyPair',
        privateKey: session.privateKey,
        publicKey: session.publicKey,
        mode: 'derive',
      });
    }

    if (session.method === 'secretKey') {
      void postToWorker({
        cmd: 'requestEncryption',
        password: session.password,
      });
    }
  }

  async function startEncryption(nextMethod: EncryptionMethod) {
    const worker = await readyWorker();
    const current = sessionRef.current.file;
    if (!current) return;

    const chunk = await current.slice(0, CHUNK_SIZE).arrayBuffer();
    sessionRef.current.index = CHUNK_SIZE;
    const last = CHUNK_SIZE >= current.size;
    if (nextMethod === 'secretKey') {
      postTo(worker, { cmd: 'encryptFirstChunk', chunk, last }, [chunk]);
    }
    if (nextMethod === 'publicKey') {
      postTo(worker, { cmd: 'asymmetricEncryptFirstChunk', chunk, last }, [chunk]);
    }
  }

  async function continueEncryption(source: ServiceWorker) {
    await navigator.serviceWorker.ready;
    const session = sessionRef.current;
    const current = session.file;
    if (!current) return;

    const start = session.index ?? 0;
    const chunk = await current.slice(start, start + CHUNK_SIZE).arrayBuffer();
    const index = start + CHUNK_SIZE;
    session.index = index;
    postTo(source, { cmd: 'encryptRestOfChunks', chunk, last: index >= current.size }, [chunk]);
  }

  function finishCurrentFile() {
    const session = sessionRef.current;
    if (session.numberOfFiles > 1) {
      session.currFile += 1;
      setCurrentFile(session.currFile);
      session.file = null;
      session.index = null;
      if (session.currFile <= session.numberOfFiles - 1) {
        clearNextFileTimer();
        nextFileTimerRef.current = window.setTimeout(() => {
          nextFileTimerRef.current = null;
          prepareFile();
        }, NEXT_FILE_DELAY_MS);
        return;
      }
    }

    setIsDownloading(false);
    setActiveStep((step) => step + 1);
  }

  const onWorkerMessage = useEffectEvent((event: MessageEvent) => {
    switch (replyOf(event)) {
      case 'goodKeyPair':
        setActiveStep(2);
        break;
      case 'wrongPrivateKey':
        setWrongPrivateKey(true);
        break;
      case 'wrongPublicKey':
        setWrongPublicKey(true);
        break;
      case 'wrongKeyPair':
        setKeysError(copy.invalidKeyPair);
        break;
      case 'wrongKeyInput':
        setKeysError(copy.invalidKeys);
        break;
      case 'keysGenerated':
        void startEncryption('secretKey');
        break;
      case 'keyPairReady':
        void startEncryption('publicKey');
        break;
      case 'filePreparedEnc':
        kickOffEncryption();
        break;
      case 'continueEncryption':
        if (event.source instanceof ServiceWorker) void continueEncryption(event.source);
        break;
      case 'encryptionFinished':
        finishCurrentFile();
        break;
      default:
        break;
    }
  });

  useEffect(() => {
    const ping = window.setInterval(() => {
      void postToWorker({ cmd: 'pingSW' });
    }, WORKER_PING_MS);

    const onMessage = (event: Event) => {
      onWorkerMessage(event as MessageEvent);
    };
    navigator.serviceWorker.addEventListener('message', onMessage);

    return () => {
      window.clearInterval(ping);
      clearNextFileTimer();
      navigator.serviceWorker.removeEventListener('message', onMessage);
    };
  }, []);

  useEffect(() => {
    if (!notice) return;
    const timeoutId = window.setTimeout(() => setNotice(null), NOTICE_MS);
    return () => window.clearTimeout(timeoutId);
  }, [notice]);

  useEffect(() => {
    if (tab !== 'encryption' || !publicKeyParam) return;
    sessionRef.current.publicKey = publicKeyParam;
    sessionRef.current.method = 'publicKey';
    setPublicKey(publicKeyParam);
    setMethod('publicKey');
    setKeyLoaded(true);
  }, [publicKeyParam, tab]);

  function addFiles(list: FileList | null) {
    if (!list || list.length === 0) return;
    commitFiles(mergeFiles(sessionRef.current.files, list));
  }

  function onDragEnter(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return;
    event.preventDefault();
    if (activeStep !== 0) return;
    dragDepthRef.current += 1;
    setDragActive(true);
  }

  function onDragOver(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return;
    event.preventDefault();
  }

  function onDragLeave() {
    if (dragDepthRef.current === 0) return;
    dragDepthRef.current -= 1;
    if (dragDepthRef.current === 0) setDragActive(false);
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    if (!isFileDrag(event)) return;
    event.preventDefault();
    dragDepthRef.current = 0;
    setDragActive(false);
    if (activeStep !== 0) return;
    addFiles(event.dataTransfer.files);
  }

  async function loadKey(file: File | undefined, kind: 'public' | 'private') {
    if (!file || file.size > KEY_FILE_LIMIT) return;
    if (kind === 'public') setWrongPublicKey(false);
    else setWrongPrivateKey(false);

    const text = await file.text();
    if (kind === 'public') {
      sessionRef.current.publicKey = text;
      setPublicKey(text);
      return;
    }
    sessionRef.current.privateKey = text;
    setPrivateKey(text);
  }

  function clearEntryErrors() {
    setWrongPublicKey(false);
    setWrongPrivateKey(false);
    setKeysError(null);
    setShortPassword(false);
  }

  const totalBytes = files.reduce((total, file) => total + file.size, 0);
  const canSubmit =
    method === 'secretKey' ? password.length > 0 : publicKey.length > 0 && privateKey.length > 0;
  const downloadBlocked =
    isDownloading || (!password && !publicKey && !privateKey) || files.length === 0;

  return {
    activeStep,
    files,
    totalBytes,
    password,
    publicKey,
    privateKey,
    showPassword,
    showPrivateKey,
    method,
    wrongPublicKey,
    wrongPrivateKey,
    keysError,
    shortPassword,
    isDownloading,
    currentFile,
    fileTotal,
    shareableLink,
    notice,
    keyLoaded,
    dragActive,
    canSubmit,
    downloadBlocked,
    onDragEnter,
    onDragOver,
    onDragLeave,
    onDrop,
    addFiles,
    removeFile: (index: number) => {
      commitFiles(sessionRef.current.files.filter((_, fileIndex) => fileIndex !== index));
    },
    resetFiles: () => commitFiles([]),
    goNext: () => setActiveStep((step) => step + 1),
    goBack: () => {
      setActiveStep((step) => step - 1);
      clearEntryErrors();
    },
    changeMethod: (next: EncryptionMethod) => {
      sessionRef.current.method = next;
      setMethod(next);
    },
    changePassword: (value: string) => {
      sessionRef.current.password = value;
      setPassword(value);
    },
    togglePassword: () => setShowPassword((current) => !current),
    generatePassword: async () => {
      const generated = await generatePassword();
      sessionRef.current.password = generated;
      setPassword(generated);
      setShortPassword(false);
    },
    changePublicKey: (value: string) => {
      sessionRef.current.publicKey = value;
      setPublicKey(value);
      setWrongPublicKey(false);
    },
    changePrivateKey: (value: string) => {
      sessionRef.current.privateKey = value;
      setPrivateKey(value);
      setWrongPrivateKey(false);
    },
    togglePrivateKey: () => setShowPrivateKey((current) => !current),
    loadPublicKey: (file: File | undefined) => loadKey(file, 'public'),
    loadPrivateKey: (file: File | undefined) => loadKey(file, 'private'),
    submitMethod: () => {
      const session = sessionRef.current;
      if (session.method === 'secretKey') {
        if (session.password.length >= MIN_PASSWORD_LENGTH) {
          setActiveStep(2);
          return;
        }
        setShortPassword(true);
        return;
      }

      void postToWorker({
        cmd: 'requestEncKeyPair',
        privateKey: session.privateKey,
        publicKey: session.publicKey,
        mode: 'test',
      });
    },
    download: () => {
      const total = sessionRef.current.files.length;
      sessionRef.current.numberOfFiles = total;
      setFileTotal(total);
      prepareFile();
    },
    createLink: async () => {
      const secret = sessionRef.current.privateKey;
      if (!secret) return;
      const derived = await computePublicKey(secret);
      setShareableLink(`${window.location.origin}/?tab=decryption&publicKey=${derived}`);
    },
    copyPassword: () => {
      void navigator.clipboard.writeText(sessionRef.current.password);
      notify(copy.passwordCopied);
    },
    copyLink: () => {
      const link = shareableLink;
      if (!link) return;
      void navigator.clipboard.writeText(link);
      notify(copy.linkCopied);
    },
    dismissNotice: () => setNotice(null),
    dismissKeyLoaded: () => setKeyLoaded(false),
    reset: () => {
      clearNextFileTimer();
      sessionRef.current = createSession();
      setActiveStep(0);
      setFiles([]);
      setPassword('');
      setPublicKey('');
      setPrivateKey('');
      setWrongPublicKey(false);
      setWrongPrivateKey(false);
      setKeysError(null);
      setShortPassword(false);
      setIsDownloading(false);
      setCurrentFile(0);
      setFileTotal(0);
      setShareableLink(null);
      setNotice(null);
      setKeyLoaded(false);
      setDragActive(false);
      dragDepthRef.current = 0;
      router.replace(pathname);
    },
  };
}

function EncryptionFlow() {
  const flow = useEncryptionFlow();
  const steps: readonly Step[] = [
    { id: 'files', title: copy.chooseFiles },
    {
      id: 'secret',
      title: flow.method === 'secretKey' ? copy.enterPassword : copy.enterKeys,
    },
    { id: 'download', title: copy.downloadFiles },
  ];

  let stepContent: ReactNode = null;
  if (flow.activeStep === 0) {
    stepContent = (
      <FilesStep
        files={flow.files}
        totalBytes={flow.totalBytes}
        onAdd={flow.addFiles}
        onRemove={flow.removeFile}
        onReset={flow.resetFiles}
        onNext={flow.goNext}
      />
    );
  } else if (flow.activeStep === 1) {
    stepContent = (
      <div className="flex flex-col gap-4">
        <fieldset className="flex flex-wrap justify-end gap-4 border-0 p-0">
          <legend className="sr-only">{copy.encryptionOptions}</legend>
          <label className="flex items-center gap-2 text-sm">
            <input
              className="size-4 accent-foreground"
              type="radio"
              name="encryption-method"
              value="secretKey"
              checked={flow.method === 'secretKey'}
              onChange={() => flow.changeMethod('secretKey')}
            />
            {copy.password}
          </label>
          <label className="publicKeyInput flex items-center gap-2 text-sm">
            <input
              className="size-4 accent-foreground"
              type="radio"
              name="encryption-method"
              value="publicKey"
              checked={flow.method === 'publicKey'}
              onChange={() => flow.changeMethod('publicKey')}
            />
            {copy.publicKey}
          </label>
        </fieldset>

        {flow.method === 'secretKey' ? (
          <PasswordField
            password={flow.password}
            revealed={flow.showPassword}
            invalid={flow.shortPassword}
            onChange={flow.changePassword}
            onToggle={flow.togglePassword}
            onGenerate={() => void flow.generatePassword()}
          />
        ) : (
          <div className="flex flex-col gap-4">
            <KeyField
              id="public-key-input"
              fileId="public-key-file"
              accept=".public"
              label={copy.recipientPublicKey}
              placeholder={copy.enterRecipientPublicKey}
              value={flow.publicKey}
              invalid={flow.wrongPublicKey}
              error={copy.wrongPublicKey}
              fileLabel={copy.loadPublicKey}
              onChange={flow.changePublicKey}
              onFile={(file) => void flow.loadPublicKey(file)}
            />
            <KeyField
              id="private-key-input"
              fileId="private-key-file"
              accept=".private"
              label={copy.yourPrivateKey}
              placeholder={copy.enterPrivateKey}
              value={flow.privateKey}
              invalid={flow.wrongPrivateKey}
              error={copy.wrongPrivateKey}
              revealed={flow.showPrivateKey}
              toggleLabel={{ show: copy.showPrivateKey, hide: copy.hidePrivateKey }}
              fileLabel={copy.loadPrivateKey}
              onChange={flow.changePrivateKey}
              onToggle={flow.togglePrivateKey}
              onFile={(file) => void flow.loadPrivateKey(file)}
            />
            <KeyPairGeneration />
          </div>
        )}

        <div className="flex gap-2">
          <Button type="button" variant="outline" onClick={flow.goBack}>
            {copy.back}
          </Button>
          <Button
            type="button"
            className="nextBtnHs submitKeys flex-1"
            disabled={!flow.canSubmit}
            onClick={flow.submitMethod}
          >
            {copy.next}
          </Button>
        </div>

        {flow.method === 'publicKey' && flow.keysError ? (
          <Alert variant="destructive">
            <AlertDescription>{flow.keysError}</AlertDescription>
          </Alert>
        ) : null}
        {flow.method === 'secretKey' && flow.shortPassword ? (
          <Alert variant="destructive">
            <AlertDescription>{copy.shortPassword}</AlertDescription>
          </Alert>
        ) : null}
      </div>
    );
  } else if (flow.activeStep === 2) {
    const readyName = flow.files.length > 1 ? flow.files.length : flow.files[0]?.name;
    stepContent = (
      <div className="flex flex-col gap-4">
        {flow.files.length > 0 && readyName ? (
          <Alert>
            <LockIcon />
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
            className="downloadFile nextBtnHs flex-1"
            disabled={flow.downloadBlocked}
            onClick={flow.download}
          >
            {flow.isDownloading ? (
              <LoaderCircleIcon className="animate-spin" aria-hidden="true" />
            ) : (
              <DownloadIcon aria-hidden="true" />
            )}
            {flow.isDownloading
              ? `${flow.currentFile + 1}/${flow.fileTotal} ${copy.downloadingFile}`
              : copy.downloadEncrypted}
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
      {flow.notice ? <NoticeToast notice={flow.notice} onClose={flow.dismissNotice} /> : null}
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

      {flow.activeStep === 3 ? (
        <div className="flex flex-col gap-4">
          <Alert>
            <AlertTitle>{copy.success}</AlertTitle>
            <AlertDescription>
              {copy.downloaded}
              {flow.method === 'publicKey' ? (
                <ul className="mt-3 list-disc pl-5">
                  <li>{copy.afterEncryptOne}</li>
                  <li>{copy.afterEncryptTwo}</li>
                </ul>
              ) : null}
            </AlertDescription>
          </Alert>
          <div className="grid gap-2 sm:grid-cols-2">
            {flow.method === 'secretKey' ? (
              <Button
                type="button"
                variant="outline"
                className="copyPassword w-full"
                onClick={flow.copyPassword}
              >
                <CopyIcon aria-hidden="true" />
                {copy.copyPassword}
              </Button>
            ) : null}
            {flow.method === 'publicKey' ? (
              <Tooltip>
                <TooltipTrigger
                  render={<Button type="button" variant="outline" className="w-full" />}
                  onClick={() => void flow.createLink()}
                >
                  <LinkIcon aria-hidden="true" />
                  {copy.createLink}
                </TooltipTrigger>
                <TooltipContent side="bottom">{copy.createLinkHint}</TooltipContent>
              </Tooltip>
            ) : null}
            <Button type="button" variant="outline" className="w-full" onClick={flow.reset}>
              <RotateCcwIcon aria-hidden="true" />
              {copy.encryptMore}
            </Button>
          </div>
          {flow.method === 'publicKey' && flow.shareableLink ? (
            <Field>
              <InputGroup>
                <InputGroupInput readOnly value={flow.shareableLink} />
                <InputGroupAddon align="inline-end">
                  <IconTooltip label={copy.copyLink} onClick={flow.copyLink}>
                    <CopyIcon aria-hidden="true" />
                  </IconTooltip>
                </InputGroupAddon>
              </InputGroup>
              <FieldDescription>{copy.shareNote}</FieldDescription>
            </Field>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export default function EncryptionTab() {
  return (
    <Suspense fallback={null}>
      <EncryptionFlow />
    </Suspense>
  );
}
