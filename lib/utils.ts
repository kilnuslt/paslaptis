import {
  ENCRYPTED_FILE_EXTENSION,
  FILE_DS_BYTES,
  FILE_EXTENSION_BYTES,
  FILE_FORMAT_VERSION_BYTES,
  FILE_PREFIX_BYTES,
  MAX_KEY_FILE_BYTES,
  MAX_SIGNING_KEY_FILE_BYTES,
  SIGNATURE_BYTES,
} from './constants';

import type { TestDecryptionStatus } from '@/types/sw-client.types';
import type { FileKind } from '@/types/sw.types';

export { cn } from 'cn';

const filenameEncoder = new TextEncoder();
const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true });
const FILE_EXTENSION_START = SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES + FILE_DS_BYTES;

export function isControlChar(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

export function sanitizeFilename(raw: unknown): string {
  if (typeof raw !== 'string' || !raw) return 'download';

  let withoutControls = '';
  for (const ch of raw) {
    if (!isControlChar(ch.charCodeAt(0))) withoutControls += ch;
  }

  const base =
    withoutControls
      .split(/[/\\]+/)
      .filter(Boolean)
      .at(-1)
      ?.trim() ?? '';
  if (!base || base === '.' || base === '..') return 'download';
  return base;
}

export function isValidExtension(ext: string): boolean {
  if (!ext || filenameEncoder.encode(ext).byteLength > FILE_EXTENSION_BYTES) return false;
  for (const ch of ext) {
    const code = ch.charCodeAt(0);
    if (isControlChar(code) || ch === '.' || ch === '/' || ch === '\\' || /\s/.test(ch)) {
      return false;
    }
  }
  return true;
}

export function splitFilename(raw: unknown): { stem: string; extension: string } {
  const safeName = sanitizeFilename(raw);
  const dotIndex = safeName.lastIndexOf('.');
  if (dotIndex > 0 && dotIndex < safeName.length - 1) {
    const candidateStem = safeName.slice(0, dotIndex);
    const candidateExt = safeName.slice(dotIndex + 1);
    if (
      candidateStem !== '.' &&
      candidateStem !== '..' &&
      candidateStem.trim().length > 0 &&
      isValidExtension(candidateExt)
    ) {
      return { stem: candidateStem, extension: candidateExt };
    }
  }
  return { stem: safeName, extension: '' };
}

export function toEncryptedFilename(raw: unknown): string {
  const { stem } = splitFilename(raw);
  return `${stem}${ENCRYPTED_FILE_EXTENSION}`;
}

export function extractExtensionFromPrefix(prefix: Uint8Array): string {
  if (prefix.byteLength < FILE_PREFIX_BYTES) return '';
  const slot = prefix.subarray(FILE_EXTENSION_START, FILE_PREFIX_BYTES);
  const nullIndex = slot.indexOf(0);
  if (nullIndex !== -1) {
    for (let i = nullIndex + 1; i < slot.byteLength; i++) {
      if (slot[i] !== 0) return '';
    }
  }
  const raw = nullIndex === -1 ? slot : slot.subarray(0, nullIndex);
  if (raw.byteLength === 0) return '';

  try {
    const decoded = strictUtf8Decoder.decode(raw);
    return isValidExtension(decoded) ? decoded : '';
  } catch {
    return '';
  }
}

export function toDecryptedFilename(raw: unknown, extension = ''): string {
  const safeName = sanitizeFilename(raw);
  const stripped = safeName.toLowerCase().endsWith(ENCRYPTED_FILE_EXTENSION)
    ? safeName.slice(0, -ENCRYPTED_FILE_EXTENSION.length)
    : safeName;
  const stem =
    !stripped || !stripped.trim() || stripped === '.' || stripped === '..' ? 'download' : stripped;
  return extension ? `${stem}.${extension}` : stem;
}

export function after(ms: number, work: () => void | Promise<void>): Promise<void> {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      Promise.resolve().then(work).then(resolve, reject);
    }, ms);
  });
}

export function toBytes(data: ArrayBuffer | Uint8Array): Uint8Array {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return new Uint8Array(data);
}

// PEM (RFC 7468) utisl

export const PEM_MIME_TYPE = 'application/x-pem-file';
export const PEM_LINE_LENGTH = 64;

export const PEM_LABELS = {
  public: 'PUBLIC KEY',
  private: 'PRIVATE KEY',
  signingPublic: 'PASLAPTIS SIGNING PUBLIC KEY',
  signingPrivate: 'PASLAPTIS SIGNING PRIVATE KEY',
} as const;

export type PemKeyType = keyof typeof PEM_LABELS;
export type PemLabel = (typeof PEM_LABELS)[PemKeyType];

export interface ParsedPemKey {
  type: PemKeyType;
  label: PemLabel;
  key: string;
}

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const PEM_BOUNDARY_HINT = /-----(?:BEGIN|END)\s/;
const PEM_BLOCK_PATTERN =
  /^\uFEFF?\s*-----BEGIN (PUBLIC KEY|PRIVATE KEY|PASLAPTIS SIGNING PUBLIC KEY|PASLAPTIS SIGNING PRIVATE KEY)-----([\s\S]*?)-----END (PUBLIC KEY|PRIVATE KEY|PASLAPTIS SIGNING PUBLIC KEY|PASLAPTIS SIGNING PRIVATE KEY)-----\s*$/;

const LABEL_TO_TYPE: Record<PemLabel, PemKeyType> = {
  'PUBLIC KEY': 'public',
  'PRIVATE KEY': 'private',
  'PASLAPTIS SIGNING PUBLIC KEY': 'signingPublic',
  'PASLAPTIS SIGNING PRIVATE KEY': 'signingPrivate',
};

function normalizeBase64(raw: string): string | undefined {
  const cleaned = raw.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 4 !== 0 || !BASE64_PATTERN.test(cleaned)) {
    return undefined;
  }

  let decoded: Uint8Array | undefined;
  try {
    decoded = Uint8Array.fromBase64(cleaned, { lastChunkHandling: 'strict' });
    return decoded.length > 0 ? cleaned : undefined;
  } catch {
    return undefined;
  } finally {
    decoded?.fill(0);
  }
}

export function formatKeyToPem(keyBase64: string, type: PemKeyType): string {
  const normalized = normalizeBase64(keyBase64);
  if (!normalized) {
    throw new RangeError('Key must be a valid non-empty Base64 string');
  }

  const lines: string[] = [];
  for (let offset = 0; offset < normalized.length; offset += PEM_LINE_LENGTH) {
    lines.push(normalized.slice(offset, offset + PEM_LINE_LENGTH));
  }

  const label = PEM_LABELS[type];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

export function parsePemKey(pem: string, expectedType?: PemKeyType): ParsedPemKey | undefined {
  if (typeof pem !== 'string') return undefined;

  const match = PEM_BLOCK_PATTERN.exec(pem);
  if (!match) return undefined;

  const beginLabel = match[1] as PemLabel;
  const body = match[2];
  const endLabel = match[3] as PemLabel;

  if (beginLabel !== endLabel) return undefined;

  const type = LABEL_TO_TYPE[beginLabel];
  if (expectedType && type !== expectedType) return undefined;

  const key = normalizeBase64(body);
  if (!key) return undefined;

  return {
    type,
    label: beginLabel,
    key,
  };
}

export function extractKeyBase64(input: string, expectedType: PemKeyType): string | undefined {
  if (typeof input !== 'string') return undefined;

  const trimmed = input.replace(/^\uFEFF/, '').trim();
  if (!trimmed) return undefined;

  if (PEM_BOUNDARY_HINT.test(trimmed)) {
    return parsePemKey(trimmed, expectedType)?.key;
  }

  return trimmed;
}

// ui utils

const fileKeys = new WeakMap<File, string>();
let fileKeyCounter = 0;

export function getFileKey(file: File): string {
  let key = fileKeys.get(file);
  if (!key) {
    key = `file-${++fileKeyCounter}`;
    fileKeys.set(file, key);
  }
  return key;
}

export async function readSigningSecretKeyFile(
  file: File,
): Promise<{ key: string } | { error: string }> {
  if (file.size > MAX_SIGNING_KEY_FILE_BYTES) {
    return { error: 'Key file is too large (max 10KB).' };
  }

  try {
    const content = (await file.text()).trim();
    const parsed = parsePemKey(content, 'signingPrivate');
    return { key: parsed ? parsed.key : content };
  } catch {
    return { error: 'Could not read the selected key file.' };
  }
}

export async function readSigningPublicKeyFile(
  file: File,
): Promise<{ key: string } | { error: string }> {
  if (file.size > MAX_SIGNING_KEY_FILE_BYTES) {
    return { error: 'Key file is too large (max 10KB).' };
  }

  try {
    const content = (await file.text()).trim();
    const parsed = parsePemKey(content, 'signingPublic');
    return { key: parsed ? parsed.key : content };
  } catch {
    return { error: 'Could not read the selected key file.' };
  }
}

export async function readPrivateKeyFile(file: File): Promise<{ key: string } | { error: string }> {
  if (file.size > MAX_KEY_FILE_BYTES) {
    return { error: 'Key file is too large (max 5KB).' };
  }

  try {
    const content = (await file.text()).trim();
    const parsed = parsePemKey(content, 'private');
    return { key: parsed ? parsed.key : content };
  } catch {
    return { error: 'Could not read the selected key file.' };
  }
}

export function getBusyButtonText(
  status: TestDecryptionStatus,
  fileKind: FileKind | null,
): string | null {
  if (status.phase === 'verifying') {
    if (status.totalFiles > 1) {
      return `Verifying signature ${status.fileIndex + 1}/${status.totalFiles}…`;
    }
    if (status.percent !== null) {
      return `Verifying signature (${status.percent}%)…`;
    }
    return 'Verifying signature…';
  }

  if (status.phase === 'testing') {
    const target = fileKind === 'asymmetric' ? 'key' : 'password';
    if (status.totalFiles > 1) {
      return `Testing ${target} ${status.fileIndex + 1}/${status.totalFiles}…`;
    }
    return `Testing ${target}…`;
  }

  return null;
}

export function startFileDownload(data: any, filename: string, mime?: string) {
  const blob = new Blob([data], { type: mime || 'application/octet-stream' });

  const blobURL =
    window.URL && window.URL.createObjectURL
      ? window.URL.createObjectURL(blob)
      : window.webkitURL.createObjectURL(blob);
  const tempLink = document.createElement('a');
  tempLink.style.display = 'none';
  tempLink.href = blobURL;
  tempLink.setAttribute('download', filename);

  if (typeof tempLink.download === 'undefined') {
    tempLink.setAttribute('target', '_blank');
  }

  document.body.appendChild(tempLink);
  tempLink.click();

  setTimeout(function () {
    document.body.removeChild(tempLink);
    window.URL.revokeObjectURL(blobURL);
  }, 200);
}

export async function waitUntilWorkerReady() {
  await navigator.serviceWorker.ready;
}
