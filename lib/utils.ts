import { ENCRYPTED_FILE_EXTENSION, FILE_EXTENSION_BYTES } from './constants';

export { cn } from 'cn';

const filenameEncoder = new TextEncoder();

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
