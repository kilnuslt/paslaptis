import '../dom-setup';
import { act, fireEvent, within } from '@testing-library/react';
import { MotionGlobalConfig } from 'motion/react';
import {
  ASYMMETRIC_FILE_HEADER_BYTES,
  DIGITAL_SIGNATURE_BYTES,
  FILE_DS_BYTES,
  FILE_EXTENSION_BYTES,
  FILE_FORMAT_VERSION,
  FILE_FORMAT_VERSION_BYTES,
  FILE_PREFIX_BYTES,
  SIGNATURE_BYTES,
  SIGNATURES,
  STREAM_ABYTES,
  SYMMETRIC_FILE_HEADER_BYTES,
} from '@/lib/constants';
import {
  useDecryptionFileStore,
  useDecryptionStore,
  useEncryptionStore,
  useFileStore,
} from '@/lib/store';

import type { FileKind, SwCommand, SwReply } from '@/types/sw.types';

const encoder = new TextEncoder();

// Skip motion/react WAAPI animations in happy-dom so AnimatePresence exits settle immediately.
MotionGlobalConfig.skipAnimations = true;

// happy-dom rejects animation.finished on cancel(); motion-dom cancels WAAPI animations on unmount without catching.
const animateDescriptor = Object.getOwnPropertyDescriptor(
  globalThis.Element?.prototype ?? {},
  'animate',
);
if (typeof animateDescriptor?.value === 'function') {
  const nativeAnimate = animateDescriptor.value as Element['animate'];
  globalThis.Element.prototype.animate = function patchedAnimate(
    this: Element,
    ...args: Parameters<Element['animate']>
  ) {
    const animation = Reflect.apply(nativeAnimate, this, args);
    animation.finished?.catch(() => {});
    return animation;
  };
}

export const screen = new Proxy({} as ReturnType<typeof within>, {
  get(_target, prop, receiver) {
    const queries = within(document.body);
    const value = Reflect.get(queries, prop, receiver);
    return typeof value === 'function' ? value.bind(queries) : value;
  },
});

export interface PostedWorkerMessage {
  worker: FakeServiceWorker;
  command: SwCommand;
  transfer?: Transferable[];
}

export class FakeServiceWorker {
  readonly scriptURL: string;
  readonly state = 'activated';
  private readonly onPost: (msg: PostedWorkerMessage) => void;

  constructor(onPost: (msg: PostedWorkerMessage) => void, scriptURL = 'http://localhost/sw.js') {
    this.onPost = onPost;
    this.scriptURL = scriptURL;
  }

  postMessage(message: unknown, transfer?: Transferable[]): void {
    this.onPost({
      worker: this,
      command: message as SwCommand,
      transfer,
    });
  }
}

export interface MockServiceWorkerOptions {
  active?: boolean;
  controller?: boolean;
  readyError?: Error;
}

export interface MockServiceWorkerHarness {
  activeWorker: FakeServiceWorker;
  controllerWorker: FakeServiceWorker | null;
  posted: PostedWorkerMessage[];
  setController: (worker: FakeServiceWorker | null, emitEvent?: boolean) => void;
  setActive: (worker: FakeServiceWorker | null) => void;
  dispatchReply: (
    reply: SwReply,
    options?: { source?: ServiceWorker | null; omitSource?: boolean },
  ) => void;
  dispatchRawMessage: (data: unknown, source?: unknown) => void;
  waitForPostedCount: (count: number, timeoutMs?: number) => Promise<PostedWorkerMessage[]>;
  waitForCommand: <K extends SwCommand['cmd']>(
    cmd: K,
    fromIndex?: number,
    timeoutMs?: number,
  ) => Promise<PostedWorkerMessage & { command: Extract<SwCommand, { cmd: K }> }>;
  listenerCount: (type: string) => number;
  clearPosted: () => void;
  restore: () => void;
}

export function installMockServiceWorker(
  options: MockServiceWorkerOptions = {},
): MockServiceWorkerHarness {
  const { active = true, controller = true, readyError } = options;

  const savedServiceWorkerGlobal = Object.getOwnPropertyDescriptor(globalThis, 'ServiceWorker');
  const savedNavigatorSw = Object.getOwnPropertyDescriptor(navigator, 'serviceWorker');
  const savedNavigatorProtoSw = Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(navigator),
    'serviceWorker',
  );

  Object.defineProperty(globalThis, 'ServiceWorker', {
    configurable: true,
    writable: true,
    value: FakeServiceWorker,
  });

  const posted: PostedWorkerMessage[] = [];
  const waiters: Array<() => void> = [];

  const recordPost = (entry: PostedWorkerMessage) => {
    posted.push(entry);
    for (const notify of waiters.splice(0, waiters.length)) {
      notify();
    }
  };

  const activeWorker = new FakeServiceWorker(recordPost);
  let currentActive: FakeServiceWorker | null = active ? activeWorker : null;
  let currentController: FakeServiceWorker | null = controller ? activeWorker : null;

  const listeners = new Map<string, Set<EventListenerOrEventListenerObject>>();

  const emitListener = (type: string, event: Event) => {
    const set = listeners.get(type);
    if (!set) return;
    for (const listener of Array.from(set)) {
      if (typeof listener === 'function') {
        listener(event);
      } else {
        listener.handleEvent(event);
      }
    }
  };

  const container = {
    get controller() {
      return currentController;
    },
    get ready() {
      if (readyError) {
        return Promise.reject(readyError);
      }
      return Promise.resolve({
        get active() {
          return currentActive;
        },
      });
    },
    addEventListener(
      type: string,
      listener: EventListenerOrEventListenerObject,
      addOptions?: boolean | AddEventListenerOptions,
    ) {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      if (typeof addOptions === 'object' && addOptions?.once) {
        const wrapped: EventListener = (event) => {
          set?.delete(wrapped);
          if (typeof listener === 'function') {
            listener(event);
          } else {
            listener.handleEvent(event);
          }
        };
        set.add(wrapped);
        return;
      }
      set.add(listener);
    },
    removeEventListener(type: string, listener: EventListenerOrEventListenerObject) {
      listeners.get(type)?.delete(listener);
    },
    dispatchEvent(event: Event) {
      emitListener(event.type, event);
      return true;
    },
  };

  Object.defineProperty(navigator, 'serviceWorker', {
    configurable: true,
    writable: true,
    value: container,
  });

  function waitForCondition(predicate: () => boolean, timeoutMs: number, label: string) {
    if (predicate()) return Promise.resolve();
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = waiters.indexOf(check);
        if (idx >= 0) waiters.splice(idx, 1);
        reject(new Error(`Timed out after ${timeoutMs}ms waiting for ${label}`));
      }, timeoutMs);

      const check = () => {
        if (predicate()) {
          clearTimeout(timer);
          resolve();
        } else {
          waiters.push(check);
        }
      };
      waiters.push(check);
    });
  }

  return {
    activeWorker,
    get controllerWorker() {
      return currentController;
    },
    posted,
    setController(worker, emitEvent = true) {
      currentController = worker;
      if (emitEvent) {
        emitListener('controllerchange', new Event('controllerchange'));
      }
    },
    setActive(worker) {
      currentActive = worker;
    },
    dispatchReply(reply, replyOptions = {}) {
      const source = replyOptions.omitSource
        ? null
        : replyOptions.source !== undefined
          ? replyOptions.source
          : (currentController as unknown as ServiceWorker | null);
      const event = new Event('message') as MessageEvent;
      Object.defineProperty(event, 'data', { value: { reply } });
      Object.defineProperty(event, 'source', { value: source });
      act(() => {
        emitListener('message', event);
      });
    },
    dispatchRawMessage(data, source = currentController) {
      const event = new Event('message') as MessageEvent;
      Object.defineProperty(event, 'data', { value: data });
      Object.defineProperty(event, 'source', { value: source });
      act(() => {
        emitListener('message', event);
      });
    },
    async waitForPostedCount(count, timeoutMs = 2000) {
      await act(async () => {
        await waitForCondition(
          () => posted.length >= count,
          timeoutMs,
          `${count} posted SW messages`,
        );
      });
      return posted;
    },
    async waitForCommand<K extends SwCommand['cmd']>(cmd: K, fromIndex = 0, timeoutMs = 2000) {
      await act(async () => {
        await waitForCondition(
          () => posted.slice(fromIndex).some((entry) => entry.command.cmd === cmd),
          timeoutMs,
          `SW command ${cmd}`,
        );
      });
      const match = posted.slice(fromIndex).find((entry) => entry.command.cmd === cmd);
      return match as PostedWorkerMessage & { command: Extract<SwCommand, { cmd: K }> };
    },
    listenerCount(type: string) {
      return listeners.get(type)?.size ?? 0;
    },
    clearPosted() {
      posted.length = 0;
    },
    restore() {
      if (savedNavigatorSw) {
        Object.defineProperty(navigator, 'serviceWorker', savedNavigatorSw);
      } else {
        Reflect.deleteProperty(navigator, 'serviceWorker');
        if (savedNavigatorProtoSw) {
          Object.defineProperty(
            Object.getPrototypeOf(navigator),
            'serviceWorker',
            savedNavigatorProtoSw,
          );
        }
      }

      if (savedServiceWorkerGlobal) {
        Object.defineProperty(globalThis, 'ServiceWorker', savedServiceWorkerGlobal);
      } else {
        Reflect.deleteProperty(globalThis, 'ServiceWorker');
      }
    },
  };
}

export function removeServiceWorkerSupport(): () => void {
  const savedOwn = Object.getOwnPropertyDescriptor(navigator, 'serviceWorker');
  const proto = Object.getPrototypeOf(navigator) as object;
  const savedProto = Object.getOwnPropertyDescriptor(proto, 'serviceWorker');

  Reflect.deleteProperty(navigator, 'serviceWorker');
  if (savedProto) {
    Reflect.deleteProperty(proto, 'serviceWorker');
  }

  return () => {
    if (savedProto) {
      Object.defineProperty(proto, 'serviceWorker', savedProto);
    }
    if (savedOwn) {
      Object.defineProperty(navigator, 'serviceWorker', savedOwn);
    }
  };
}

export function mockWindowOpen() {
  const original = window.open;
  const calls: Array<{ url: string | URL | undefined; target: string | undefined }> = [];

  window.open = ((url?: string | URL, target?: string) => {
    calls.push({ url, target });
    return null;
  }) as typeof window.open;

  return {
    calls,
    restore() {
      window.open = original;
    },
  };
}

export function mockDownloadIframes(onDownload?: (url: string, iframe: HTMLIFrameElement) => void) {
  const srcDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'src');
  const calls: Array<{ url: string; iframe: HTMLIFrameElement }> = [];
  const srcMap = new WeakMap<HTMLIFrameElement, string>();

  Object.defineProperty(HTMLIFrameElement.prototype, 'src', {
    configurable: true,
    get(this: HTMLIFrameElement) {
      return srcMap.get(this) ?? '';
    },
    set(this: HTMLIFrameElement, value: string) {
      const url = String(value);
      srcMap.set(this, url);
      calls.push({ url, iframe: this });
      onDownload?.(url, this);
    },
  });

  return {
    calls,
    restore() {
      if (srcDesc) {
        Object.defineProperty(HTMLIFrameElement.prototype, 'src', srcDesc);
      } else {
        Reflect.deleteProperty(HTMLIFrameElement.prototype, 'src');
      }
      for (const { iframe } of calls) {
        iframe.remove();
      }
    },
  };
}

export function mockClipboard(implementation?: (text: string) => Promise<void>) {
  const savedOwn = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  const written: string[] = [];

  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    writable: true,
    value: {
      writeText: (text: string) => {
        written.push(text);
        return implementation ? implementation(text) : Promise.resolve();
      },
    },
  });

  return {
    written,
    restore() {
      if (savedOwn) {
        Object.defineProperty(navigator, 'clipboard', savedOwn);
      } else {
        Reflect.deleteProperty(navigator, 'clipboard');
      }
    },
  };
}

export interface CapturedBlobDownload {
  filename: string | null;
  href: string;
  blob: Blob;
}

export function mockBlobDownloads() {
  const createUrlDesc = Object.getOwnPropertyDescriptor(window.URL, 'createObjectURL');
  const revokeUrlDesc = Object.getOwnPropertyDescriptor(window.URL, 'revokeObjectURL');
  const clickDesc = Object.getOwnPropertyDescriptor(HTMLAnchorElement.prototype, 'click');

  const blobsByUrl = new Map<string, Blob>();
  const downloads: CapturedBlobDownload[] = [];
  const revokedUrls: string[] = [];
  let counter = 0;

  window.URL.createObjectURL = (obj: Blob | MediaSource) => {
    counter += 1;
    const url = `blob:mock-${counter}`;
    if (obj instanceof Blob) {
      blobsByUrl.set(url, obj);
    }
    return url;
  };

  window.URL.revokeObjectURL = (url: string) => {
    revokedUrls.push(url);
  };

  HTMLAnchorElement.prototype.click = function clickSpy(this: HTMLAnchorElement) {
    const href = this.getAttribute('href') ?? '';
    const blob = blobsByUrl.get(href);
    if (blob) {
      downloads.push({
        filename: this.getAttribute('download'),
        href,
        blob,
      });
    }
  };

  return {
    downloads,
    revokedUrls,
    restore() {
      if (createUrlDesc) {
        Object.defineProperty(window.URL, 'createObjectURL', createUrlDesc);
      } else {
        Reflect.deleteProperty(window.URL, 'createObjectURL');
      }
      if (revokeUrlDesc) {
        Object.defineProperty(window.URL, 'revokeObjectURL', revokeUrlDesc);
      } else {
        Reflect.deleteProperty(window.URL, 'revokeObjectURL');
      }
      if (clickDesc) {
        Object.defineProperty(HTMLAnchorElement.prototype, 'click', clickDesc);
      }
    },
  };
}

export function resetAllStores(): void {
  useFileStore.getState().resetFiles();
  useEncryptionStore.getState().resetEncryption();
  useDecryptionFileStore.getState().resetFiles();
  useDecryptionStore.getState().resetDecryption();
}

export function createFile(name: string, content: string | Uint8Array = 'hello world'): File {
  const part = typeof content === 'string' ? content : new Uint8Array(content);
  return new File([part], name, { type: 'application/octet-stream' });
}

export function createFailingFile(
  name: string,
  size = 128,
  error: Error = new Error('Disk read error'),
): File {
  const file = new File([new Uint8Array(Math.min(size, 16))], name, {
    type: 'application/octet-stream',
  });
  Object.defineProperty(file, 'size', { configurable: true, value: size });
  Object.defineProperty(file, 'slice', {
    configurable: true,
    value: () => ({
      arrayBuffer: () => Promise.reject(error),
      text: () => Promise.reject(error),
    }),
  });
  Object.defineProperty(file, 'text', {
    configurable: true,
    value: () => Promise.reject(error),
  });
  return file;
}

export function createVirtualLargeFile(
  name: string,
  totalSize: number,
  options: {
    header?: Uint8Array;
    failAtOffset?: number;
    failError?: Error;
    fillByte?: number;
  } = {},
): File {
  const {
    header,
    failAtOffset,
    failError = new Error('Chunk read failure'),
    fillByte = 0xab,
  } = options;
  const file = new File([new Uint8Array(1)], name, { type: 'application/octet-stream' });

  Object.defineProperty(file, 'size', { configurable: true, value: totalSize });
  Object.defineProperty(file, 'slice', {
    configurable: true,
    value: (start = 0, end = totalSize) => {
      const clampedStart = Math.max(0, Math.min(start, totalSize));
      const clampedEnd = Math.max(clampedStart, Math.min(end, totalSize));
      const length = clampedEnd - clampedStart;

      return {
        size: length,
        arrayBuffer: () => {
          if (failAtOffset !== undefined && clampedStart >= failAtOffset) {
            return Promise.reject(failError);
          }
          const out = new Uint8Array(length);
          out.fill(fillByte);
          if (header && clampedStart < header.byteLength) {
            const headerSliceEnd = Math.min(header.byteLength, clampedEnd);
            out.set(header.subarray(clampedStart, headerSliceEnd), 0);
          }
          return Promise.resolve(out.buffer);
        },
      };
    },
  });

  return file;
}

export function buildEncryptedHeaderBytes(options: {
  kind: FileKind;
  extension?: string;
  version?: number;
  signed?: boolean;
  signatureOverride?: string;
}): Uint8Array {
  const {
    kind,
    extension = '',
    version = FILE_FORMAT_VERSION,
    signed = false,
    signatureOverride,
  } = options;
  const headerLength =
    kind === 'symmetric' ? SYMMETRIC_FILE_HEADER_BYTES : ASYMMETRIC_FILE_HEADER_BYTES;
  const header = new Uint8Array(headerLength);

  const sigBytes = encoder.encode(signatureOverride ?? SIGNATURES[kind]);
  header.set(sigBytes.subarray(0, SIGNATURE_BYTES), 0);
  header[SIGNATURE_BYTES] = version;
  header[SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES] = signed ? 1 : 0;

  if (extension) {
    const extBytes = encoder.encode(extension);
    header.set(
      extBytes.subarray(0, FILE_EXTENSION_BYTES),
      SIGNATURE_BYTES + FILE_FORMAT_VERSION_BYTES + FILE_DS_BYTES,
    );
  }

  for (let i = FILE_PREFIX_BYTES; i < headerLength; i++) {
    header[i] = (i * 17) & 0xff;
  }

  return header;
}

export function buildSyntheticEncryptedFile(options: {
  name: string;
  kind: FileKind;
  extension?: string;
  payloadSize?: number;
  version?: number;
  signed?: boolean;
  virtualSize?: number;
  failAtOffset?: number;
  failError?: Error;
}): File {
  const {
    name,
    kind,
    extension = 'txt',
    payloadSize = STREAM_ABYTES + 32,
    version = FILE_FORMAT_VERSION,
    signed = false,
    virtualSize,
    failAtOffset,
    failError,
  } = options;
  const header = buildEncryptedHeaderBytes({ kind, extension, version, signed });

  if (virtualSize !== undefined) {
    return createVirtualLargeFile(name, virtualSize, {
      header,
      failAtOffset,
      failError,
      fillByte: 0xcd,
    });
  }

  const trailerSize = signed ? DIGITAL_SIGNATURE_BYTES : 0;
  const full = new Uint8Array(header.byteLength + payloadSize + trailerSize);
  full.set(header, 0);
  for (let i = header.byteLength; i < full.byteLength; i++) {
    full[i] = (i * 31) & 0xff;
  }
  return new File([full], name, { type: 'application/octet-stream' });
}

export function selectFilesInInput(input: HTMLInputElement, files: File[]): void {
  const fileList = Object.assign([...files], {
    item: (index: number) => files[index] ?? null,
  }) as unknown as FileList;

  Object.defineProperty(input, 'files', {
    configurable: true,
    value: fileList,
  });

  act(() => {
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

export function setInputValue(input: HTMLInputElement, value: string): void {
  fireEvent.input(input, { target: { value } });
  fireEvent.change(input, { target: { value } });
}
