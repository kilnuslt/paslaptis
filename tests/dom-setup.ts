import { GlobalWindow } from 'happy-dom';

declare global {
  var __UI_SDK_STRICT__: boolean | undefined;
}

const happyWindow = new GlobalWindow({ url: 'http://localhost' });
const domWindow = happyWindow as unknown as Record<string, unknown>;

const SKIP_KEYS = new Set([
  'globalThis',
  'self',
  'console',
  'setTimeout',
  'clearTimeout',
  'setInterval',
  'clearInterval',
  'queueMicrotask',
  'structuredClone',
  'fetch',
  'Request',
  'Response',
  'Headers',
  'URL',
  'URLSearchParams',
  'AbortController',
  'AbortSignal',
  'crypto',
  'performance',
  'TextEncoder',
  'TextDecoder',
  'Buffer',
  'process',
  'Bun',
]);

for (const key of Object.getOwnPropertyNames(happyWindow)) {
  if (SKIP_KEYS.has(key)) continue;
  if (
    key in globalThis &&
    !key.startsWith('HTML') &&
    !key.startsWith('SVG') &&
    key !== 'window' &&
    key !== 'document' &&
    key !== 'navigator' &&
    key !== 'Element' &&
    key !== 'Node' &&
    key !== 'Event' &&
    key !== 'CustomEvent' &&
    key !== 'MouseEvent' &&
    key !== 'PointerEvent' &&
    key !== 'KeyboardEvent' &&
    key !== 'FocusEvent' &&
    key !== 'InputEvent' &&
    key !== 'MutationObserver' &&
    key !== 'getComputedStyle' &&
    key !== 'requestAnimationFrame' &&
    key !== 'cancelAnimationFrame' &&
    key !== 'File' &&
    key !== 'Blob' &&
    key !== 'FileList' &&
    key !== 'DataTransfer'
  ) {
    continue;
  }
  try {
    Object.defineProperty(globalThis, key, {
      configurable: true,
      writable: true,
      value: domWindow[key],
    });
  } catch {}
}

const nativeGetComputedStyle = happyWindow.getComputedStyle.bind(happyWindow);

// happy-dom does not inherit `direction` from ancestor `dir` attributes in getComputedStyle.
function getComputedStyleWithDir(el: Element) {
  const style = nativeGetComputedStyle(el as never);
  const dirAncestor = el.closest?.('[dir]');
  const dir = dirAncestor?.getAttribute('dir');
  if (dir === 'rtl' || dir === 'ltr') {
    return new Proxy(style, {
      get(target, prop, receiver) {
        if (prop === 'direction') return dir;
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  }
  return style;
}

Object.defineProperty(globalThis, 'getComputedStyle', {
  configurable: true,
  writable: true,
  value: getComputedStyleWithDir,
});

Object.defineProperty(happyWindow, 'getComputedStyle', {
  configurable: true,
  writable: true,
  value: getComputedStyleWithDir,
});

globalThis.HTMLElement.prototype.showPopover = function () {};
globalThis.HTMLElement.prototype.hidePopover = function () {};
globalThis.Element.prototype.getAnimations = () => [];
globalThis.Element.prototype.scrollIntoView = function () {};
globalThis.Element.prototype.checkVisibility = () => true;
globalThis.Element.prototype.getClientRects = () => [] as unknown as DOMRectList;
globalThis.document.elementFromPoint = () => null;
globalThis.document.elementsFromPoint = () => [];
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const style = globalThis.document.createElement('style');
style.textContent = '[popover] { display: block !important }';
globalThis.document.head.append(style);

globalThis.__UI_SDK_STRICT__ = true;
