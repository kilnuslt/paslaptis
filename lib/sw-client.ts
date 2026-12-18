import type { SwCommand } from '@/types/sw.types';

const CONTROLLER_WAIT_MS = 2000;

export function postWorkerCommand(
  worker: ServiceWorker,
  command: SwCommand,
  transfer?: Transferable[],
): void {
  if (transfer) {
    worker.postMessage(command, transfer);
    return;
  }
  worker.postMessage(command);
}

function waitForController(timeoutMs: number): Promise<void> {
  if (!('serviceWorker' in navigator) || navigator.serviceWorker.controller) {
    return Promise.resolve();
  }

  return new Promise((resolve) => {
    const sw = navigator.serviceWorker;
    const onChange = () => {
      clearTimeout(timer);
      sw.removeEventListener('controllerchange', onChange);
      resolve();
    };
    const timer = setTimeout(() => {
      sw.removeEventListener('controllerchange', onChange);
      resolve();
    }, timeoutMs);
    sw.addEventListener('controllerchange', onChange, { once: true });
  });
}

export async function getActiveServiceWorker(): Promise<ServiceWorker> {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    throw new Error('Service Workers are not supported in this browser.');
  }

  const registration = await navigator.serviceWorker.ready;
  if (!registration.active) {
    throw new Error('Service worker is not active. Reload the page and try again.');
  }

  await waitForController(CONTROLLER_WAIT_MS);
  const controller = navigator.serviceWorker.controller;
  if (!controller) {
    throw new Error(
      'Service worker is not controlling this tab yet. Do a normal reload and try again.',
    );
  }

  return controller;
}
