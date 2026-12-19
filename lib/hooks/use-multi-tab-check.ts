import { useEffect, useRef, useState } from 'react';

type MultiTabMessage =
  | { type: 'TAB_OPENED'; tabId: string; openedAt: number }
  | { type: 'TAB_ALREADY_OPEN'; tabId: string };

export function createTabId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = crypto.getRandomValues(new Uint8Array(16));
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
  }
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}

export function getTabOpenedAt(): number {
  if (typeof performance !== 'undefined' && typeof performance.timeOrigin === 'number') {
    return performance.timeOrigin + performance.now();
  }
  return Date.now();
}

export function useMultiTabCheck() {
  const [multiTabSession, setMultiTabSession] = useState(false);
  const tabIdRef = useRef<string | null>(null);
  const openedAtRef = useRef<number | null>(null);
  const multiTabSessionRef = useRef(false);
  const channelRef = useRef<BroadcastChannel | null>(null);

  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined' || multiTabSessionRef.current) return;

    const currentTabId = (tabIdRef.current ??= createTabId());
    const openedAt = (openedAtRef.current ??= getTabOpenedAt());

    const channel = new BroadcastChannel('multiple-tabs-channel');
    channelRef.current = channel;

    const blockTab = () => {
      if (multiTabSessionRef.current) return;
      multiTabSessionRef.current = true;
      setMultiTabSession(true);
      window.removeEventListener('pageshow', handlePageShow);
      channel.removeEventListener('message', handleMessage);
      channel.close();
      if (channelRef.current === channel) {
        channelRef.current = null;
      }
    };

    const handleMessage = (event: MessageEvent<MultiTabMessage | undefined>) => {
      if (multiTabSessionRef.current) return;
      const data = event.data;
      if (!data || typeof data !== 'object' || typeof data.tabId !== 'string' || !data.tabId) {
        return;
      }
      if (data.tabId === currentTabId) return;

      if (data.type === 'TAB_ALREADY_OPEN') {
        blockTab();
        return;
      }

      if (data.type === 'TAB_OPENED') {
        const otherOpenedAt =
          typeof data.openedAt === 'number' && Number.isFinite(data.openedAt)
            ? data.openedAt
            : Number.MAX_SAFE_INTEGER;
        const currentOpenedAt = openedAtRef.current ?? openedAt;
        const isOtherOlder =
          otherOpenedAt < currentOpenedAt ||
          (otherOpenedAt === currentOpenedAt && data.tabId < currentTabId);

        if (isOtherOlder) {
          blockTab();
        } else {
          channel.postMessage({
            type: 'TAB_ALREADY_OPEN',
            tabId: currentTabId,
          } satisfies MultiTabMessage);
        }
      }
    };

    const handlePageShow = (event: PageTransitionEvent) => {
      if (!event.persisted || multiTabSessionRef.current) return;
      const restoredAt = getTabOpenedAt();
      openedAtRef.current = restoredAt;
      channel.postMessage({
        type: 'TAB_OPENED',
        tabId: currentTabId,
        openedAt: restoredAt,
      } satisfies MultiTabMessage);
    };

    channel.addEventListener('message', handleMessage);
    window.addEventListener('pageshow', handlePageShow);

    channel.postMessage({
      type: 'TAB_OPENED',
      tabId: currentTabId,
      openedAt,
    } satisfies MultiTabMessage);

    return () => {
      window.removeEventListener('pageshow', handlePageShow);
      channel.removeEventListener('message', handleMessage);
      channel.close();
      if (channelRef.current === channel) {
        channelRef.current = null;
      }
    };
  }, []);

  return multiTabSession;
}
