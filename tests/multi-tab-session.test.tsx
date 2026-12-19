import './dom-setup';
import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { StrictMode } from 'react';
import { act, cleanup, render, waitFor, within } from '@testing-library/react';
import { createTabId, getTabOpenedAt } from '@/lib/hooks/use-multi-tab-check';
import Home from '../app/page';
import { resetAllStores } from './helpers/tab-test-utils';

type MessageListener = (event: MessageEvent) => void;

interface PostedEntry {
  channelName: string;
  sender: MockBroadcastChannel;
  data: unknown;
}

interface QueuedDelivery {
  channelName: string;
  sender: MockBroadcastChannel;
  data: unknown;
}

const CHANNEL_NAME = 'multiple-tabs-channel';

class MockBroadcastChannel {
  static channels = new Map<string, Set<MockBroadcastChannel>>();
  static postedMessages: PostedEntry[] = [];
  static deferDelivery = false;
  private static pendingQueue: QueuedDelivery[] = [];

  readonly name: string;
  suspended = false;
  private listeners = new Set<MessageListener>();
  private closed = false;

  constructor(name: string) {
    this.name = name;
    let group = MockBroadcastChannel.channels.get(name);
    if (!group) {
      group = new Set();
      MockBroadcastChannel.channels.set(name, group);
    }
    group.add(this);
  }

  get isClosed() {
    return this.closed;
  }

  addEventListener(type: string, listener: MessageListener) {
    if (type !== 'message') return;
    this.listeners.add(listener);
  }

  removeEventListener(type: string, listener: MessageListener) {
    if (type !== 'message') return;
    this.listeners.delete(listener);
  }

  postMessage(data: unknown) {
    if (this.closed) {
      throw new Error('Cannot postMessage on closed BroadcastChannel');
    }
    const cloned = structuredClone(data);
    MockBroadcastChannel.postedMessages.push({
      channelName: this.name,
      sender: this,
      data: cloned,
    });

    if (MockBroadcastChannel.deferDelivery) {
      MockBroadcastChannel.pendingQueue.push({
        channelName: this.name,
        sender: this,
        data: cloned,
      });
      return;
    }

    MockBroadcastChannel.deliver(this.name, this, cloned);
  }

  close() {
    this.closed = true;
    this.listeners.clear();
    MockBroadcastChannel.channels.get(this.name)?.delete(this);
  }

  private static deliver(channelName: string, sender: MockBroadcastChannel, data: unknown) {
    const group = MockBroadcastChannel.channels.get(channelName);
    if (!group) return;

    for (const peer of Array.from(group)) {
      if (peer === sender || peer.closed || peer.suspended) continue;
      const event = new MessageEvent('message', { data: structuredClone(data) });
      for (const listener of Array.from(peer.listeners)) {
        listener(event);
      }
    }
  }

  static flush() {
    while (MockBroadcastChannel.pendingQueue.length > 0) {
      const next = MockBroadcastChannel.pendingQueue.shift()!;
      MockBroadcastChannel.deliver(next.channelName, next.sender, next.data);
    }
  }

  static activeChannels(name = CHANNEL_NAME): MockBroadcastChannel[] {
    return Array.from(MockBroadcastChannel.channels.get(name) ?? []);
  }

  static openChannelCount(name = CHANNEL_NAME): number {
    return MockBroadcastChannel.activeChannels(name).length;
  }

  static reset() {
    MockBroadcastChannel.deferDelivery = false;
    MockBroadcastChannel.pendingQueue = [];
    for (const group of MockBroadcastChannel.channels.values()) {
      for (const channel of group) {
        channel.close();
      }
    }
    MockBroadcastChannel.channels.clear();
    MockBroadcastChannel.postedMessages = [];
  }
}

const originalBroadcastChannelDescriptor = Object.getOwnPropertyDescriptor(
  globalThis,
  'BroadcastChannel',
);

function restoreProperty(
  target: object,
  key: PropertyKey,
  descriptor: PropertyDescriptor | undefined,
) {
  if (descriptor) {
    Object.defineProperty(target, key, descriptor);
  } else {
    Reflect.deleteProperty(target, key);
  }
}

function mockPerformanceClock(initialNow: number, timeOrigin = 1_700_000_000_000) {
  const originalNowDescriptor = Object.getOwnPropertyDescriptor(performance, 'now');
  const originalTimeOriginDescriptor = Object.getOwnPropertyDescriptor(performance, 'timeOrigin');
  let currentNow = initialNow;

  Object.defineProperty(performance, 'timeOrigin', {
    configurable: true,
    value: timeOrigin,
  });
  Object.defineProperty(performance, 'now', {
    configurable: true,
    writable: true,
    value: () => currentNow,
  });

  return {
    setNow(value: number) {
      currentNow = value;
    },
    restore() {
      restoreProperty(performance, 'now', originalNowDescriptor);
      restoreProperty(performance, 'timeOrigin', originalTimeOriginDescriptor);
    },
  };
}

function mockRandomUuids(ids: string[]) {
  const originalDescriptor = Object.getOwnPropertyDescriptor(crypto, 'randomUUID');
  let index = 0;

  Object.defineProperty(crypto, 'randomUUID', {
    configurable: true,
    writable: true,
    value: () => {
      const id = ids[index];
      index += 1;
      if (!id) throw new Error('Ran out of mocked UUIDs');
      return id;
    },
  });

  return () => {
    restoreProperty(crypto, 'randomUUID', originalDescriptor);
  };
}

function createPageShowEvent(persisted: boolean): PageTransitionEvent {
  const event = new Event('pageshow') as PageTransitionEvent;
  Object.defineProperty(event, 'persisted', { value: persisted });
  return event;
}

function dispatchPageShow(persisted: boolean) {
  window.dispatchEvent(createPageShowEvent(persisted));
}

function capturePageShowListeners() {
  const originalAdd = window.addEventListener.bind(window);
  const originalRemove = window.removeEventListener.bind(window);
  const listeners = new Set<(event: PageTransitionEvent) => void>();

  window.addEventListener = ((
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | AddEventListenerOptions,
  ) => {
    if (type === 'pageshow' && typeof listener === 'function') {
      listeners.add(listener as (event: PageTransitionEvent) => void);
    }
    return originalAdd(type, listener, options);
  }) as typeof window.addEventListener;

  window.removeEventListener = ((
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | EventListenerOptions,
  ) => {
    if (type === 'pageshow' && typeof listener === 'function') {
      listeners.delete(listener as (event: PageTransitionEvent) => void);
    }
    return originalRemove(type, listener, options);
  }) as typeof window.removeEventListener;

  return {
    getListeners() {
      return Array.from(listeners);
    },
    restore() {
      window.addEventListener = originalAdd;
      window.removeEventListener = originalRemove;
    },
  };
}

function expectTabActive(container: HTMLElement) {
  const scope = within(container);
  expect(scope.queryByRole('alert')).toBeNull();
  expect(scope.getByText('Fast and secure post-quantum file encryption')).toBeTruthy();
}

function expectTabBlocked(container: HTMLElement) {
  const scope = within(container);
  const alert = scope.getByRole('alert');
  expect(alert).toBeTruthy();
  expect(within(alert).getByText('Multi tab sessions detected')).toBeTruthy();
  expect(
    within(alert).getByText(
      'The app is already running in another tab. Please avoid encrypting or decrypting files in parallel tabs due to risks associated with security and file corruption.',
    ),
  ).toBeTruthy();
  expect(scope.queryByText('Fast and secure post-quantum file encryption')).toBeNull();
}

beforeEach(() => {
  resetAllStores();
  MockBroadcastChannel.reset();
  Object.defineProperty(globalThis, 'BroadcastChannel', {
    configurable: true,
    writable: true,
    value: MockBroadcastChannel,
  });
});

afterEach(() => {
  cleanup();
  resetAllStores();
  MockBroadcastChannel.reset();
  restoreProperty(globalThis, 'BroadcastChannel', originalBroadcastChannelDescriptor);
});

describe('Home multi-tab session prevention', () => {
  test('announces TAB_OPENED with a non-empty tabId and finite openedAt and keeps a single tab active', () => {
    const view = render(<Home />);

    expect(MockBroadcastChannel.postedMessages).toHaveLength(1);
    const entry = MockBroadcastChannel.postedMessages[0];
    expect(entry.channelName).toBe(CHANNEL_NAME);

    const firstMsg = entry.data as { type: string; tabId: unknown; openedAt: unknown };
    expect(firstMsg.type).toBe('TAB_OPENED');
    expect(typeof firstMsg.tabId).toBe('string');
    expect((firstMsg.tabId as string).length).toBeGreaterThan(0);
    expect(typeof firstMsg.openedAt).toBe('number');
    expect(Number.isFinite(firstMsg.openedAt)).toBe(true);
    expect(firstMsg.openedAt as number).toBeGreaterThan(0);

    expectTabActive(view.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);
  });

  test('assigns distinct tabIds to separate tab instances', () => {
    const tab1 = render(<Home />);
    expectTabActive(tab1.container);
    tab1.unmount();

    const tab2 = render(<Home />);
    expectTabActive(tab2.container);

    const openedMsgs = MockBroadcastChannel.postedMessages
      .map((entry) => entry.data as { type: string; tabId: string })
      .filter((msg) => msg.type === 'TAB_OPENED');

    expect(openedMsgs).toHaveLength(2);
    expect(openedMsgs[0].tabId).not.toBe(openedMsgs[1].tabId);
  });

  test('reuses the same tabId and openedAt across React StrictMode double-effects without false positives or leaked channels', () => {
    const view = render(
      <StrictMode>
        <Home />
      </StrictMode>,
    );

    const openedMsgs = MockBroadcastChannel.postedMessages
      .map((entry) => entry.data as { type: string; tabId: string; openedAt: number })
      .filter((msg) => msg.type === 'TAB_OPENED');
    const alreadyOpenMsgs = MockBroadcastChannel.postedMessages
      .map((entry) => entry.data as { type: string })
      .filter((msg) => msg.type === 'TAB_ALREADY_OPEN');

    expect(openedMsgs.length).toBeGreaterThanOrEqual(2);
    expect(new Set(openedMsgs.map((msg) => msg.tabId)).size).toBe(1);
    expect(new Set(openedMsgs.map((msg) => msg.openedAt)).size).toBe(1);
    expect(alreadyOpenMsgs).toHaveLength(0);
    expectTabActive(view.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);
  });

  test('does not leak an open channel on StrictMode remount when blocked by an already active tab', async () => {
    const tab1 = render(<Home />);
    const tab2 = render(
      <StrictMode>
        <Home />
      </StrictMode>,
    );

    await waitFor(() => {
      expectTabBlocked(tab2.container);
    });
    expectTabActive(tab1.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);
  });

  test('closes its BroadcastChannel and stops handling messages or pageshow after unmount', () => {
    const tab1 = render(<Home />);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);

    tab1.unmount();
    expect(MockBroadcastChannel.openChannelCount()).toBe(0);

    const postedBefore = MockBroadcastChannel.postedMessages.length;
    const peerChannel = new MockBroadcastChannel(CHANNEL_NAME);
    peerChannel.postMessage({ type: 'TAB_OPENED', tabId: 'peer-after-unmount', openedAt: 999_999 });
    dispatchPageShow(true);

    // Only the peer's own TAB_OPENED should have been recorded.
    expect(MockBroadcastChannel.postedMessages).toHaveLength(postedBefore + 1);
    peerChannel.close();
  });

  test('renders normally without throwing when BroadcastChannel is not supported', () => {
    Object.defineProperty(globalThis, 'BroadcastChannel', {
      configurable: true,
      writable: true,
      value: undefined,
    });

    const view = render(<Home />);
    expectTabActive(view.container);
  });

  test('blocks a second opened tab while keeping the first tab active and closes the blocked channel', async () => {
    const tab1 = render(<Home />);
    const tab2 = render(<Home />);

    const openedMsgs = MockBroadcastChannel.postedMessages
      .map((entry) => entry.data as { type: string; tabId: string })
      .filter((msg) => msg.type === 'TAB_OPENED');
    const alreadyOpenMsgs = MockBroadcastChannel.postedMessages
      .map((entry) => entry.data as { type: string; tabId: string })
      .filter((msg) => msg.type === 'TAB_ALREADY_OPEN');

    expect(openedMsgs).toHaveLength(2);
    expect(openedMsgs[0].tabId).not.toBe(openedMsgs[1].tabId);
    expect(alreadyOpenMsgs).toHaveLength(1);
    expect(alreadyOpenMsgs[0].tabId).toBe(openedMsgs[0].tabId);

    await waitFor(() => {
      expectTabBlocked(tab2.container);
    });
    expectTabActive(tab1.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);
  });

  test('blocks a third opened tab while only the active tab replies', async () => {
    const tab1 = render(<Home />);
    const tab2 = render(<Home />);
    await waitFor(() => {
      expectTabBlocked(tab2.container);
    });

    const repliesBeforeTab3 = MockBroadcastChannel.postedMessages.filter(
      (entry) => (entry.data as { type?: string }).type === 'TAB_ALREADY_OPEN',
    ).length;

    const tab3 = render(<Home />);
    await waitFor(() => {
      expectTabBlocked(tab3.container);
    });

    const repliesAfterTab3 = MockBroadcastChannel.postedMessages.filter(
      (entry) => (entry.data as { type?: string }).type === 'TAB_ALREADY_OPEN',
    );
    const tab1Id = (MockBroadcastChannel.postedMessages[0].data as { tabId: string }).tabId;

    expect(repliesAfterTab3).toHaveLength(repliesBeforeTab3 + 1);
    const lastReply = repliesAfterTab3.at(-1)?.data as { tabId: string } | undefined;
    expect(lastReply?.tabId).toBe(tab1Id);
    expectTabActive(tab1.container);
    expectTabBlocked(tab2.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);
  });

  test('blocked tab remains blocked and does not block new tabs after the original active tab closes', async () => {
    const tab1 = render(<Home />);
    const tab2 = render(<Home />);

    await waitFor(() => {
      expectTabBlocked(tab2.container);
    });

    tab1.unmount();
    expectTabBlocked(tab2.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(0);

    const tab3 = render(<Home />);
    expectTabActive(tab3.container);
    expect(MockBroadcastChannel.openChannelCount()).toBe(1);

    // Verify tab3 is now the active owner and blocks subsequent tabs.
    const tab4 = render(<Home />);
    await waitFor(() => {
      expectTabBlocked(tab4.container);
    });
    expectTabActive(tab3.container);
  });

  test('breaks simultaneous open ties deterministically by lexicographically smaller tabId (tab1 < tab2)', async () => {
    const clock = mockPerformanceClock(1234.5);
    const restoreUuids = mockRandomUuids(['tab-a', 'tab-b']);
    MockBroadcastChannel.deferDelivery = true;

    try {
      const tab1 = render(<Home />);
      const tab2 = render(<Home />);

      // Both tabs announced before either received a message.
      expect(MockBroadcastChannel.postedMessages).toHaveLength(2);
      expectTabActive(tab1.container);
      expectTabActive(tab2.container);

      await act(async () => {
        MockBroadcastChannel.flush();
      });

      await waitFor(() => {
        expectTabBlocked(tab2.container);
      });
      expectTabActive(tab1.container);
      expect(MockBroadcastChannel.openChannelCount()).toBe(1);
    } finally {
      restoreUuids();
      clock.restore();
    }
  });

  test('breaks simultaneous open ties deterministically by lexicographically smaller tabId (tab2 < tab1)', async () => {
    const clock = mockPerformanceClock(1234.5);
    const restoreUuids = mockRandomUuids(['tab-z', 'tab-a']);
    MockBroadcastChannel.deferDelivery = true;

    try {
      const tab1 = render(<Home />);
      const tab2 = render(<Home />);

      await act(async () => {
        MockBroadcastChannel.flush();
      });

      await waitFor(() => {
        expectTabBlocked(tab1.container);
      });
      expectTabActive(tab2.container);
      expect(MockBroadcastChannel.openChannelCount()).toBe(1);
    } finally {
      restoreUuids();
      clock.restore();
    }
  });

  test('keeps the tab with the earlier openedAt active during simultaneous/out-of-order delivery regardless of tabId', async () => {
    const clock = mockPerformanceClock(200);
    const restoreUuids = mockRandomUuids(['tab-a', 'tab-z']);
    MockBroadcastChannel.deferDelivery = true;

    try {
      const tab1 = render(<Home />);
      clock.setNow(100);
      const tab2 = render(<Home />);

      await act(async () => {
        MockBroadcastChannel.flush();
      });

      await waitFor(() => {
        expectTabBlocked(tab1.container);
      });
      expectTabActive(tab2.container);
      expect(MockBroadcastChannel.openChannelCount()).toBe(1);
    } finally {
      restoreUuids();
      clock.restore();
    }
  });

  test('ignores non-persisted pageshow events (persisted: false)', async () => {
    const tab1 = render(<Home />);
    const countAfterMount = MockBroadcastChannel.postedMessages.length;

    await act(async () => {
      dispatchPageShow(false);
    });

    expect(MockBroadcastChannel.postedMessages).toHaveLength(countAfterMount);
    expectTabActive(tab1.container);
  });

  test('re-announces TAB_OPENED with an updated openedAt and stays active on BFCache restore when no peer exists', async () => {
    const clock = mockPerformanceClock(100);

    try {
      const tab1 = render(<Home />);
      const initialMsg = MockBroadcastChannel.postedMessages[0].data as {
        type: string;
        tabId: string;
        openedAt: number;
      };

      clock.setNow(500);
      await act(async () => {
        dispatchPageShow(true);
      });

      const openedMsgs = MockBroadcastChannel.postedMessages
        .map((entry) => entry.data as { type: string; tabId: string; openedAt: number })
        .filter((msg) => msg.type === 'TAB_OPENED');

      expect(openedMsgs).toHaveLength(2);
      expect(openedMsgs[1].tabId).toBe(initialMsg.tabId);
      expect(openedMsgs[1].openedAt).toBeGreaterThan(initialMsg.openedAt);
      expectTabActive(tab1.container);
    } finally {
      clock.restore();
    }
  });

  test('blocks a previously older tab restored from BFCache while keeping a newer active tab running', async () => {
    const clock = mockPerformanceClock(100);
    const pageShowTracker = capturePageShowListeners();

    try {
      // Tab 1 opens at t=100, then enters BFCache (channel suspended while frozen).
      const tab1 = render(<Home />);
      const [tab1PageShow] = pageShowTracker.getListeners();
      expect(tab1PageShow).toBeDefined();
      const tab1Channel = MockBroadcastChannel.activeChannels()[0];
      tab1Channel.suspended = true;

      // Tab 2 opens at t=200 while Tab 1 is suspended and becomes the active tab.
      clock.setNow(200);
      const tab2 = render(<Home />);
      expectTabActive(tab2.container);

      // Tab 1 resumes from BFCache at t=300; only Tab 1's window receives pageshow.
      // It updates openedAt to 300 (> 200) and gets blocked by Tab 2.
      clock.setNow(300);
      tab1Channel.suspended = false;
      await act(async () => {
        tab1PageShow(createPageShowEvent(true));
      });

      await waitFor(() => {
        expectTabBlocked(tab1.container);
      });
      expectTabActive(tab2.container);
      expect(MockBroadcastChannel.openChannelCount()).toBe(1);
    } finally {
      pageShowTracker.restore();
      clock.restore();
    }
  });

  test('does not post on a closed channel or throw on BFCache restore if the tab is already blocked', async () => {
    const tab1 = render(<Home />);
    const tab2 = render(<Home />);

    await waitFor(() => {
      expectTabBlocked(tab2.container);
    });

    const tab1Id = (MockBroadcastChannel.postedMessages[0].data as { tabId: string }).tabId;
    const countBeforePageShow = MockBroadcastChannel.postedMessages.length;

    await act(async () => {
      dispatchPageShow(true);
    });

    const newMessages = MockBroadcastChannel.postedMessages.slice(countBeforePageShow);
    expect(newMessages).toHaveLength(1);
    expect((newMessages[0].data as { type: string; tabId: string }).type).toBe('TAB_OPENED');
    expect((newMessages[0].data as { tabId: string }).tabId).toBe(tab1Id);
    expectTabActive(tab1.container);
    expectTabBlocked(tab2.container);
  });

  test('ignores echoed messages carrying the tab own tabId', async () => {
    const tab1 = render(<Home />);
    const tab1Id = (MockBroadcastChannel.postedMessages[0].data as { tabId: string }).tabId;
    const peerChannel = new MockBroadcastChannel(CHANNEL_NAME);
    const postedBefore = MockBroadcastChannel.postedMessages.length;

    await act(async () => {
      peerChannel.postMessage({ type: 'TAB_ALREADY_OPEN', tabId: tab1Id });
      peerChannel.postMessage({ type: 'TAB_OPENED', tabId: tab1Id, openedAt: 0 });
    });

    // Only the 2 peer messages should be recorded; tab1 neither blocked nor replied.
    expect(MockBroadcastChannel.postedMessages).toHaveLength(postedBefore + 2);
    expectTabActive(tab1.container);
    peerChannel.close();
  });

  test('ignores malformed, missing-tabId, non-string-tabId, and unknown-type messages', async () => {
    const tab1 = render(<Home />);
    const peerChannel = new MockBroadcastChannel(CHANNEL_NAME);
    const invalidPayloads: unknown[] = [
      null,
      undefined,
      'TAB_ALREADY_OPEN',
      42,
      {},
      { type: 'TAB_ALREADY_OPEN' },
      { type: 'TAB_ALREADY_OPEN', tabId: '' },
      { type: 'TAB_ALREADY_OPEN', tabId: 12345 },
      { type: 'TAB_OPENED', tabId: '' },
      { type: 'TAB_OPENED', tabId: 12345, openedAt: 0 },
      { type: 'UNKNOWN_TYPE', tabId: 'peer-tab' },
    ];
    const postedBefore = MockBroadcastChannel.postedMessages.length;

    await act(async () => {
      for (const payload of invalidPayloads) {
        peerChannel.postMessage(payload);
      }
    });

    expect(MockBroadcastChannel.postedMessages).toHaveLength(postedBefore + invalidPayloads.length);
    expectTabActive(tab1.container);
    peerChannel.close();
  });

  test('treats missing or non-finite openedAt on peer TAB_OPENED as newer and replies TAB_ALREADY_OPEN', async () => {
    const tab1 = render(<Home />);
    const tab1Id = (MockBroadcastChannel.postedMessages[0].data as { tabId: string }).tabId;
    const peerChannel = new MockBroadcastChannel(CHANNEL_NAME);
    const replies: Array<{ type: string; tabId: string }> = [];

    peerChannel.addEventListener('message', (event: MessageEvent) => {
      replies.push(event.data as { type: string; tabId: string });
    });

    await act(async () => {
      peerChannel.postMessage({ type: 'TAB_OPENED', tabId: 'peer-missing' });
      peerChannel.postMessage({ type: 'TAB_OPENED', tabId: 'peer-nan', openedAt: Number.NaN });
      peerChannel.postMessage({
        type: 'TAB_OPENED',
        tabId: 'peer-neg-inf',
        openedAt: Number.NEGATIVE_INFINITY,
      });
      peerChannel.postMessage({
        type: 'TAB_OPENED',
        tabId: 'peer-pos-inf',
        openedAt: Number.POSITIVE_INFINITY,
      });
    });

    expectTabActive(tab1.container);
    expect(replies).toHaveLength(4);
    for (const reply of replies) {
      expect(reply).toEqual({ type: 'TAB_ALREADY_OPEN', tabId: tab1Id });
    }
    peerChannel.close();
  });

  test('ignores messages sent on unrelated BroadcastChannel names', async () => {
    const tab1 = render(<Home />);
    const otherChannel = new MockBroadcastChannel('unrelated-channel');

    await act(async () => {
      otherChannel.postMessage({ type: 'TAB_ALREADY_OPEN', tabId: 'peer-other-channel' });
    });

    expectTabActive(tab1.container);
    otherChannel.close();
  });
});

describe('multi-tab helper utilities (createTabId & getTabOpenedAt)', () => {
  test('createTabId falls back from crypto.randomUUID to crypto.getRandomValues and Date/Math.random', () => {
    const originalRandomUuid = Object.getOwnPropertyDescriptor(crypto, 'randomUUID');
    const originalGetRandomValues = Object.getOwnPropertyDescriptor(crypto, 'getRandomValues');

    try {
      const uuid = createTabId();
      expect(typeof uuid).toBe('string');
      expect(uuid.length).toBeGreaterThan(0);

      Object.defineProperty(crypto, 'randomUUID', {
        configurable: true,
        writable: true,
        value: undefined,
      });
      const hexId = createTabId();
      expect(hexId).toMatch(/^[0-9a-f]{32}$/);

      Object.defineProperty(crypto, 'getRandomValues', {
        configurable: true,
        writable: true,
        value: undefined,
      });
      const fallbackId = createTabId();
      expect(fallbackId).toMatch(/^\d+-[a-z0-9]+$/);
    } finally {
      restoreProperty(crypto, 'randomUUID', originalRandomUuid);
      restoreProperty(crypto, 'getRandomValues', originalGetRandomValues);
    }
  });

  test('getTabOpenedAt uses performance.timeOrigin + performance.now and falls back to Date.now', () => {
    const clock = mockPerformanceClock(42.5, 1_700_000_000_000);
    try {
      expect(getTabOpenedAt()).toBe(1_700_000_000_042.5);
    } finally {
      clock.restore();
    }

    const originalTimeOrigin = Object.getOwnPropertyDescriptor(performance, 'timeOrigin');
    const originalDateNow = Date.now;
    try {
      Object.defineProperty(performance, 'timeOrigin', {
        configurable: true,
        value: undefined,
      });
      Date.now = () => 1_700_000_123_456;
      expect(getTabOpenedAt()).toBe(1_700_000_123_456);
    } finally {
      Date.now = originalDateNow;
      restoreProperty(performance, 'timeOrigin', originalTimeOrigin);
    }
  });
});
