import React, { act } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  buildDocumentTitle,
  buildNavUrl,
  createNavState,
  isHorizonHistoryState,
  isSameNavTarget,
  parseRoomIdFromLocation,
  type HorizonHistoryState,
} from '../navigation';

// Hoisted Capacitor mocks so Android native Back behavior can be tested deterministically
const capacitorState = vi.hoisted(() => ({
  isNative: false,
  backListeners: [] as Array<() => void>,
  removeSpy: vi.fn(async () => {}),
  exitAppSpy: vi.fn(async () => {}),
  addListenerSpy: vi.fn(),
}));

vi.mock('@capacitor/core', async () => {
  const actual = await vi.importActual<typeof import('@capacitor/core')>(
    '@capacitor/core'
  );
  return {
    ...actual,
    Capacitor: {
      ...actual.Capacitor,
      isNativePlatform: () => capacitorState.isNative,
    },
  };
});

vi.mock('@capacitor/app', () => ({
  App: {
    addListener: (...args: unknown[]) => {
      capacitorState.addListenerSpy(...args);
      const [eventName, cb] = args as [string, () => void];
      if (eventName === 'backButton' && typeof cb === 'function') {
        capacitorState.backListeners.push(cb);
      }
      return Promise.resolve({
        remove: () => {
          capacitorState.removeSpy();
          const idx = capacitorState.backListeners.indexOf(cb);
          if (idx >= 0) capacitorState.backListeners.splice(idx, 1);
          return Promise.resolve();
        },
      });
    },
    exitApp: () => capacitorState.exitAppSpy(),
  },
}));

import { App } from '../App';
import { getOrCreateDeviceKeyPair } from '../crypto';

class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances: MockWebSocket[] = [];
  url: string;
  readyState = MockWebSocket.OPEN;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
    setTimeout(() => {
      if (this.onopen) this.onopen();
    }, 0);
  }
  send() {}
  close() {
    this.readyState = 3;
  }
}

/**
 * Simulated browser history stack wired onto window.history so tests can faithfully
 * verify pushState, replaceState, history.back(), history.forward(), and popstate
 * (jsdom's built-in history.back/forward does not synchronously track our custom stack assertions).
 */
function installControlledHistory(initialUrl = '/') {
  const stack: Array<{ state: unknown; url: string }> = [
    { state: null, url: initialUrl },
  ];
  let index = 0;

  const origPush = window.history.pushState.bind(window.history);
  const origReplace = window.history.replaceState.bind(window.history);

  origReplace(null, '', initialUrl);

  const pushStateSpy = vi
    .spyOn(window.history, 'pushState')
    .mockImplementation((state: unknown, unused: string, url?: string | URL | null) => {
      const nextUrl = url ? String(url) : stack[index].url;
      stack.splice(index + 1);
      stack.push({ state, url: nextUrl });
      index = stack.length - 1;
      origReplace(state, unused, nextUrl);
    });

  const replaceStateSpy = vi
    .spyOn(window.history, 'replaceState')
    .mockImplementation((state: unknown, unused: string, url?: string | URL | null) => {
      const nextUrl = url ? String(url) : stack[index].url;
      stack[index] = { state, url: nextUrl };
      origReplace(state, unused, nextUrl);
    });

  const dispatchAt = (targetIndex: number) => {
    index = targetIndex;
    const entry = stack[index];
    origReplace(entry.state, '', entry.url);
    window.dispatchEvent(new PopStateEvent('popstate', { state: entry.state }));
  };

  const backSpy = vi.spyOn(window.history, 'back').mockImplementation(() => {
    if (index > 0) {
      dispatchAt(index - 1);
    }
  });

  const forwardSpy = vi.spyOn(window.history, 'forward').mockImplementation(() => {
    if (index < stack.length - 1) {
      dispatchAt(index + 1);
    }
  });

  return {
    stack,
    getIndex: () => index,
    current: () => stack[index],
    pushStateSpy,
    replaceStateSpy,
    backSpy,
    forwardSpy,
    restore: () => {
      pushStateSpy.mockRestore();
      replaceStateSpy.mockRestore();
      backSpy.mockRestore();
      forwardSpy.mockRestore();
      origPush;
    },
  };
}

function buildMockFetch(
  rooms: Array<{ id: string; name: string }>,
  peerPublicKey: string | null = null
) {
  const userId = 'nav-user-1';
  const sessionUser = {
    id: userId,
    display_name: 'Navigator',
    avatar_color: '#6366f1',
    avatar_preset: 'astronaut',
    created_at: new Date().toISOString(),
    device_id: 1,
  };

  const fullRooms = rooms.map((r, i) => {
    const peerMember = {
      id: `peer-${r.id}`,
      display_name: r.name,
      avatar_color: '#8b5cf6',
      avatar_preset: 'fox',
      public_key: peerPublicKey,
      identity_key: null,
      device_id: 1,
    };
    return {
      id: r.id,
      name: r.name,
      invite_code: `INV-${i + 1}`,
      created_by: userId,
      created_at: new Date().toISOString(),
      peer: peerMember,
      members: [
        {
          id: userId,
          display_name: 'Navigator',
          avatar_color: '#6366f1',
          avatar_preset: 'astronaut',
          public_key: null,
          identity_key: null,
          device_id: 1,
        },
        peerMember,
      ],
      online_user_ids: [userId],
      last_message_preview: null,
      last_message_at: null,
    };
  });

  return vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const method = (init?.method || 'GET').toUpperCase();

    const json = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { 'Content-Type': 'application/json' },
      });

    if (url.endsWith('/api/session') && method === 'POST') {
      return json({ session_token: 'nav-token', user: sessionUser });
    }
    if (url.includes('/api/session/me')) {
      return json({ user: sessionUser });
    }
    if (url.includes('/api/session/public-key') && method === 'PUT') {
      return json({ user: sessionUser });
    }
    if (url.includes('/api/e2ee/prekeys') && method === 'PUT') {
      return json({ ok: true, available_one_time_prekeys: 25 });
    }
    if (url.includes('/api/devices')) {
      return json({ devices: [] });
    }
    if (url.endsWith('/api/rooms') && method === 'GET') {
      return json({ rooms: fullRooms });
    }
    if (/\/api\/rooms\/[^/]+\/messages/.test(url) && method === 'GET') {
      return json({
        messages: [],
        has_more: false,
        next_before_seq: null,
        latest_seq: 0,
      });
    }
    if (/\/api\/rooms\/[^/]+\/members\/prekeys/.test(url)) {
      return json({ members: [] });
    }
    if (/\/api\/rooms\/[^/]+$/.test(url) && method === 'GET') {
      const id = url.split('/').pop();
      const found = fullRooms.find((r) => r.id === id);
      if (found) return json({ room: found });
      return json({ detail: 'Room not found' }, 404);
    }
    return json({ ok: true });
  });
}

describe('HorizonChat Navigation Helpers', () => {
  it('builds, validates, compares, and formats History API navigation states cleanly', () => {
    const home = createNavState(0, 'home', null, null);
    const chatA = createNavState(1, 'chat', 'room-a', null);
    const chatADetails = createNavState(2, 'chat', 'room-a', 'details');

    expect(isHorizonHistoryState(home)).toBe(true);
    expect(isHorizonHistoryState(null)).toBe(false);
    expect(isHorizonHistoryState({ __horizonNav: false })).toBe(false);
    expect(isSameNavTarget(home, createNavState(5, 'home', null, null))).toBe(true);
    expect(isSameNavTarget(chatA, chatADetails)).toBe(false);

    expect(parseRoomIdFromLocation('?room=room-abc')).toBe('room-abc');
    expect(parseRoomIdFromLocation('?room=   ')).toBeNull();
    expect(parseRoomIdFromLocation('')).toBeNull();

    expect(buildNavUrl('home', null, '/', '?join=XYZ&room=old')).toBe('/');
    expect(buildNavUrl('chat', 'room-a', '/', '?join=XYZ')).toBe(
      '/?room=room-a'
    );

    expect(buildDocumentTitle('home', null, null)).toBe(
      'HorizonChat — Anonymous 1-to-1 Messaging'
    );
    expect(buildDocumentTitle('chat', 'Alpha Room', null)).toBe(
      'Alpha Room • HorizonChat'
    );
    expect(buildDocumentTitle('chat', 'Alpha Room', 'security')).toBe(
      'Security • Alpha Room • HorizonChat'
    );
  });
});

describe('HorizonChat Web & Android Back / Home Navigation', () => {
  const originalInnerWidth = window.innerWidth;
  let historyCtrl: ReturnType<typeof installControlledHistory> | null = null;

  beforeEach(() => {
    window.localStorage.clear();
    MockWebSocket.instances = [];
    vi.stubGlobal('WebSocket', MockWebSocket);
    capacitorState.isNative = false;
    capacitorState.backListeners = [];
    capacitorState.removeSpy.mockClear();
    capacitorState.exitAppSpy.mockClear();
    capacitorState.addListenerSpy.mockClear();
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 1024,
    });
  });

  afterEach(() => {
    historyCtrl?.restore();
    historyCtrl = null;
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: originalInnerWidth,
    });
    vi.unstubAllGlobals();
  });

  it('supports Web Browser Back & Forward across Home, rooms, and dialogs without duplicates while preserving per-room drafts', async () => {
    const peerKeys = await getOrCreateDeviceKeyPair('nav-peer-key-seed');
    historyCtrl = installControlledHistory('/');
    vi.stubGlobal(
      'fetch',
      buildMockFetch(
        [
          { id: 'room-alpha', name: 'Alpha Room' },
          { id: 'room-beta', name: 'Beta Room' },
        ],
        peerKeys.publicKeyBase64
      )
    );

    const ui = render(<App />);

    // Desktop bootstrap opens Alpha Room at depth 0 via replaceState (zero pushState during bootstrap)
    await waitFor(
      () => {
        expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
          'Alpha Room'
        );
      },
      { timeout: 4000 }
    );
    expect(historyCtrl.pushStateSpy).toHaveBeenCalledTimes(0);
    expect(window.location.search).toBe('?room=room-alpha');
    expect((historyCtrl.current().state as HorizonHistoryState).depth).toBe(0);

    // Type an unsent draft in Alpha Room
    fireEvent.change(screen.getByTestId('message-input'), {
      target: { value: 'Draft for Alpha' },
    });
    expect(screen.getByTestId('message-input')).toHaveValue('Draft for Alpha');

    // Navigate to Home using sidebar brand Home button (does not close tab)
    fireEvent.click(screen.getByTestId('nav-home-brand-btn'));
    await waitFor(() => {
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });
    expect(window.location.search).toBe('');
    expect(document.title).toBe('HorizonChat — Anonymous 1-to-1 Messaging');
    const pushesAfterHome = historyCtrl.pushStateSpy.mock.calls.length;
    expect(pushesAfterHome).toBe(1);

    // Clicking Home again while already on Home does NOT push a duplicate entry
    fireEvent.click(screen.getByTestId('nav-home-brand-btn'));
    expect(historyCtrl.pushStateSpy).toHaveBeenCalledTimes(pushesAfterHome);

    // Open Beta Room from chat list
    fireEvent.click(screen.getByText('Beta Room'));
    await waitFor(() => {
      expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
        'Beta Room'
      );
    });
    expect(window.location.search).toBe('?room=room-beta');
    expect(document.title).toBe('Beta Room • HorizonChat');
    const pushesAfterBeta = historyCtrl.pushStateSpy.mock.calls.length;
    expect(pushesAfterBeta).toBe(2);

    // Type unsent draft in Beta Room
    fireEvent.change(screen.getByTestId('message-input'), {
      target: { value: 'Draft for Beta' },
    });

    // Clicking Beta Room again does NOT create duplicate history entry
    fireEvent.click(screen.getAllByText('Beta Room')[0]);
    expect(historyCtrl.pushStateSpy).toHaveBeenCalledTimes(pushesAfterBeta);

    // Open Conversation Details dialog via header overflow menu
    fireEvent.click(screen.getByTestId('open-header-menu-btn'));
    fireEvent.click(screen.getByTestId('open-details-modal-btn'));
    const detailsDialog = screen
      .getByTestId('details-session-id')
      .closest('dialog') as HTMLDialogElement;
    await waitFor(() => {
      expect(detailsDialog.hasAttribute('open')).toBe(true);
    });
    const pushesBeforePop = historyCtrl.pushStateSpy.mock.calls.length;
    expect(pushesBeforePop).toBe(3);

    // Browser Back #1: closes Details dialog FIRST while staying inside Beta Room + preserving draft
    act(() => {
      window.history.back();
    });
    await waitFor(() => {
      expect(detailsDialog.hasAttribute('open')).toBe(false);
    });
    expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
      'Beta Room'
    );
    expect(screen.getByTestId('message-input')).toHaveValue('Draft for Beta');
    // popstate MUST NEVER call pushState
    expect(historyCtrl.pushStateSpy).toHaveBeenCalledTimes(pushesBeforePop);

    // Browser Back #2: navigates from Beta Room back to Home
    act(() => {
      window.history.back();
    });
    await waitFor(() => {
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });
    expect(window.location.search).toBe('');

    // Browser Back #3: navigates from Home back to initial Alpha Room and restores Alpha's draft
    act(() => {
      window.history.back();
    });
    await waitFor(() => {
      expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
        'Alpha Room'
      );
    });
    expect(screen.getByTestId('message-input')).toHaveValue('Draft for Alpha');
    expect(window.location.search).toBe('?room=room-alpha');

    // Browser Forward #1 -> Home, Browser Forward #2 -> Beta Room (with draft intact!)
    act(() => {
      window.history.forward();
    });
    await waitFor(() => {
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });

    act(() => {
      window.history.forward();
    });
    await waitFor(() => {
      expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
        'Beta Room'
      );
    });
    expect(screen.getByTestId('message-input')).toHaveValue('Draft for Beta');
    expect(historyCtrl.pushStateSpy).toHaveBeenCalledTimes(pushesBeforePop);

    // Home item inside header overflow menu returns to Home cleanly
    fireEvent.click(screen.getByTestId('open-header-menu-btn'));
    fireEvent.click(screen.getByTestId('menu-home-btn'));
    await waitFor(() => {
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });

    // Stale/deleted room ID in popstate falls back cleanly to Home via replaceState
    act(() => {
      window.dispatchEvent(
        new PopStateEvent('popstate', {
          state: createNavState(1, 'chat', 'deleted-room-id', null),
        })
      );
    });
    await waitFor(() => {
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });
    expect(window.location.search).toBe('');

    ui.unmount();
  }, 15000);

  it('handles direct URL loading (/?room=<id>) safely without exiting on in-app Back, and cleans invalid ?room= queries', async () => {
    // 1. Direct deep link to Beta Room on mobile viewport
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 390,
    });
    historyCtrl = installControlledHistory('/?room=room-beta');
    vi.stubGlobal(
      'fetch',
      buildMockFetch([
        { id: 'room-alpha', name: 'Alpha Room' },
        { id: 'room-beta', name: 'Beta Room' },
      ])
    );

    const ui1 = render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
        'Beta Room'
      );
    });
    expect(window.location.search).toBe('?room=room-beta');
    expect((historyCtrl.current().state as HorizonHistoryState).depth).toBe(0);

    // Clicking in-app Back at depth 0 must NOT call window.history.back() (would exit tab);
    // instead it navigates to Home ('/')
    fireEvent.click(screen.getByTestId('conversation-back-btn'));
    await waitFor(() => {
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });
    expect(historyCtrl.backSpy).not.toHaveBeenCalled();
    expect(window.location.search).toBe('');
    ui1.unmount();

    // 2. Direct load with nonexistent room ID falls back cleanly to Home on mobile and strips stale query
    historyCtrl.restore();
    historyCtrl = installControlledHistory('/?room=nonexistent-room');
    const ui2 = render(<App />);
    await waitFor(
      () => {
        expect(screen.getAllByText('Alpha Room').length).toBeGreaterThan(0);
      },
      { timeout: 4000 }
    );
    expect(window.location.search).toBe('');
    ui2.unmount();
  });

  it('handles Android Capacitor hardware Back button priority (popover -> dialog -> conversation -> exitApp at root) with single listener cleanup', async () => {
    capacitorState.isNative = true;
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 390,
    });
    const peerKeys = await getOrCreateDeviceKeyPair('nav-peer-key-seed');
    historyCtrl = installControlledHistory('/');
    vi.stubGlobal(
      'fetch',
      buildMockFetch(
        [
          { id: 'room-alpha', name: 'Alpha Room' },
          { id: 'room-beta', name: 'Beta Room' },
        ],
        peerKeys.publicKeyBase64
      )
    );

    const ui = render(<App />);

    await waitFor(
      () => {
        expect(screen.getAllByText('Alpha Room').length).toBeGreaterThan(0);
      },
      { timeout: 4000 }
    );

    // Registered exactly once on native Capacitor platform
    expect(capacitorState.addListenerSpy).toHaveBeenCalledTimes(1);
    expect(capacitorState.addListenerSpy).toHaveBeenCalledWith(
      'backButton',
      expect.any(Function)
    );
    expect(capacitorState.backListeners).toHaveLength(1);

    const triggerAndroidBack = () => {
      act(() => {
        capacitorState.backListeners[0]?.();
      });
    };

    // Open Alpha Room from chat list (mobile)
    fireEvent.click(screen.getAllByText('Alpha Room')[0]);
    await waitFor(() => {
      expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
        'Alpha Room'
      );
      const sidebar = ui.container.querySelector('aside');
      expect(sidebar?.className.split(/\s+/)).toContain('hidden');
    });

    // 1. Open Emoji popover -> Android Back closes popover first
    await waitFor(() => {
      expect(screen.getByTestId('open-emoji-picker-btn')).not.toBeDisabled();
    });
    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('emoji-picker-panel')).toBeInTheDocument();
    });
    triggerAndroidBack();
    await waitFor(() => {
      expect(screen.queryByTestId('emoji-picker-panel')).not.toBeInTheDocument();
    });
    expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
      'Alpha Room'
    );
    expect(capacitorState.exitAppSpy).not.toHaveBeenCalled();

    // 1b. Open header overflow popover -> Android Back closes overflow menu first
    fireEvent.click(screen.getByTestId('open-header-menu-btn'));
    await waitFor(() => {
      expect(
        screen.getByTestId('open-header-menu-btn').getAttribute('aria-expanded')
      ).toBe('true');
    });
    triggerAndroidBack();
    await waitFor(() => {
      expect(
        screen.getByTestId('open-header-menu-btn').getAttribute('aria-expanded')
      ).toBe('false');
    });
    expect(capacitorState.exitAppSpy).not.toHaveBeenCalled();

    // 2. Open Conversation Details modal -> Android Back closes dialog first
    fireEvent.click(screen.getByTestId('open-header-menu-btn'));
    fireEvent.click(screen.getByTestId('open-details-modal-btn'));
    const androidDetailsDialog = screen
      .getByTestId('details-session-id')
      .closest('dialog') as HTMLDialogElement;
    await waitFor(() => {
      expect(androidDetailsDialog.hasAttribute('open')).toBe(true);
    });
    triggerAndroidBack();
    await waitFor(() => {
      expect(androidDetailsDialog.hasAttribute('open')).toBe(false);
    });
    expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
      'Alpha Room'
    );
    expect(capacitorState.exitAppSpy).not.toHaveBeenCalled();

    // 3. Open Delete Conversation confirmation dialog -> Android Back closes confirmation dialog first
    fireEvent.click(screen.getByTestId('open-header-menu-btn'));
    fireEvent.click(screen.getByTestId('open-delete-conversation-btn'));
    const deleteDialog = screen.getByTestId(
      'confirm-delete-conversation-dialog'
    ) as HTMLDialogElement;
    await waitFor(() => {
      expect(deleteDialog.hasAttribute('open')).toBe(true);
    });
    triggerAndroidBack();
    await waitFor(() => {
      expect(deleteDialog.hasAttribute('open')).toBe(false);
    });
    expect(screen.getByTestId('conversation-header-info-btn')).toHaveTextContent(
      'Alpha Room'
    );
    expect(capacitorState.exitAppSpy).not.toHaveBeenCalled();

    // 4. Android Back inside open conversation (no overlays) -> navigates to Home chat list
    triggerAndroidBack();
    await waitFor(() => {
      const sidebar = ui.container.querySelector('aside');
      expect(sidebar?.className.split(/\s+/)).not.toContain('hidden');
      expect(
        screen.queryByTestId('conversation-header-info-btn')
      ).not.toBeInTheDocument();
    });
    expect(capacitorState.exitAppSpy).not.toHaveBeenCalled();

    // 5. Android Back on root Home screen with no overlays open -> calls App.exitApp()
    triggerAndroidBack();
    expect(capacitorState.exitAppSpy).toHaveBeenCalledTimes(1);

    // Unmount cleans up Capacitor backButton listener (no memory leak)
    ui.unmount();
    expect(capacitorState.removeSpy).toHaveBeenCalledTimes(1);
    expect(capacitorState.backListeners).toHaveLength(0);
  }, 15000);

  it('enforces mutually exclusive single-pane mobile layout (never split desktop layout) on 320px/360px screens with 0 rooms, Home, and open conversation', async () => {
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 320,
    });
    historyCtrl = installControlledHistory('/');
    // Case 1: 0 rooms (activeRoom is null) -> <aside> visible, <main> strictly hidden on mobile
    vi.stubGlobal('fetch', buildMockFetch([]));
    const uiEmpty = render(<App />);
    await waitFor(() => {
      expect(screen.getByText('No active channels')).toBeInTheDocument();
    });
    const asideEmpty = uiEmpty.container.querySelector('aside');
    const mainEmpty = uiEmpty.container.querySelector('main');
    expect(asideEmpty).not.toBeNull();
    expect(mainEmpty).not.toBeNull();
    const asideEmptyTokens = asideEmpty!.className.split(/\s+/);
    const mainEmptyTokens = mainEmpty!.className.split(/\s+/);
    expect(asideEmptyTokens).toContain('flex');
    expect(asideEmptyTokens).not.toContain('hidden');
    expect(asideEmptyTokens).toContain('min-w-0');
    expect(mainEmptyTokens).toContain('hidden');
    expect(mainEmptyTokens).toContain('md:flex');
    expect(mainEmptyTokens).not.toContain('flex');
    expect(mainEmptyTokens).toContain('min-w-0');
    uiEmpty.unmount();

    // Case 2: Rooms present on 360px phone -> Home shows sidebar only; opening chat shows main only; Back restores sidebar only
    Object.defineProperty(window, 'innerWidth', {
      configurable: true,
      writable: true,
      value: 360,
    });
    historyCtrl.restore();
    historyCtrl = installControlledHistory('/');
    vi.stubGlobal(
      'fetch',
      buildMockFetch([{ id: 'room-alpha', name: 'Alpha Room' }])
    );
    const uiPhone = render(<App />);
    await waitFor(
      () => {
        expect(screen.getAllByText('Alpha Room').length).toBeGreaterThan(0);
      },
      { timeout: 4000 }
    );
    const asidePhone = uiPhone.container.querySelector('aside')!;
    const mainPhone = uiPhone.container.querySelector('main')!;
    // Initially at Home chat list on mobile
    expect(asidePhone.className.split(/\s+/)).toContain('flex');
    expect(asidePhone.className.split(/\s+/)).not.toContain('hidden');
    expect(mainPhone.className.split(/\s+/)).toContain('hidden');
    expect(mainPhone.className.split(/\s+/)).not.toContain('flex');

    // Open conversation -> sidebar strictly hidden, main strictly visible
    fireEvent.click(screen.getAllByText('Alpha Room')[0]);
    await waitFor(() => {
      expect(asidePhone.className.split(/\s+/)).toContain('hidden');
      expect(asidePhone.className.split(/\s+/)).not.toContain('flex');
      expect(mainPhone.className.split(/\s+/)).toContain('flex');
      expect(mainPhone.className.split(/\s+/)).not.toContain('hidden');
    });

    // Return to Home via Back button -> sidebar strictly visible, main strictly hidden (even with activeRoom === null)
    fireEvent.click(screen.getByTestId('conversation-back-btn'));
    await waitFor(() => {
      expect(asidePhone.className.split(/\s+/)).toContain('flex');
      expect(asidePhone.className.split(/\s+/)).not.toContain('hidden');
      expect(mainPhone.className.split(/\s+/)).toContain('hidden');
      expect(mainPhone.className.split(/\s+/)).not.toContain('flex');
    });

    uiPhone.unmount();
  });
});
