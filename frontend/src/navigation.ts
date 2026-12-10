export type NavModalId =
  | 'profile'
  | 'invite'
  | 'qr_scanner'
  | 'details'
  | 'security'
  | 'delete_everyone'
  | 'delete_room';

export type NavViewId = 'home' | 'chat';

export interface HorizonHistoryState {
  __hcNav: true;
  depth: number;
  view: NavViewId;
  roomId: string | null;
  modal: NavModalId | null;
}

const VALID_ROOM_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const VALID_MODALS: ReadonlySet<string> = new Set<NavModalId>([
  'profile',
  'invite',
  'qr_scanner',
  'details',
  'security',
  'delete_everyone',
  'delete_room',
]);

export function isHorizonHistoryState(
  raw: unknown
): raw is HorizonHistoryState {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Record<string, unknown>;
  if (obj.__hcNav !== true) return false;
  if (typeof obj.depth !== 'number' || !Number.isFinite(obj.depth) || obj.depth < 0) {
    return false;
  }
  if (obj.view !== 'home' && obj.view !== 'chat') return false;
  if (obj.roomId !== null && typeof obj.roomId !== 'string') return false;
  if (
    obj.modal !== null &&
    (typeof obj.modal !== 'string' || !VALID_MODALS.has(obj.modal))
  ) {
    return false;
  }
  return true;
}

export function createNavState(
  depth: number,
  view: NavViewId,
  roomId: string | null,
  modal: NavModalId | null
): HorizonHistoryState {
  const normalizedRoomId =
    view === 'chat' && roomId && VALID_ROOM_ID_RE.test(roomId) ? roomId : null;
  const normalizedView: NavViewId = normalizedRoomId ? 'chat' : 'home';
  return {
    __hcNav: true,
    depth: Math.max(0, Math.floor(depth)),
    view: normalizedView,
    roomId: normalizedRoomId,
    modal,
  };
}

export function isSameNavTarget(
  a: Pick<HorizonHistoryState, 'view' | 'roomId' | 'modal'>,
  b: Pick<HorizonHistoryState, 'view' | 'roomId' | 'modal'>
): boolean {
  return a.view === b.view && a.roomId === b.roomId && a.modal === b.modal;
}

export function parseRoomIdFromLocation(search?: string): string | null {
  try {
    const rawSearch =
      typeof search === 'string'
        ? search
        : typeof window !== 'undefined'
          ? window.location.search
          : '';
    const params = new URLSearchParams(rawSearch);
    const room = params.get('room')?.trim() || '';
    if (room && VALID_ROOM_ID_RE.test(room)) {
      return room;
    }
  } catch {
    // ignore malformed search strings
  }
  return null;
}

export function buildNavUrl(
  view: NavViewId,
  roomId: string | null,
  pathname?: string,
  search?: string
): string {
  const basePath =
    typeof pathname === 'string'
      ? pathname
      : typeof window !== 'undefined'
        ? window.location.pathname || '/'
        : '/';
  const rawSearch =
    typeof search === 'string'
      ? search
      : typeof window !== 'undefined'
        ? window.location.search
        : '';
  const params = new URLSearchParams(rawSearch);
  params.delete('join');
  if (view === 'chat' && roomId && VALID_ROOM_ID_RE.test(roomId)) {
    params.set('room', roomId);
  } else {
    params.delete('room');
  }
  const qs = params.toString();
  return qs ? `${basePath}?${qs}` : basePath;
}

export function buildDocumentTitle(
  view: NavViewId,
  roomTitle: string | null,
  modal: NavModalId | null
): string {
  const modalLabels: Record<NavModalId, string> = {
    profile: 'Identity',
    invite: 'Invite',
    qr_scanner: 'Scan QR Code',
    details: 'Conversation Details',
    security: 'Security',
    delete_everyone: 'Delete Message',
    delete_room: 'Delete Conversation',
  };
  if (modal) {
    return roomTitle && view === 'chat'
      ? `${modalLabels[modal]} • ${roomTitle} • HorizonChat`
      : `${modalLabels[modal]} • HorizonChat`;
  }
  if (view === 'chat' && roomTitle) {
    return `${roomTitle} • HorizonChat`;
  }
  return 'HorizonChat — Anonymous 1-to-1 Messaging';
}
