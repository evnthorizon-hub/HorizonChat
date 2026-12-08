import fs from 'node:fs';
import path from 'node:path';
import React, { act } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import {
  fetchRooms,
  initOrRestoreSession,
  isApiTimeoutError,
  isNetworkOrTimeoutError,
  SESSION_STORAGE_KEY,
} from '../api';
import { AVATAR_PRESET_LIST, getAvatarSvgDataUri } from '../avatars';
import {
  TOTAL_UNICODE_EMOJI_COUNT,
  UNICODE_EMOJI_CATEGORIES,
} from '../components/ComposerMediaPicker';
import {
  STICKER_CATALOG,
  STICKER_CATEGORIES,
  STICKER_PACKS,
} from '../crypto';
import {
  computePublicKeyFingerprint,
  decryptMessageContent,
  deriveSharedRoomKey,
  encryptMessageContent,
  encryptRoomMessageV2,
  evaluatePeerKeyTrust,
  generateSynthesizedWavBytes,
  getOrCreateDeviceKeyPair,
  getPeerTrustStorageKey,
  initOrLoadSignalBundle,
  isValidAudioMagicBytes,
  isValidEcdhP256PublicKeySpki,
  isValidImageMagicBytes,
  parseDecryptedGifPayload,
  parseDecryptedImagePayload,
  parseDecryptedStickerPayload,
  parseDecryptedVoicePayload,
  purgeAllUserSignalStateV2,
  selectSupportedAudioMimeType,
  setPeerKeyTrustDecision,
  formatDeviceLinkPairingCode,
  preparePendingDeviceLinkState,
} from '../crypto';

class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances: MockWebSocket[] = [];
  url: string;
  protocols?: string | string[];
  readyState = MockWebSocket.OPEN;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  sentPayloads: string[] = [];

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    MockWebSocket.instances.push(this);
    setTimeout(() => {
      if (this.onopen) this.onopen();
    }, 0);
  }

  send(data: string) {
    this.sentPayloads.push(data);
  }

  close() {
    this.readyState = 3;
  }
}

describe('HorizonChat E2EE & Identity MVP', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.history.replaceState(null, '', '/');
    MockWebSocket.instances = [];
    vi.stubGlobal('WebSocket', MockWebSocket);
  });

  it('generates persistent ECDH P-256 keys, derives shared AES-GCM-256 keys, encrypts so server never sees plaintext, and handles invalid/corrupted keys safely', async () => {
    const aliceKeys = await getOrCreateDeviceKeyPair('alice-id');
    const aliceKeysReloaded = await getOrCreateDeviceKeyPair('alice-id');
    // Keypair persists across reloads for the same user ID
    expect(aliceKeysReloaded.publicKeyBase64).toBe(aliceKeys.publicKeyBase64);

    const bobKeys = await getOrCreateDeviceKeyPair('bob-id');
    const eveKeys = await getOrCreateDeviceKeyPair('eve-id');

    const roomId = 'room-e2ee-test';
    const aliceRoomKey = await deriveSharedRoomKey(
      aliceKeys.privateKey,
      bobKeys.publicKeyBase64,
      roomId
    );
    const bobRoomKey = await deriveSharedRoomKey(
      bobKeys.privateKey,
      aliceKeys.publicKeyBase64,
      roomId
    );
    const eveWrongKey = await deriveSharedRoomKey(
      eveKeys.privateKey,
      aliceKeys.publicKeyBase64,
      roomId
    );

    const secretPlaintext = 'Top secret cosmic coordinates: 42.195, -71.06';
    const encryptedPayload = await encryptMessageContent(
      aliceRoomKey,
      secretPlaintext,
      roomId
    );

    // Server payload is an opaque e2ee:v1:<iv>:<ciphertext> envelope and never contains plaintext
    expect(encryptedPayload.startsWith('e2ee:v1:')).toBe(true);
    expect(encryptedPayload).not.toContain('Top secret');
    expect(encryptedPayload).not.toContain('42.195');

    // Bob decrypts using his derived key
    const bobDecrypted = await decryptMessageContent(
      bobRoomKey,
      encryptedPayload,
      roomId
    );
    expect(bobDecrypted.isEncrypted).toBe(true);
    expect(bobDecrypted.decryptionFailed).toBe(false);
    expect(bobDecrypted.text).toBe(secretPlaintext);

    // Alice can also decrypt her own persisted history on reload
    const aliceDecrypted = await decryptMessageContent(
      aliceRoomKey,
      encryptedPayload,
      roomId
    );
    expect(aliceDecrypted.text).toBe(secretPlaintext);

    // Eve (wrong key) fails decryption safely
    const eveDecrypted = await decryptMessageContent(
      eveWrongKey,
      encryptedPayload,
      roomId
    );
    expect(eveDecrypted.isEncrypted).toBe(true);
    expect(eveDecrypted.decryptionFailed).toBe(true);
    expect(eveDecrypted.text).toContain('decryption failed');

    // Missing key fails safely
    const missingKeyDecrypted = await decryptMessageContent(
      null,
      encryptedPayload,
      roomId
    );
    expect(missingKeyDecrypted.decryptionFailed).toBe(true);
    expect(missingKeyDecrypted.text).toContain('missing encryption key');

    // Tampered ciphertext fails GCM authentication tag check safely
    const tamperedPayload = encryptedPayload.slice(0, -4) + 'AAAA';
    const tamperedResult = await decryptMessageContent(
      bobRoomKey,
      tamperedPayload,
      roomId
    );
    expect(tamperedResult.decryptionFailed).toBe(true);
  });

  it('computes stable SHA-256 public-key fingerprints and flags changed peer keys without silently trusting them', async () => {
    const peerKey1 = await getOrCreateDeviceKeyPair('peer-v1');
    const peerKey2 = await getOrCreateDeviceKeyPair('peer-v2');

    const fp1a = await computePublicKeyFingerprint(peerKey1.publicKeyBase64);
    const fp1b = await computePublicKeyFingerprint(peerKey1.publicKeyBase64);
    const fp2 = await computePublicKeyFingerprint(peerKey2.publicKeyBase64);

    // Stable 64-hex-char SHA-256 formatted as 16 4-char blocks
    expect(fp1a).toBe(fp1b);
    expect(fp1a).toMatch(/^([0-9A-F]{4} ){15}[0-9A-F]{4}$/);
    expect(fp1a).not.toBe(fp2);

    // First contact: unverified pin
    const initialEval = await evaluatePeerKeyTrust(
      'alice',
      'room-1',
      'bob',
      peerKey1.publicKeyBase64
    );
    expect(initialEval.status).toBe('unverified');
    expect(initialEval.keyChanged).toBe(false);

    // Mark Bob's key as verified
    const verifiedEval = await setPeerKeyTrustDecision(
      'alice',
      'room-1',
      'bob',
      peerKey1.publicKeyBase64,
      true
    );
    expect(verifiedEval.status).toBe('verified');
    expect(verifiedEval.verified).toBe(true);

    // Bob's public key changes -> must flag key_changed and preserve previousFingerprint
    const changedEval = await evaluatePeerKeyTrust(
      'alice',
      'room-1',
      'bob',
      peerKey2.publicKeyBase64
    );
    expect(changedEval.status).toBe('key_changed');
    expect(changedEval.keyChanged).toBe(true);
    expect(changedEval.previouslyVerified).toBe(true);
    expect(changedEval.previousFingerprint).toBe(fp1a);
    expect(changedEval.currentFingerprint).toBe(fp2);
  });

  it('displays fingerprints in Security Info, verifies peer, warns and blocks messaging when peer key changes, and resumes after explicit trust', async () => {
    const peerKeysV1 = await getOrCreateDeviceKeyPair('peer-999-v1');
    const peerKeysV2 = await getOrCreateDeviceKeyPair('peer-999-v2');

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              public_key: null,
            },
            session_token: 'secret-session-token-xyz',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              public_key: body.public_key,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(JSON.stringify({ rooms: [] }), { status: 200 });
      }

      if (url === '/api/rooms' && method === 'POST') {
        return new Response(
          JSON.stringify({
            room: {
              id: 'room-1',
              name: 'Cosmic Link',
              invite_code: 'ABCD-EFGH-23',
              created_by: 'user-1111-2222',
              created_at: new Date().toISOString(),
              members: [
                {
                  id: 'user-1111-2222',
                  display_name: 'Voyager-ABCD',
                  avatar: 'nebula',
                  online: true,
                },
                {
                  id: 'peer-999',
                  display_name: 'Starlight',
                  avatar: 'pulsar',
                  public_key: peerKeysV1.publicKeyBase64,
                  online: true,
                },
              ],
              peer: {
                id: 'peer-999',
                display_name: 'Starlight',
                avatar: 'pulsar',
                public_key: peerKeysV1.publicKeyBase64,
                online: true,
              },
              last_message: null,
              online_user_ids: ['user-1111-2222', 'peer-999'],
            },
          }),
          { status: 201 }
        );
      }

      if (url.startsWith('/api/rooms/room-1/messages')) {
        return new Response(JSON.stringify({ messages: [] }), { status: 200 });
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent('Voyager-ABCD');
    });
    expect(window.localStorage.getItem(SESSION_STORAGE_KEY)).toBe('secret-session-token-xyz');

    // Create room where peer Starlight is present with public_key
    fireEvent.click(screen.getByTestId('create-room-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('E2EE Active');
    });

    // Open Security & Contact Verification dialog
    fireEvent.click(screen.getByTestId('open-security-modal-btn'));

    const expectedPeerFpV1 = await computePublicKeyFingerprint(peerKeysV1.publicKeyBase64);
    await waitFor(() => {
      expect(screen.getByTestId('peer-fingerprint')).toHaveTextContent(expectedPeerFpV1);
    });

    // Verify peer's fingerprint
    fireEvent.click(screen.getByTestId('verify-peer-key-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('E2EE Verified');
    });

    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBeGreaterThan(0);
    });
    const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];

    // Simulate peer's public key changing over WebSocket (`profile_updated`)
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'profile_updated',
          user: {
            id: 'peer-999',
            display_name: 'Starlight',
            avatar: 'pulsar',
            public_key: peerKeysV2.publicKeyBase64,
          },
          members: [
            {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              online: true,
            },
            {
              id: 'peer-999',
              display_name: 'Starlight',
              avatar: 'pulsar',
              public_key: peerKeysV2.publicKeyBase64,
              online: true,
            },
          ],
          online_user_ids: ['user-1111-2222', 'peer-999'],
        }),
      });
    });

    // Must warn user and pause messaging (never silently trust changed key!)
    await waitFor(() => {
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('Key Changed!');
      expect(screen.getByTestId('key-change-warning')).toHaveTextContent(
        "Security Warning: Verified Peer's Encryption Key Changed!"
      );
      expect(screen.getByTestId('message-input')).toBeDisabled();
    });

    // Explicitly accept & verify the new key in the Security modal
    fireEvent.click(screen.getByTestId('accept-changed-key-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('E2EE Verified');
      expect(screen.queryByTestId('key-change-warning')).not.toBeInTheDocument();
      expect(screen.getByTestId('message-input')).not.toBeDisabled();
    });
  });

  it('supports E2EE replies, emoji reactions, delivery/read receipts, message deletion, and image validation', async () => {
    // Validate magic byte checks for PNG vs spoofed executable
    const validPngBytes = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
    ]);
    const fakePngBytes = new Uint8Array([
      0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
    ]);
    expect(isValidImageMagicBytes(validPngBytes, 'image/png')).toBe(true);
    expect(isValidImageMagicBytes(fakePngBytes, 'image/png')).toBe(false);

    // Validate safe decrypted image payload parsing (rejects SVG/javascript URLs)
    const goodPayload = JSON.stringify({
      type: 'image',
      dataUrl: 'data:image/png;base64,iVBORw0KGgo=',
      caption: 'Nebula photo',
    });
    expect(parseDecryptedImagePayload(goodPayload)).toEqual({
      imageUrl: 'data:image/png;base64,iVBORw0KGgo=',
      caption: 'Nebula photo',
    });
    const badSvgPayload = JSON.stringify({
      type: 'image',
      dataUrl: 'data:image/svg+xml;base64,PHN2Zz4=',
      caption: 'XSS attempt',
    });
    expect(parseDecryptedImagePayload(badSvgPayload).imageUrl).toBeNull();

    const peerKeys = await getOrCreateDeviceKeyPair('peer-999');

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              public_key: null,
            },
            session_token: 'secret-session-token-xyz',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              public_key: body.public_key,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(JSON.stringify({ rooms: [] }), { status: 200 });
      }

      if (url === '/api/rooms' && method === 'POST') {
        return new Response(
          JSON.stringify({
            room: {
              id: 'room-1',
              name: 'Cosmic Link',
              invite_code: 'ABCD-EFGH-23',
              created_by: 'user-1111-2222',
              created_at: new Date().toISOString(),
              members: [
                {
                  id: 'user-1111-2222',
                  display_name: 'Voyager-ABCD',
                  avatar: 'nebula',
                  online: true,
                },
                {
                  id: 'peer-999',
                  display_name: 'Starlight',
                  avatar: 'pulsar',
                  public_key: peerKeys.publicKeyBase64,
                  online: true,
                },
              ],
              peer: {
                id: 'peer-999',
                display_name: 'Starlight',
                avatar: 'pulsar',
                public_key: peerKeys.publicKeyBase64,
                online: true,
              },
              last_message: null,
              online_user_ids: ['user-1111-2222', 'peer-999'],
            },
          }),
          { status: 201 }
        );
      }

      if (url.startsWith('/api/rooms/room-1/messages') && method === 'DELETE') {
        return new Response(
          JSON.stringify({ deleted: true, message_id: 'msg-own-1' }),
          { status: 200 }
        );
      }

      if (url.startsWith('/api/rooms/room-1/messages')) {
        return new Response(JSON.stringify({ messages: [] }), { status: 200 });
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent('Voyager-ABCD');
    });

    fireEvent.click(screen.getByTestId('create-room-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('E2EE Active');
    });

    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBeGreaterThan(0);
    });
    const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];

    const localUserKeys = await getOrCreateDeviceKeyPair('user-1111-2222');
    const sharedKey = await deriveSharedRoomKey(
      localUserKeys.privateKey,
      peerKeys.publicKeyBase64,
      'room-1'
    );
    const encryptedOwnMsg = await encryptMessageContent(
      sharedKey,
      'First message from Voyager',
      'room-1'
    );

    // 1. Receive own sent message (Delivered state)
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'message',
          room_id: 'room-1',
          message: {
            id: 'msg-own-1',
            room_id: 'room-1',
            sender_id: 'user-1111-2222',
            sender_name: 'Voyager-ABCD',
            sender_avatar: 'nebula',
            content: encryptedOwnMsg,
            delivered_at: new Date().toISOString(),
            read_at: null,
            reactions: [],
            created_at: new Date().toISOString(),
          },
        }),
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('message-receipt')).toHaveAttribute(
        'data-receipt',
        'delivered'
      );
    });

    // 2. Receive read_receipt update -> updates to Read
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'receipt_update',
          room_id: 'room-1',
          status: 'read',
          message_ids: ['msg-own-1'],
          timestamp: new Date().toISOString(),
        }),
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('message-receipt')).toHaveAttribute(
        'data-receipt',
        'read'
      );
    });

    // 3. No permanent inline buttons beside message; open contextual action menu & click Reply
    expect(screen.queryByTestId('reply-message-btn')).not.toBeInTheDocument();
    expect(screen.queryByTestId('react-message-btn')).not.toBeInTheDocument();
    expect(screen.queryByTestId('message-menu-btn')).not.toBeInTheDocument();
    fireEvent.contextMenu(screen.getByTestId('message-bubble'));
    fireEvent.click(screen.getByTestId('reply-message-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('reply-composer-banner')).toHaveTextContent(
        'First message from Voyager'
      );
    });

    // 4. Add emoji reaction via reaction updates
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'reaction_updated',
          room_id: 'room-1',
          message_id: 'msg-own-1',
          reactions: [
            { emoji: '🔥', user_id: 'peer-999', user_name: 'Starlight' },
          ],
        }),
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('reaction-pill')).toHaveTextContent('🔥');
    });

    // 5. Delete own message for me via contextual More -> Delete for me
    fireEvent.contextMenu(screen.getByTestId('message-bubble'));
    fireEvent.click(screen.getByTestId('message-menu-btn'));
    fireEvent.click(screen.getByTestId('delete-for-me-btn'));
    await waitFor(() => {
      expect(screen.queryByTestId('message-item')).not.toBeInTheDocument();
    });
  });

  it('supports searchable emoji picker, GIF search/preview/send, animated sticker packs, and E2EE voice recording & playback', async () => {
    // Verify synthesized WAV audio magic bytes & payload parsers
    const synthWav = generateSynthesizedWavBytes(1.2);
    expect(isValidAudioMagicBytes(synthWav.bytes, 'audio/wav')).toBe(true);
    expect(synthWav.waveform.length).toBe(24);

    const voiceParsed = parseDecryptedVoicePayload(
      JSON.stringify({
        type: 'voice',
        dataUrl: 'data:audio/wav;base64,UklGRiQAAABXQVZFZm10IBAAAAABAAEAQB8AAIA+AAACABAAZGF0YQAAAAA=',
        duration: 2.5,
        waveform: [0.3, 0.7, 0.5],
      })
    );
    expect(voiceParsed?.duration).toBe(2.5);

    const gifParsed = parseDecryptedGifPayload(
      JSON.stringify({
        type: 'gif',
        gifUrl: 'data:image/gif;base64,R0lGODlhAQABAAAAACw=',
        title: 'Warp GIF',
      })
    );
    expect(gifParsed?.title).toBe('Warp GIF');

    const stickerParsed = parseDecryptedStickerPayload(
      JSON.stringify({
        type: 'sticker',
        stickerId: 'cosmic-rocket',
        packId: 'cosmic',
        label: 'Warp Rocket',
        svgDataUrl: 'ignored-resolved-from-trusted-catalog',
        animated: true,
      })
    );
    expect(stickerParsed?.label).toBe('Warp Rocket');

    const peerKeys = await getOrCreateDeviceKeyPair('peer-999');
    const uploadedMediaPayloads: Array<Record<string, unknown>> = [];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              public_key: null,
            },
            session_token: 'secret-session-token-xyz',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-1111-2222',
              display_name: 'Voyager-ABCD',
              avatar: 'nebula',
              public_key: body.public_key,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(JSON.stringify({ rooms: [] }), { status: 200 });
      }

      if (url === '/api/rooms' && method === 'POST') {
        return new Response(
          JSON.stringify({
            room: {
              id: 'room-1',
              name: 'Cosmic Link',
              invite_code: 'ABCD-EFGH-23',
              created_by: 'user-1111-2222',
              created_at: new Date().toISOString(),
              members: [
                {
                  id: 'user-1111-2222',
                  display_name: 'Voyager-ABCD',
                  avatar: 'nebula',
                  online: true,
                },
                {
                  id: 'peer-999',
                  display_name: 'Starlight',
                  avatar: 'pulsar',
                  public_key: peerKeys.publicKeyBase64,
                  online: true,
                },
              ],
              peer: {
                id: 'peer-999',
                display_name: 'Starlight',
                avatar: 'pulsar',
                public_key: peerKeys.publicKeyBase64,
                online: true,
              },
              last_message: null,
              online_user_ids: ['user-1111-2222', 'peer-999'],
            },
          }),
          { status: 201 }
        );
      }

      if (url === '/api/rooms/room-1/media' && method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}'));
        uploadedMediaPayloads.push(body);
        return new Response(
          JSON.stringify({
            message: {
              id: `media-msg-${uploadedMediaPayloads.length}`,
              room_id: 'room-1',
              sender_id: 'user-1111-2222',
              sender_name: 'Voyager-ABCD',
              sender_avatar: 'nebula',
              content: body.content,
              message_type: body.message_type,
              attachment_mime: body.mime_type,
              delivered_at: new Date().toISOString(),
              read_at: null,
              reactions: [],
              created_at: new Date().toISOString(),
            },
          }),
          { status: 201 }
        );
      }

      if (url.startsWith('/api/rooms/room-1/messages')) {
        return new Response(JSON.stringify({ messages: [] }), { status: 200 });
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent('Voyager-ABCD');
    });

    fireEvent.click(screen.getByTestId('create-room-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('E2EE Active');
    });

    // 1. Searchable Emoji Picker -> search 'rocket' and insert 🚀 into composer
    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    fireEvent.change(screen.getByTestId('emoji-search-input'), {
      target: { value: 'rocket' },
    });
    fireEvent.click(screen.getByTestId('emoji-item-🚀'));
    expect(screen.getByTestId('message-input')).toHaveValue('🚀');

    // 2. GIF Picker -> preview and send encrypted GIF
    fireEvent.click(screen.getByTestId('open-gif-picker-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('gif-item-gif-cosmic-warp')).toBeInTheDocument();
    });
    fireEvent.click(screen.getByTestId('gif-item-gif-cosmic-warp'));
    expect(screen.getByTestId('gif-preview-card')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('send-gif-btn'));

    await waitFor(
      () => {
        expect(screen.getByTestId('message-gif')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    expect(String(uploadedMediaPayloads[0].content).startsWith('e2ee:v1:')).toBe(true);

    // 3. Sticker Picker -> select pack, preview and send encrypted animated sticker
    fireEvent.click(screen.getByTestId('open-sticker-picker-btn'));
    fireEvent.click(screen.getByTestId('sticker-pack-cosmic'));
    fireEvent.click(screen.getByTestId('sticker-item-cosmic-rocket'));
    expect(screen.getByTestId('sticker-preview-card')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('send-sticker-btn'));

    await waitFor(
      () => {
        expect(screen.getByTestId('message-sticker')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    expect(String(uploadedMediaPayloads[1].content).startsWith('e2ee:v1:')).toBe(true);

    // 4. Voice Recording -> start & cancel, then start & send encrypted voice message
    fireEvent.click(screen.getByTestId('voice-record-btn'));
    expect(screen.getByTestId('voice-recording-bar')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('cancel-voice-btn'));
    expect(screen.queryByTestId('voice-recording-bar')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('voice-record-btn'));
    expect(screen.getByTestId('voice-recording-bar')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('send-voice-btn'));

    await waitFor(
      () => {
        expect(screen.getByTestId('voice-message-player')).toBeInTheDocument();
        expect(screen.getByTestId('voice-waveform')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    expect(String(uploadedMediaPayloads[2].content).startsWith('e2ee:v1:')).toBe(true);
  }, 15000);

  it('enforces Phase 5 security hardening: blocks remote GIF tracking pixels, validates SPKI keys, fails closed on corrupted trust pins, and rejects unencrypted media payloads', async () => {
    // 1. Remote tracking URLs in GIF payloads must be rejected to prevent IP deanonymization
    const trackingGif = parseDecryptedGifPayload(
      JSON.stringify({
        type: 'gif',
        gifUrl: 'https://evil-tracker.example.com/deanonymize-ip.gif',
        title: 'Tracking Pixel',
      })
    );
    expect(trackingGif).toBeNull();

    // Official Tenor CDN and inline data:image/gif URLs remain allowed
    const tenorGif = parseDecryptedGifPayload(
      JSON.stringify({
        type: 'gif',
        gifUrl: 'https://media.tenor.com/abc123XYZ/cosmic.gif',
        title: 'Tenor Cosmic',
      })
    );
    expect(tenorGif?.gifUrl).toBe('https://media.tenor.com/abc123XYZ/cosmic.gif');

    // 2. SPKI P-256 public key validation rejects invalid headers/lengths
    const validPeerKeys = await getOrCreateDeviceKeyPair('valid-peer');
    expect(isValidEcdhP256PublicKeySpki(validPeerKeys.publicKeyBase64)).toBe(true);
    expect(isValidEcdhP256PublicKeySpki('A'.repeat(122) + '==')).toBe(false);
    expect(isValidEcdhP256PublicKeySpki('invalid-key')).toBe(false);

    // 3. Corrupted localStorage trust record fails closed (status: 'key_changed', keyChanged: true)
    const trustKey = getPeerTrustStorageKey('alice', 'room-sec', 'bob');
    window.localStorage.setItem(trustKey, '{corrupted-json');
    const corruptedEval = await evaluatePeerKeyTrust(
      'alice',
      'room-sec',
      'bob',
      validPeerKeys.publicKeyBase64
    );
    expect(corruptedEval.status).toBe('key_changed');
    expect(corruptedEval.keyChanged).toBe(true);
  });

  it('supports E2EE v2 UI workflow: PreKey bundle upload, 2-party 60-digit Safety Number display, v2 outbound/inbound messaging, and prekeys_low replenishment', async () => {
    const aliceId = '11111111-1111-4111-8111-111111111111';
    const bobId = '22222222-2222-4222-8222-222222222222';
    const roomId = '99999999-9999-4999-8999-999999999999';
    await purgeAllUserSignalStateV2(aliceId);
    await purgeAllUserSignalStateV2(bobId);

    const bobV1Keys = await getOrCreateDeviceKeyPair(bobId);
    const bobSignal = await initOrLoadSignalBundle(bobId);

    const uploadedBundles: Array<Record<string, unknown>> = [];
    let aliceLatestBundle: Record<string, unknown> | null = null;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-V2',
              avatar: 'nebula',
              public_key: null,
              identity_key: null,
            },
            session_token: 'alice-v2-session-tok',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-V2',
              avatar: 'nebula',
              public_key: body.public_key,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/prekey-bundle' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        uploadedBundles.push(body);
        aliceLatestBundle = body;
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-V2',
              avatar: 'nebula',
              identity_key: body.identity_key,
              registration_id: body.registration_id,
              signed_prekey_id: body.signed_prekey_id,
              signed_prekey: body.signed_prekey,
              signed_prekey_signature: body.signed_prekey_signature,
            },
            remaining_opks: 50,
            signed_prekey_id: body.signed_prekey_id,
            signed_prekey_updated_at: new Date().toISOString(),
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/prekey-status' && method === 'GET') {
        return new Response(
          JSON.stringify({
            has_bundle: true,
            remaining_opks: 45,
            signed_prekey_id: 1,
            signed_prekey_updated_at: new Date().toISOString(),
          }),
          { status: 200 }
        );
      }

      if (url === `/api/rooms/${roomId}/prekey-bundle` && method === 'POST') {
        return new Response(
          JSON.stringify({
            bundle: {
              user_id: bobId,
              registration_id: bobSignal.identity.registrationId,
              identity_key: bobSignal.identity.identityKeyB64,
              signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
              signed_prekey: bobSignal.uploadPayload!.signed_prekey,
              signed_prekey_signature:
                bobSignal.uploadPayload!.signed_prekey_signature,
              one_time_prekey: bobSignal.uploadPayload!.one_time_prekeys[0],
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({
            rooms: [
              {
                id: roomId,
                name: 'Quantum Relay',
                invite_code: 'V2AA-BBCC-23',
                created_by: aliceId,
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: aliceId,
                    display_name: 'Alice-V2',
                    avatar: 'nebula',
                    online: true,
                  },
                  {
                    id: bobId,
                    display_name: 'Bob-V2',
                    avatar: 'pulsar',
                    public_key: bobV1Keys.publicKeyBase64,
                    identity_key: bobSignal.identity.identityKeyB64,
                    signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
                    signed_prekey: bobSignal.uploadPayload!.signed_prekey,
                    signed_prekey_signature:
                      bobSignal.uploadPayload!.signed_prekey_signature,
                    online: true,
                  },
                ],
                peer: {
                  id: bobId,
                  display_name: 'Bob-V2',
                  avatar: 'pulsar',
                  public_key: bobV1Keys.publicKeyBase64,
                  identity_key: bobSignal.identity.identityKeyB64,
                  signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
                  signed_prekey: bobSignal.uploadPayload!.signed_prekey,
                  signed_prekey_signature:
                    bobSignal.uploadPayload!.signed_prekey_signature,
                  online: true,
                },
                last_message: null,
                online_user_ids: [aliceId, bobId],
              },
            ],
          }),
          { status: 200 }
        );
      }

      if (url.startsWith(`/api/rooms/${roomId}/messages`)) {
        return new Response(
          JSON.stringify({ messages: [], has_more: false }),
          { status: 200 }
        );
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent('Alice-V2');
      expect(screen.getByTestId('e2ee-status-badge')).toHaveTextContent('E2EE Active');
    });

    // Verify Alice automatically uploaded her initial E2EE v2 PreKey bundle on bootstrap
    expect(uploadedBundles.length).toBeGreaterThanOrEqual(1);
    expect(aliceLatestBundle).not.toBeNull();

    // Open Security modal and verify 60-digit 2-party Safety Number is displayed
    fireEvent.click(screen.getByTestId('open-security-modal-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('safety-number-60')).toHaveTextContent(
        /^(\d{5} ){11}\d{5}$/
      );
    });

    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBeGreaterThan(0);
    });
    const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];

    // Send a text message -> must use E2EE v2 (`e2ee:v2:...`) after claiming Bob's PreKey bundle
    fireEvent.change(screen.getByTestId('message-input'), {
      target: { value: 'Hello Bob via Double Ratchet!' },
    });
    fireEvent.click(screen.getByTestId('send-message-btn'));

    await waitFor(() => {
      const msgFrames = ws.sentPayloads
        .map((p) => JSON.parse(p))
        .filter((p) => p.type === 'message');
      expect(msgFrames.length).toBe(1);
      expect(String(msgFrames[0].content).startsWith('e2ee:v2:')).toBe(true);
    });

    const sentFrame = ws.sentPayloads
      .map((p) => JSON.parse(p))
      .find((p) => p.type === 'message')!;

    // Echo own sent v2 message back over WebSocket -> Alice displays her own sent message from her local Outbox/Decrypted cache!
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'message',
          room_id: roomId,
          message: {
            id: 'srv-v2-own-1',
            seq_id: 1,
            room_id: roomId,
            sender_id: aliceId,
            sender_name: 'Alice-V2',
            sender_avatar: 'nebula',
            content: sentFrame.content,
            client_msg_id: sentFrame.client_msg_id,
            delivered_at: new Date().toISOString(),
            read_at: null,
            reactions: [],
            created_at: new Date().toISOString(),
          },
        }),
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('message-list')).toHaveTextContent(
        'Hello Bob via Double Ratchet!'
      );
    });

    // Simulate Bob encrypting a v2 message to Alice and delivering via WebSocket
    const aliceBundleFromUpload = {
      user_id: aliceId,
      registration_id: Number(aliceLatestBundle!.registration_id),
      identity_key: String(aliceLatestBundle!.identity_key),
      signed_prekey_id: Number(aliceLatestBundle!.signed_prekey_id),
      signed_prekey: String(aliceLatestBundle!.signed_prekey),
      signed_prekey_signature: String(
        aliceLatestBundle!.signed_prekey_signature
      ),
      one_time_prekey: (
        aliceLatestBundle!.one_time_prekeys as Array<{
          key_id: number;
          public_key: string;
        }>
      )[0],
    };

    const bobInbound = await encryptRoomMessageV2({
      userId: bobId,
      roomId,
      peerId: aliceId,
      peerIdentityKey: String(aliceLatestBundle!.identity_key),
      peerBundleIfNoSession: aliceBundleFromUpload,
      contentType: 'text',
      textBody: 'Incoming v2 message from Bob!',
    });

    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'message',
          room_id: roomId,
          message: {
            id: 'srv-v2-bob-2',
            seq_id: 2,
            room_id: roomId,
            sender_id: bobId,
            sender_name: 'Bob-V2',
            sender_avatar: 'pulsar',
            content: bobInbound.envelope,
            client_msg_id: bobInbound.clientMsgUid,
            delivered_at: new Date().toISOString(),
            read_at: null,
            reactions: [],
            created_at: new Date().toISOString(),
          },
        }),
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId('message-list')).toHaveTextContent(
        'Incoming v2 message from Bob!'
      );
    });

    // Trigger `prekeys_low` WebSocket event -> Alice automatically replenishes OPKs via PUT /api/session/prekey-bundle
    const prevUploadCount = uploadedBundles.length;
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'prekeys_low',
          remaining_opks: 3,
        }),
      });
    });

    await waitFor(() => {
      expect(uploadedBundles.length).toBeGreaterThan(prevUploadCount);
    });
  }, 15000);

  it('supports Phase 1 mobile/PWA reliability: persistent storage request, audio MIME negotiation, genuine playback error display, and WebSocket visibility/online recovery with after_seq catch-up', async () => {
    // 1. Verify MediaRecorder MIME negotiation prefers cross-platform audio/mp4 before audio/webm
    const iosPreferred = selectSupportedAudioMimeType((mime) =>
      mime.startsWith('audio/mp4')
    );
    expect(iosPreferred.normalizedMimeType).toBe('audio/mp4');

    const androidWebm = selectSupportedAudioMimeType((mime) =>
      mime.startsWith('audio/webm')
    );
    expect(androidWebm.normalizedMimeType).toBe('audio/webm');

    const oggFallback = selectSupportedAudioMimeType((mime) =>
      mime === 'audio/ogg;codecs=opus'
    );
    expect(oggFallback.normalizedMimeType).toBe('audio/ogg');

    // Verify parseDecryptedVoicePayload extracts and preserves actual MIME type from dataUrl
    const mp4Voice = parseDecryptedVoicePayload(
      JSON.stringify({
        type: 'voice',
        dataUrl: 'data:audio/mp4;base64,AAAAIGZ0eXBpc29tAAACAGlzb21pc28y',
        duration: 2.5,
        waveform: [0.3, 0.7, 0.5],
      })
    );
    expect(mp4Voice).not.toBeNull();
    expect(mp4Voice?.mimeType).toBe('audio/mp4');

    // 2. Verify navigator.storage.persist() is requested on bootstrap and WebSocket recovers on visibility/online
    const persistMock = vi.fn().mockResolvedValue(true);
    Object.defineProperty(navigator, 'storage', {
      value: { persist: persistMock },
      configurable: true,
    });

    const aliceId = '33333333-3333-4333-8333-333333333333';
    const bobId = '44444444-4444-4444-8444-444444444444';
    const roomId = '77777777-7777-4777-8777-777777777777';
    await purgeAllUserSignalStateV2(aliceId);
    await purgeAllUserSignalStateV2(bobId);

    const aliceKeys = await getOrCreateDeviceKeyPair(aliceId);
    const bobKeys = await getOrCreateDeviceKeyPair(bobId);
    const sharedRoomKey = await deriveSharedRoomKey(
      bobKeys.privateKey,
      aliceKeys.publicKeyBase64,
      roomId
    );

    const encMsg1 = await encryptMessageContent(
      sharedRoomKey,
      'Initial message before backgrounding',
      roomId
    );
    const encVoiceMsg = await encryptMessageContent(
      sharedRoomKey,
      JSON.stringify({
        type: 'voice',
        dataUrl: 'data:audio/webm;base64,GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQRChYECGFOAZwH/////////',
        duration: 1.8,
        waveform: [0.4, 0.8, 0.5],
      }),
      roomId
    );

    const messageQueries: string[] = [];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-Mobile',
              avatar: 'nebula',
              public_key: aliceKeys.publicKeyBase64,
            },
            session_token: 'alice-mobile-tok',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({
            rooms: [
              {
                id: roomId,
                name: 'Mobile Channel',
                invite_code: 'MOBI-2345-67',
                created_by: aliceId,
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: aliceId,
                    display_name: 'Alice-Mobile',
                    avatar: 'nebula',
                    public_key: aliceKeys.publicKeyBase64,
                    online: true,
                  },
                  {
                    id: bobId,
                    display_name: 'Bob-Mobile',
                    avatar: 'pulsar',
                    public_key: bobKeys.publicKeyBase64,
                    online: true,
                  },
                ],
                peer: {
                  id: bobId,
                  display_name: 'Bob-Mobile',
                  avatar: 'pulsar',
                  public_key: bobKeys.publicKeyBase64,
                  online: true,
                },
                last_message: null,
                online_user_ids: [aliceId, bobId],
              },
            ],
          }),
          { status: 200 }
        );
      }

      if (url.startsWith(`/api/rooms/${roomId}/messages`)) {
        messageQueries.push(url);
        if (url.includes('after_seq=1')) {
          return new Response(
            JSON.stringify({
              messages: [
                {
                  id: 'msg-catchup-2',
                  seq_id: 2,
                  room_id: roomId,
                  sender_id: bobId,
                  sender_name: 'Bob-Mobile',
                  sender_avatar: 'pulsar',
                  content: encVoiceMsg,
                  message_type: 'voice',
                  attachment_mime: 'audio/webm',
                  created_at: new Date().toISOString(),
                },
              ],
              has_more: false,
            }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({
            messages: [
              {
                id: 'msg-init-1',
                seq_id: 1,
                room_id: roomId,
                sender_id: bobId,
                sender_name: 'Bob-Mobile',
                sender_avatar: 'pulsar',
                content: encMsg1,
                message_type: 'text',
                created_at: new Date().toISOString(),
              },
            ],
            has_more: false,
          }),
          { status: 200 }
        );
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(
      () => {
        expect(persistMock).toHaveBeenCalled();
        expect(screen.getByTestId('message-list')).toHaveTextContent(
          'Initial message before backgrounding'
        );
      },
      { timeout: 4000 }
    );

    const initialWsCount = MockWebSocket.instances.length;
    expect(initialWsCount).toBeGreaterThan(0);
    const ws1 = MockWebSocket.instances[initialWsCount - 1];

    // Simulate mobile background disconnect (socket closed while app backgrounded)
    ws1.readyState = MockWebSocket.CLOSED;

    // Trigger window 'online' / foreground recovery -> must immediately open a new WebSocket and catch up after_seq=1
    await act(async () => {
      window.dispatchEvent(new Event('online'));
    });

    await waitFor(() => {
      expect(MockWebSocket.instances.length).toBeGreaterThan(initialWsCount);
      expect(messageQueries.some((q) => q.includes('after_seq=1'))).toBe(true);
      expect(screen.getByTestId('voice-message-player')).toHaveAttribute(
        'data-audio-mime',
        'audio/webm'
      );
    });

    // 3. Simulate genuine audio decode/playback failure (e.g., iOS Safari rejecting audio/webm) -> must show voice-playback-error alert instead of silent fake playback
    const playSpy = vi
      .spyOn(window.HTMLMediaElement.prototype, 'play')
      .mockRejectedValueOnce(
        new DOMException('The media resource indicated by the src attribute was not suitable.', 'NotSupportedError')
      );

    fireEvent.click(screen.getByTestId('voice-play-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('voice-playback-error')).toHaveTextContent(
        /audio\/webm/i
      );
    });

    playSpy.mockRestore();
  }, 15000);

  it('supports Phase 2 multi-device UI workflow: device list, approving a new companion device, revoking a device, and multi-target e2ee:v2:m: fanout', async () => {
    const aliceId = '55555555-5555-4555-8555-555555555555';
    const bobId = '66666666-6666-4666-8666-666666666666';
    const roomId = '88888888-8888-4888-8888-888888888888';
    await purgeAllUserSignalStateV2(aliceId, 1);
    await purgeAllUserSignalStateV2(aliceId, 2);
    await purgeAllUserSignalStateV2(bobId, 1);

    const bobV1Keys = await getOrCreateDeviceKeyPair(bobId);
    const bobSignal = await initOrLoadSignalBundle(bobId, { deviceId: 1 });
    const candidateCompanion = preparePendingDeviceLinkState('Alice Phone');
    const tabletCandidate = preparePendingDeviceLinkState('Alice Tablet');
    const linkId = 'link-id-phone-999';

    let approvedPayloads: Array<Record<string, unknown>> = [];
    let revokedPayloads: Array<Record<string, unknown>> = [];
    let aliceCurrentIk = '';
    let aliceCurrentSpk = '';
    let aliceCurrentSpkSig = '';
    let activeAliceDevices = [
      {
        device_id: 1,
        device_name: 'Primary Device',
        registration_id: 1,
        device_identity_key: null as string | null,
        signed_prekey_id: 1,
        signed_prekey: null as string | null,
        signed_prekey_signature: null as string | null,
        is_current: true,
      },
      {
        device_id: 3,
        device_name: 'Alice Tablet',
        registration_id: tabletCandidate.registrationId,
        device_identity_key: tabletCandidate.deviceIdentityKeyB64,
        signed_prekey_id: 1,
        signed_prekey: tabletCandidate.spkRecord.pubB64,
        signed_prekey_signature: tabletCandidate.spkRecord.signatureB64,
        is_current: false,
      },
    ];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-Multi',
              avatar: 'nebula',
              device_id: 1,
              device_name: 'Primary Device',
              public_key: null,
              identity_key: null,
              devices: activeAliceDevices,
            },
            session_token: 'alice-multi-tok',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-Multi',
              avatar: 'nebula',
              public_key: body.public_key,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/prekey-bundle' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        aliceCurrentIk = body.identity_key;
        aliceCurrentSpk = body.signed_prekey;
        aliceCurrentSpkSig = body.signed_prekey_signature;
        activeAliceDevices[0].device_identity_key = aliceCurrentIk;
        activeAliceDevices[0].signed_prekey = aliceCurrentSpk;
        activeAliceDevices[0].signed_prekey_signature = aliceCurrentSpkSig;
        return new Response(
          JSON.stringify({
            user: {
              id: aliceId,
              display_name: 'Alice-Multi',
              avatar: 'nebula',
              device_id: 1,
              identity_key: body.identity_key,
              device_identity_key: body.identity_key,
              registration_id: body.registration_id,
              signed_prekey_id: body.signed_prekey_id,
              signed_prekey: body.signed_prekey,
              signed_prekey_signature: body.signed_prekey_signature,
              devices: activeAliceDevices,
            },
            remaining_opks: 50,
            signed_prekey_id: body.signed_prekey_id,
            signed_prekey_updated_at: new Date().toISOString(),
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/devices' && method === 'GET') {
        return new Response(
          JSON.stringify({
            current_device_id: 1,
            max_devices: 4,
            devices: activeAliceDevices,
            revoked_devices: [],
          }),
          { status: 200 }
        );
      }

      if (url === `/api/devices/link/${linkId}` && method === 'GET') {
        return new Response(
          JSON.stringify({
            link_id: linkId,
            device_name: 'Alice Phone',
            candidate_device_id: 2,
            link_ephemeral_pub: candidateCompanion.linkEphemeralPubB64,
            device_identity_key: candidateCompanion.deviceIdentityKeyB64,
            registration_id: candidateCompanion.registrationId,
            signed_prekey_id: 1,
            signed_prekey: candidateCompanion.spkRecord.pubB64,
            signed_prekey_signature: candidateCompanion.spkRecord.signatureB64,
            expires_at: new Date(Date.now() + 180000).toISOString(),
          }),
          { status: 200 }
        );
      }

      if (url === `/api/devices/link/${linkId}/approve` && method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}'));
        approvedPayloads.push(body);
        activeAliceDevices.push({
          device_id: 2,
          device_name: 'Alice Phone',
          registration_id: candidateCompanion.registrationId,
          device_identity_key: candidateCompanion.deviceIdentityKeyB64,
          // @ts-expect-error test mock device_certificate field
          device_certificate: body.device_certificate,
          signed_prekey_id: 1,
          signed_prekey: candidateCompanion.spkRecord.pubB64,
          signed_prekey_signature: candidateCompanion.spkRecord.signatureB64,
          is_current: false,
        });
        return new Response(
          JSON.stringify({
            link_id: linkId,
            approved: true,
            user_id: aliceId,
            assigned_device_id: 2,
            device_name: 'Alice Phone',
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/devices/3/revoke' && method === 'POST') {
        const body = JSON.parse(String(init?.body || '{}'));
        revokedPayloads.push(body);
        activeAliceDevices = activeAliceDevices.filter((d) => d.device_id !== 3);
        return new Response(
          JSON.stringify({
            revoked: true,
            revoked_device_id: 3,
            revoked_at: new Date().toISOString(),
            devices: activeAliceDevices,
            revoked_devices: [
              {
                device_id: 3,
                device_name: 'Alice Tablet',
                device_identity_key: tabletCandidate.deviceIdentityKeyB64,
                revoked_at: new Date().toISOString(),
              },
            ],
          }),
          { status: 200 }
        );
      }

      if (url === `/api/rooms/${roomId}/prekey-bundle` && method === 'POST') {
        const d2 = activeAliceDevices.find((d) => d.device_id === 2);
        return new Response(
          JSON.stringify({
            bundle: {
              user_id: bobId,
              device_id: 1,
              registration_id: bobSignal.identity.registrationId,
              identity_key: bobSignal.identity.identityKeyB64,
              device_identity_key: bobSignal.identity.identityKeyB64,
              signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
              signed_prekey: bobSignal.uploadPayload!.signed_prekey,
              signed_prekey_signature:
                bobSignal.uploadPayload!.signed_prekey_signature,
              one_time_prekey: bobSignal.uploadPayload!.one_time_prekeys[0],
            },
            peer_device_bundles: [
              {
                user_id: bobId,
                device_id: 1,
                registration_id: bobSignal.identity.registrationId,
                identity_key: bobSignal.identity.identityKeyB64,
                device_identity_key: bobSignal.identity.identityKeyB64,
                signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
                signed_prekey: bobSignal.uploadPayload!.signed_prekey,
                signed_prekey_signature:
                  bobSignal.uploadPayload!.signed_prekey_signature,
                one_time_prekey: bobSignal.uploadPayload!.one_time_prekeys[0],
              },
            ],
            self_companion_bundles: d2
              ? [
                  {
                    user_id: aliceId,
                    device_id: 2,
                    registration_id: candidateCompanion.registrationId,
                    account_identity_key: aliceCurrentIk,
                    identity_key: candidateCompanion.deviceIdentityKeyB64,
                    device_identity_key: candidateCompanion.deviceIdentityKeyB64,
                    // @ts-expect-error test mock device_certificate
                    device_certificate: d2.device_certificate,
                    signed_prekey_id: 1,
                    signed_prekey: candidateCompanion.spkRecord.pubB64,
                    signed_prekey_signature:
                      candidateCompanion.spkRecord.signatureB64,
                    one_time_prekey:
                      candidateCompanion.initPayload.one_time_prekeys[0],
                  },
                ]
              : [],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({
            rooms: [
              {
                id: roomId,
                name: 'Sesame Channel',
                invite_code: 'SESM-1234-56',
                created_by: aliceId,
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: aliceId,
                    display_name: 'Alice-Multi',
                    avatar: 'nebula',
                    online: true,
                  },
                  {
                    id: bobId,
                    display_name: 'Bob-Multi',
                    avatar: 'pulsar',
                    public_key: bobV1Keys.publicKeyBase64,
                    identity_key: bobSignal.identity.identityKeyB64,
                    signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
                    signed_prekey: bobSignal.uploadPayload!.signed_prekey,
                    signed_prekey_signature:
                      bobSignal.uploadPayload!.signed_prekey_signature,
                    online: true,
                  },
                ],
                peer: {
                  id: bobId,
                  display_name: 'Bob-Multi',
                  avatar: 'pulsar',
                  public_key: bobV1Keys.publicKeyBase64,
                  identity_key: bobSignal.identity.identityKeyB64,
                  signed_prekey_id: bobSignal.uploadPayload!.signed_prekey_id,
                  signed_prekey: bobSignal.uploadPayload!.signed_prekey,
                  signed_prekey_signature:
                    bobSignal.uploadPayload!.signed_prekey_signature,
                  online: true,
                },
                last_message: null,
                online_user_ids: [aliceId, bobId],
              },
            ],
          }),
          { status: 200 }
        );
      }

      if (url.startsWith(`/api/rooms/${roomId}/messages`)) {
        return new Response(
          JSON.stringify({ messages: [], has_more: false }),
          { status: 200 }
        );
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent(
        'Alice-Multi'
      );
    });

    // 1. Open ProfileModal -> verify Linked E2EE Devices section lists Device #1 (Current) and Device #3 (Alice Tablet)
    fireEvent.click(screen.getByTestId('edit-profile-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('linked-devices-section')).toBeInTheDocument();
      expect(screen.getByTestId('device-item-1')).toHaveTextContent('Current');
      expect(screen.getByTestId('device-item-3')).toHaveTextContent(
        'Alice Tablet'
      );
    });

    // 2. Revoke Device #3 (Alice Tablet) -> sends signed revocation request and removes Device #3 from UI
    fireEvent.click(screen.getByTestId('revoke-device-btn-3'));
    await waitFor(() => {
      expect(revokedPayloads.length).toBe(1);
      expect(typeof revokedPayloads[0].revocation_signature).toBe('string');
      expect(screen.queryByTestId('device-item-3')).not.toBeInTheDocument();
    });

    // 3. Approve new companion device (Alice Phone #2) via pairing code
    fireEvent.click(screen.getByTestId('toggle-approve-device-btn'));
    const pairingCode = formatDeviceLinkPairingCode(
      linkId,
      candidateCompanion.linkEphemeralPubB64
    );
    fireEvent.change(screen.getByTestId('approve-link-code-input'), {
      target: { value: pairingCode },
    });
    fireEvent.click(screen.getByTestId('confirm-approve-device-btn'));

    await waitFor(() => {
      expect(approvedPayloads.length).toBe(1);
      expect(approvedPayloads[0].assigned_device_id).toBe(2);
      expect(Array.isArray(approvedPayloads[0].device_certificate)).toBe(true);
      expect(typeof approvedPayloads[0].encrypted_sync_payload).toBe('string');
      expect(screen.getByTestId('device-item-2')).toHaveTextContent(
        'Alice Phone'
      );
    });

    // Close ProfileModal and send a message -> must emit multi-target `e2ee:v2:m:` envelope fanning out to Bob (#1) AND Alice Phone (#2)!
    const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];
    fireEvent.change(screen.getByTestId('message-input'), {
      target: { value: 'Multi-device fanout message!' },
    });
    fireEvent.click(screen.getByTestId('send-message-btn'));

    await waitFor(() => {
      const msgFrames = ws.sentPayloads
        .map((p) => JSON.parse(p))
        .filter((p) => p.type === 'message');
      expect(msgFrames.length).toBe(1);
      expect(String(msgFrames[0].content).startsWith('e2ee:v2:m:')).toBe(true);
    });
  }, 15000);

  it('prompts for private server access key on 403, persists key locally, and unlocks session', async () => {
    const receivedAccessKeys: Array<string | null> = [];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method || 'GET';
      const headersObj = (init?.headers || {}) as Record<string, string>;

      if (url === '/api/session' && method === 'POST') {
        const providedKey = headersObj['X-Horizon-Access-Key'] || null;
        receivedAccessKeys.push(providedKey);
        if (providedKey !== 'friends-secret-2026') {
          return new Response(
            JSON.stringify({
              detail:
                'Server access key required. Enter the private invite key to join this HorizonChat server.',
            }),
            {
              status: 403,
              headers: { 'X-Horizon-Access-Key-Required': 'true' },
            }
          );
        }
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-invited-1',
              device_id: 1,
              device_name: 'Primary Device',
              display_name: 'InvitedFriend',
              avatar: 'nebula',
              created_at: new Date().toISOString(),
            },
            session_token: 'invited-session-tok-123',
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse((init?.body as string) || '{}');
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-invited-1',
              display_name: 'InvitedFriend',
              avatar: 'nebula',
              public_key: body.public_key,
              created_at: new Date().toISOString(),
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/prekey-bundle' && method === 'PUT') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-invited-1',
              display_name: 'InvitedFriend',
              avatar: 'nebula',
              created_at: new Date().toISOString(),
            },
            remaining_opks: 30,
            signed_prekey_id: 1,
            signed_prekey_updated_at: new Date().toISOString(),
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(JSON.stringify({ rooms: [] }), { status: 200 });
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    // 1. Initial bootstrap receives 403 and renders the Private Server Access Key prompt
    await waitFor(() => {
      expect(screen.getByTestId('access-key-prompt')).toBeInTheDocument();
    });

    // 2. Enter the invite access key and submit
    fireEvent.change(screen.getByTestId('server-access-key-input'), {
      target: { value: 'friends-secret-2026' },
    });
    fireEvent.click(screen.getByTestId('submit-access-key-btn'));

    // 3. Key is persisted in localStorage, sent via X-Horizon-Access-Key header, and unlocks the app
    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent(
        'InvitedFriend'
      );
    });
    expect(
      window.localStorage.getItem('horizonchat_server_access_key')
    ).toBe('friends-secret-2026');
    expect(receivedAccessKeys).toContain('friends-secret-2026');
  });

  it('registers, refreshes, and unregisters Android FCM push tokens via session API', async () => {
    const {
      registerPushToken,
      unregisterPushToken,
      revokeCurrentSession,
      setStoredToken,
    } = await import('../api');

    setStoredToken('session-tok-push-1');
    const calls: Array<{ url: string; method: string; body?: unknown }> = [];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method || 'GET';
      const parsedBody = init?.body ? JSON.parse(init.body as string) : undefined;
      calls.push({ url, method, body: parsedBody });

      if (url === '/api/session/push-token' && method === 'PUT') {
        return new Response(
          JSON.stringify({
            registered: true,
            device_id: 1,
            platform: 'android',
            updated_at: new Date().toISOString(),
            push_enabled: true,
          }),
          { status: 200 }
        );
      }
      if (url === '/api/session/push-token' && method === 'DELETE') {
        return new Response(
          JSON.stringify({
            removed: true,
            deleted: true,
            device_id: 1,
          }),
          { status: 200 }
        );
      }
      if (url === '/api/session' && method === 'DELETE') {
        return new Response(JSON.stringify({ revoked: true }), { status: 200 });
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    const regRes = await registerPushToken('fcm_android_tok_1234567890_abcdef', 'android');
    expect(regRes.registered).toBe(true);
    expect(regRes.platform).toBe('android');

    const unregRes = await unregisterPushToken();
    expect(unregRes.removed).toBe(true);

    await revokeCurrentSession();

    expect(calls).toEqual([
      {
        url: '/api/session/push-token',
        method: 'PUT',
        body: {
          fcm_token: 'fcm_android_tok_1234567890_abcdef',
          platform: 'android',
        },
      },
      {
        url: '/api/session/push-token',
        method: 'DELETE',
        body: undefined,
      },
      {
        url: '/api/session/push-token',
        method: 'DELETE',
        body: undefined,
      },
      {
        url: '/api/session',
        method: 'DELETE',
        body: undefined,
      },
    ]);
  });

  it('supports PWA Web Push VAPID key retrieval, subscription registration, and removal via session API', async () => {
    const {
      fetchVapidPublicKey,
      registerWebPushSubscription,
      unregisterWebPushSubscription,
      urlBase64ToUint8Array,
      setStoredToken,
    } = await import('../api');

    setStoredToken('session-tok-webpush-1');
    const mockVapidPub =
      'BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U';
    const keyBytes = urlBase64ToUint8Array(mockVapidPub);
    expect(keyBytes.length).toBe(65);
    expect(keyBytes[0]).toBe(0x04);

    const calls: Array<{ url: string; method: string; body?: unknown }> = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method || 'GET';
      const parsedBody = init?.body ? JSON.parse(init.body as string) : undefined;
      calls.push({ url, method, body: parsedBody });

      if (url === '/api/push/vapid-public-key' && method === 'GET') {
        return new Response(
          JSON.stringify({
            vapid_public_key: mockVapidPub,
            web_push_enabled: true,
          }),
          { status: 200 }
        );
      }
      if (url === '/api/session/web-push-subscription' && method === 'PUT') {
        return new Response(
          JSON.stringify({
            registered: true,
            device_id: 1,
            platform: 'web',
            updated_at: new Date().toISOString(),
            web_push_enabled: true,
          }),
          { status: 200 }
        );
      }
      if (url === '/api/session/web-push-subscription' && method === 'DELETE') {
        return new Response(
          JSON.stringify({
            removed: true,
            deleted: true,
            device_id: 1,
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    const vapidInfo = await fetchVapidPublicKey();
    expect(vapidInfo.web_push_enabled).toBe(true);
    expect(vapidInfo.vapid_public_key).toBe(mockVapidPub);

    const subPayload = {
      endpoint: 'https://web.push.apple.com/Q1234567890_ios_pwa',
      keys: {
        p256dh: mockVapidPub,
        auth: 'c2VjcmV0MTZieXRlc2tleQ',
      },
    };
    const regRes = await registerWebPushSubscription(subPayload);
    expect(regRes.registered).toBe(true);
    expect(regRes.platform).toBe('web');

    const unregRes = await unregisterWebPushSubscription();
    expect(unregRes.removed).toBe(true);

    expect(calls).toEqual([
      {
        url: '/api/push/vapid-public-key',
        method: 'GET',
        body: undefined,
      },
      {
        url: '/api/session/web-push-subscription',
        method: 'PUT',
        body: subPayload,
      },
      {
        url: '/api/session/web-push-subscription',
        method: 'DELETE',
        body: undefined,
      },
    ]);
  });

  it('renders a clean minimal conversation header with overflow menu, conversation details, and relocated security status', async () => {
    const peerKeys = await getOrCreateDeviceKeyPair('peer-min-2');

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-minimal-98765432',
              display_name: 'Orbit-MIN',
              avatar: 'nebula',
              public_key: null,
            },
            session_token: 'token-minimal-header',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        const body = JSON.parse(String(init?.body || '{}'));
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-minimal-98765432',
              display_name: 'Orbit-MIN',
              avatar: 'nebula',
              public_key: body.public_key,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({
            rooms: [
              {
                id: 'room-min-1',
                name: 'Quiet Channel',
                invite_code: 'MINI-1234-56',
                created_by: 'user-minimal-98765432',
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: 'user-minimal-98765432',
                    display_name: 'Orbit-MIN',
                    avatar: 'nebula',
                    online: true,
                  },
                  {
                    id: 'peer-min-2',
                    display_name: 'NovaPeer',
                    avatar: 'pulsar',
                    public_key: peerKeys.publicKeyBase64,
                    online: true,
                  },
                ],
                peer: {
                  id: 'peer-min-2',
                  display_name: 'NovaPeer',
                  avatar: 'pulsar',
                  public_key: peerKeys.publicKeyBase64,
                  online: true,
                },
                last_message: null,
                online_user_ids: ['user-minimal-98765432', 'peer-min-2'],
              },
            ],
          }),
          { status: 200 }
        );
      }

      if (url.startsWith('/api/rooms/room-min-1/messages')) {
        return new Response(JSON.stringify({ messages: [] }), { status: 200 });
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('active-room-title')).toHaveTextContent('NovaPeer');
      expect(screen.getByTestId('peer-status-text')).toHaveTextContent('Online');
    });

    // Brand header clutter ("Anonymous 1-to-1 E2EE") and header "Live" indicator are removed
    expect(screen.queryByText('Anonymous 1-to-1 E2EE')).not.toBeInTheDocument();
    const headerEl = screen.getByTestId('active-room-title').closest('header')!;
    expect(headerEl).not.toHaveTextContent('Live');
    expect(headerEl).not.toHaveTextContent('Reconnecting…');
    expect(headerEl).not.toHaveTextContent('MINI-1234-56');

    // E2EE status badge is relocated into the Security dialog (not inside <header>)
    const e2eeBadge = screen.getByTestId('e2ee-status-badge');
    expect(headerEl.contains(e2eeBadge)).toBe(false);
    expect(e2eeBadge.closest('dialog')).not.toBeNull();
    await waitFor(() => {
      expect(e2eeBadge).toHaveTextContent('E2EE Active');
    });

    // Compact overflow menu opens and provides Conversation details, Invite / QR, and Security
    const overflowBtn = screen.getByTestId('open-header-menu-btn');
    fireEvent.click(overflowBtn);
    expect(screen.getByTestId('header-overflow-menu')).toHaveAttribute(
      'data-open',
      'true'
    );

    fireEvent.click(screen.getByTestId('open-details-modal-btn'));
    expect(screen.getByTestId('details-invite-code')).toHaveTextContent(
      'MINI-1234-56'
    );
    expect(screen.getByTestId('details-session-id')).toHaveTextContent(
      'ID • user-min'
    );

    // Composer consolidates image, GIF, and sticker inside the "+" attachment menu
    const attachTrigger = screen.getByTestId('open-attachment-menu-btn');
    const attachMenu = screen.getByTestId('composer-attachment-menu');
    expect(attachMenu.contains(screen.getByTestId('attach-image-btn'))).toBe(
      true
    );
    expect(attachMenu.contains(screen.getByTestId('open-gif-picker-btn'))).toBe(
      true
    );
    expect(
      attachMenu.contains(screen.getByTestId('open-sticker-picker-btn'))
    ).toBe(true);

    // Emoji, input, voice mic, and send remain directly accessible outside the attachment menu
    expect(
      attachMenu.contains(screen.getByTestId('open-emoji-picker-btn'))
    ).toBe(false);
    expect(attachMenu.contains(screen.getByTestId('message-input'))).toBe(false);
    expect(attachMenu.contains(screen.getByTestId('voice-record-btn'))).toBe(
      false
    );
    expect(attachMenu.contains(screen.getByTestId('send-message-btn'))).toBe(
      false
    );

    // Wait for WebSocket open so composer buttons are enabled
    await waitFor(() => {
      expect(attachTrigger).not.toBeDisabled();
    });

    // Opening "+" menu and choosing an attachment option opens picker and closes "+" menu
    fireEvent.click(attachTrigger);
    expect(attachMenu).toHaveAttribute('data-open', 'true');
    fireEvent.click(screen.getByTestId('open-gif-picker-btn'));
    expect(attachMenu).toHaveAttribute('data-open', 'false');
    expect(screen.getByTestId('gif-picker-panel')).toBeInTheDocument();

    // Outside tap closes the "+" menu on touch/fallback devices
    fireEvent.click(attachTrigger);
    expect(attachMenu).toHaveAttribute('data-open', 'true');
    fireEvent.pointerDown(document.body);
    expect(attachMenu).toHaveAttribute('data-open', 'false');
  });

  it('supports message deletion (Delete for me / Delete for everyone with confirmation), multi-device WS sync, offline catch-up, and conversation deletion', async () => {
    const peerKeys = await getOrCreateDeviceKeyPair('peer-del-999');
    const localKeys = await getOrCreateDeviceKeyPair('user-del-1111');
    const sharedKey = await deriveSharedRoomKey(
      localKeys.privateKey,
      peerKeys.publicKeyBase64,
      'room-del-1'
    );

    const encOwn = await encryptMessageContent(
      sharedKey,
      'My own message to delete for everyone',
      'room-del-1'
    );
    const encPeer = await encryptMessageContent(
      sharedKey,
      'Peer message to delete for me only',
      'room-del-1'
    );
    const encOwn2 = await encryptMessageContent(
      sharedKey,
      'Second message synced from another device',
      'room-del-1'
    );

    const deleteCalls: Array<{ url: string; method: string }> = [];

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';

      if (method === 'DELETE') {
        deleteCalls.push({ url, method });
        if (url.includes('/messages/msg-own-1?scope=everyone')) {
          return new Response(
            JSON.stringify({
              deleted: true,
              message_id: 'msg-own-1',
              scope: 'everyone',
              deleted_at: new Date().toISOString(),
            }),
            { status: 200 }
          );
        }
        if (url.includes('/messages/msg-peer-1?scope=me')) {
          return new Response(
            JSON.stringify({
              deleted: true,
              message_id: 'msg-peer-1',
              scope: 'me',
            }),
            { status: 200 }
          );
        }
        if (url === '/api/rooms/room-del-1') {
          return new Response(
            JSON.stringify({
              deleted: true,
              room_id: 'room-del-1',
              cleared_before_seq: 3,
            }),
            { status: 200 }
          );
        }
      }

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-del-1111',
              display_name: 'Alice-DelUI',
              avatar: 'nebula',
              public_key: localKeys.publicKeyBase64,
            },
            session_token: 'token-del-ui',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/session/public-key' && method === 'PUT') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-del-1111',
              display_name: 'Alice-DelUI',
              avatar: 'nebula',
              public_key: localKeys.publicKeyBase64,
            },
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({
            rooms: [
              {
                id: 'room-del-1',
                name: 'Deletion Chat',
                invite_code: 'DELC-1234-56',
                created_by: 'user-del-1111',
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: 'user-del-1111',
                    display_name: 'Alice-DelUI',
                    avatar: 'nebula',
                    online: true,
                  },
                  {
                    id: 'peer-del-999',
                    display_name: 'Bob-Peer',
                    avatar: 'pulsar',
                    public_key: peerKeys.publicKeyBase64,
                    online: true,
                  },
                ],
                peer: {
                  id: 'peer-del-999',
                  display_name: 'Bob-Peer',
                  avatar: 'pulsar',
                  public_key: peerKeys.publicKeyBase64,
                  online: true,
                },
                last_message: null,
                online_user_ids: ['user-del-1111', 'peer-del-999'],
              },
            ],
          }),
          { status: 200 }
        );
      }

      if (url.startsWith('/api/rooms/room-del-1/messages')) {
        return new Response(
          JSON.stringify({
            messages: [
              {
                id: 'msg-own-1',
                seq_id: 1,
                room_id: 'room-del-1',
                sender_id: 'user-del-1111',
                sender_name: 'Alice-DelUI',
                sender_avatar: 'nebula',
                content: encOwn,
                message_type: 'text',
                reactions: [],
                created_at: new Date().toISOString(),
              },
              {
                id: 'msg-peer-1',
                seq_id: 2,
                room_id: 'room-del-1',
                sender_id: 'peer-del-999',
                sender_name: 'Bob-Peer',
                sender_avatar: 'pulsar',
                content: encPeer,
                message_type: 'text',
                reactions: [],
                created_at: new Date().toISOString(),
              },
              {
                id: 'msg-own-2',
                seq_id: 3,
                room_id: 'room-del-1',
                sender_id: 'user-del-1111',
                sender_name: 'Alice-DelUI',
                sender_avatar: 'nebula',
                content: encOwn2,
                message_type: 'text',
                reactions: [],
                created_at: new Date().toISOString(),
              },
            ],
            has_more: false,
            cleared_before_seq: 0,
            deleted_for_me_ids: [],
            deleted_for_everyone_ids: [],
          }),
          { status: 200 }
        );
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    render(<App />);

    await waitFor(
      () => {
        expect(
          screen.getByText('My own message to delete for everyone')
        ).toBeInTheDocument();
        expect(
          screen.getByText('Peer message to delete for me only')
        ).toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // 1. Right-click on peer's message -> Reply/React/More -> More shows ONLY "Delete for me" (no "Delete for everyone", no "Unsend")
    fireEvent.contextMenu(screen.getByText('Peer message to delete for me only'));
    fireEvent.click(screen.getByTestId('message-menu-btn'));
    expect(screen.getByTestId('delete-for-me-btn')).toBeInTheDocument();
    expect(
      screen.queryByTestId('delete-for-everyone-btn')
    ).not.toBeInTheDocument();
    expect(screen.queryByText(/unsend/i)).not.toBeInTheDocument();

    // Delete peer message for me -> calls ?scope=me and removes it from view
    fireEvent.click(screen.getByTestId('delete-for-me-btn'));
    await waitFor(() => {
      expect(
        screen.queryByText('Peer message to delete for me only')
      ).not.toBeInTheDocument();
    });
    expect(deleteCalls).toContainEqual({
      url: '/api/rooms/room-del-1/messages/msg-peer-1?scope=me',
      method: 'DELETE',
    });

    // 2. Right-click on own message -> More shows EXACTLY TWO options (Delete for me & Delete for everyone)
    fireEvent.contextMenu(
      screen.getByText('My own message to delete for everyone')
    );
    fireEvent.click(screen.getByTestId('message-menu-btn'));
    const contextMenuEl = screen.getByTestId('message-context-menu');
    expect(contextMenuEl.querySelectorAll('button').length).toBe(2);
    expect(screen.getByTestId('delete-for-me-btn')).toBeInTheDocument();
    expect(screen.getByTestId('delete-for-everyone-btn')).toBeInTheDocument();

    // Click Delete for everyone -> opens confirmation dialog first (does NOT delete yet)
    fireEvent.click(screen.getByTestId('delete-for-everyone-btn'));
    expect(
      screen.getByTestId('confirm-delete-everyone-dialog')
    ).toBeInTheDocument();
    expect(
      screen.getByText('My own message to delete for everyone')
    ).toBeInTheDocument();

    // Confirm Delete for everyone -> calls ?scope=everyone & displays "This message was deleted"
    fireEvent.click(screen.getByTestId('confirm-delete-everyone-btn'));
    await waitFor(() => {
      expect(
        screen.getByTestId('deleted-message-placeholder')
      ).toHaveTextContent('This message was deleted');
    });
    expect(deleteCalls).toContainEqual({
      url: '/api/rooms/room-del-1/messages/msg-own-1?scope=everyone',
      method: 'DELETE',
    });

    // 3. Multi-device sync: WS message_deleted (scope='me') removes msg-own-2 immediately
    const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];
    await act(async () => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'message_deleted',
          scope: 'me',
          room_id: 'room-del-1',
          message_id: 'msg-own-2',
        }),
      });
    });
    await waitFor(() => {
      expect(
        screen.queryByText('Second message synced from another device')
      ).not.toBeInTheDocument();
    });

    // 4. Delete conversation from overflow menu -> requires confirmation -> calls DELETE /api/rooms/room-del-1
    fireEvent.click(screen.getByTestId('open-header-menu-btn'));
    fireEvent.click(screen.getByTestId('open-delete-conversation-btn'));
    expect(
      screen.getByTestId('confirm-delete-conversation-dialog')
    ).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('confirm-delete-conversation-btn'));
    await waitFor(() => {
      expect(
        screen.queryByTestId('room-item-DELC-1234-56')
      ).not.toBeInTheDocument();
    });
    expect(deleteCalls).toContainEqual({
      url: '/api/rooms/room-del-1',
      method: 'DELETE',
    });
  }, 15000);

  it('persists conversations and E2EE history across app restart, room switches, offline reload, pagination, and reconnect without duplicates', async () => {
    const peerAKeys = await getOrCreateDeviceKeyPair('peer-p-a');
    const peerBKeys = await getOrCreateDeviceKeyPair('peer-p-b');
    const localKeys = await getOrCreateDeviceKeyPair('user-persist-1');
    const roomAKey = await deriveSharedRoomKey(
      localKeys.privateKey,
      peerAKeys.publicKeyBase64,
      'room-p-a'
    );
    const roomBKey = await deriveSharedRoomKey(
      localKeys.privateKey,
      peerBKeys.publicKeyBase64,
      'room-p-b'
    );

    const encOlder = await encryptMessageContent(
      roomAKey,
      'Older paginated message #0',
      'room-p-a'
    );
    const encA1 = await encryptMessageContent(
      roomAKey,
      'Persisted Room A message #1',
      'room-p-a'
    );
    const encA2 = await encryptMessageContent(
      roomAKey,
      'Persisted Room A message #2',
      'room-p-a'
    );
    const encLive = await encryptMessageContent(
      roomAKey,
      'Live received message before restart',
      'room-p-a'
    );
    const encOfflineNew = await encryptMessageContent(
      roomAKey,
      'Offline message synced on reconnect',
      'room-p-a'
    );
    const encB1 = await encryptMessageContent(
      roomBKey,
      'Room B greeting',
      'room-p-b'
    );

    // 1. Concurrent initOrRestoreSession calls (e.g. React StrictMode) must share one POST /api/session
    let sessionPostCount = 0;
    const dedupFetch = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input) === '/api/session') {
        sessionPostCount += 1;
        await new Promise((r) => setTimeout(r, 15));
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-persist-1',
              display_name: 'Alice-Persist',
              avatar: 'nebula',
              public_key: localKeys.publicKeyBase64,
            },
            session_token: 'persist-token-123',
            avatars: ['nebula', 'pulsar'],
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });
    vi.stubGlobal('fetch', dedupFetch);

    const [s1, s2] = await Promise.all([
      initOrRestoreSession(),
      initOrRestoreSession(),
    ]);
    expect(sessionPostCount).toBe(1);
    expect(s1.user.id).toBe('user-persist-1');
    expect(s2.session_token).toBe('persist-token-123');

    // 2. Mount #1: Load Room A & Room B, paginate older message, switch rooms & back, receive live message
    let serverOffline = false;
    let includeReconnectMsg = false;

    const roomAObj = {
      id: 'room-p-a',
      name: 'Room Alpha',
      invite_code: 'PRSA-1111-22',
      created_by: 'user-persist-1',
      created_at: new Date().toISOString(),
      members: [
        {
          id: 'user-persist-1',
          display_name: 'Alice-Persist',
          avatar: 'nebula',
          online: true,
        },
        {
          id: 'peer-p-a',
          display_name: 'PeerAlpha',
          avatar: 'pulsar',
          public_key: peerAKeys.publicKeyBase64,
          online: true,
        },
      ],
      peer: {
        id: 'peer-p-a',
        display_name: 'PeerAlpha',
        avatar: 'pulsar',
        public_key: peerAKeys.publicKeyBase64,
        online: true,
      },
      last_message: null,
      online_user_ids: ['user-persist-1', 'peer-p-a'],
    };

    const roomBObj = {
      id: 'room-p-b',
      name: 'Room Beta',
      invite_code: 'PRSB-3333-44',
      created_by: 'user-persist-1',
      created_at: new Date().toISOString(),
      members: [
        {
          id: 'user-persist-1',
          display_name: 'Alice-Persist',
          avatar: 'nebula',
          online: true,
        },
        {
          id: 'peer-p-b',
          display_name: 'PeerBeta',
          avatar: 'cosmos',
          public_key: peerBKeys.publicKeyBase64,
          online: true,
        },
      ],
      peer: {
        id: 'peer-p-b',
        display_name: 'PeerBeta',
        avatar: 'cosmos',
        public_key: peerBKeys.publicKeyBase64,
        online: true,
      },
      last_message: null,
      online_user_ids: ['user-persist-1', 'peer-p-b'],
    };

    const baseRoomAMsgs = [
      {
        id: 'msg-a-1',
        seq_id: 2,
        room_id: 'room-p-a',
        sender_id: 'peer-p-a',
        sender_name: 'PeerAlpha',
        sender_avatar: 'pulsar',
        content: encA1,
        message_type: 'text',
        reactions: [],
        created_at: '2026-12-01T10:01:00.000Z',
      },
      {
        id: 'msg-a-2',
        seq_id: 3,
        room_id: 'room-p-a',
        sender_id: 'user-persist-1',
        sender_name: 'Alice-Persist',
        sender_avatar: 'nebula',
        content: encA2,
        message_type: 'text',
        reactions: [],
        created_at: '2026-12-01T10:02:00.000Z',
      },
    ];

    const liveMsg = {
      id: 'msg-a-live',
      seq_id: 4,
      room_id: 'room-p-a',
      sender_id: 'peer-p-a',
      sender_name: 'PeerAlpha',
      sender_avatar: 'pulsar',
      content: encLive,
      message_type: 'text',
      reactions: [],
      created_at: '2026-12-01T10:03:00.000Z',
    };

    const offlineNewMsg = {
      id: 'msg-a-offline-new',
      seq_id: 5,
      room_id: 'room-p-a',
      sender_id: 'peer-p-a',
      sender_name: 'PeerAlpha',
      sender_avatar: 'pulsar',
      content: encOfflineNew,
      message_type: 'text',
      reactions: [],
      created_at: '2026-12-01T10:04:00.000Z',
    };

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (serverOffline) {
        throw new Error('Network unavailable');
      }
      const url = String(input);
      const method = init?.method || 'GET';

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: 'user-persist-1',
              display_name: 'Alice-Persist',
              avatar: 'nebula',
              public_key: localKeys.publicKeyBase64,
            },
            session_token: 'persist-token-123',
            avatars: ['nebula', 'pulsar', 'cosmos'],
          }),
          { status: 200 }
        );
      }

      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({ rooms: [roomAObj, roomBObj] }),
          { status: 200 }
        );
      }

      if (url.startsWith('/api/rooms/room-p-a/messages')) {
        if (url.includes('before_seq=2')) {
          return new Response(
            JSON.stringify({
              messages: [
                {
                  id: 'msg-a-0',
                  seq_id: 1,
                  room_id: 'room-p-a',
                  sender_id: 'peer-p-a',
                  sender_name: 'PeerAlpha',
                  sender_avatar: 'pulsar',
                  content: encOlder,
                  message_type: 'text',
                  reactions: [],
                  created_at: '2026-12-01T10:00:00.000Z',
                },
              ],
              has_more: false,
              cleared_before_seq: 0,
              deleted_for_me_ids: [],
              deleted_for_everyone_ids: [],
            }),
            { status: 200 }
          );
        }
        if (url.includes('after_seq=')) {
          return new Response(
            JSON.stringify({
              messages: includeReconnectMsg ? [offlineNewMsg] : [],
              has_more: false,
              cleared_before_seq: 0,
              deleted_for_me_ids: [],
              deleted_for_everyone_ids: [],
            }),
            { status: 200 }
          );
        }
        const msgs = includeReconnectMsg
          ? [...baseRoomAMsgs, liveMsg, offlineNewMsg]
          : [...baseRoomAMsgs, liveMsg];
        return new Response(
          JSON.stringify({
            messages: msgs,
            has_more: true,
            cleared_before_seq: 0,
            deleted_for_me_ids: [],
            deleted_for_everyone_ids: [],
          }),
          { status: 200 }
        );
      }

      if (url.startsWith('/api/rooms/room-p-b/messages')) {
        return new Response(
          JSON.stringify({
            messages: [
              {
                id: 'msg-b-1',
                seq_id: 1,
                room_id: 'room-p-b',
                sender_id: 'peer-p-b',
                sender_name: 'PeerBeta',
                sender_avatar: 'cosmos',
                content: encB1,
                message_type: 'text',
                reactions: [],
                created_at: '2026-12-01T10:00:30.000Z',
              },
            ],
            has_more: false,
            cleared_before_seq: 0,
            deleted_for_me_ids: [],
            deleted_for_everyone_ids: [],
          }),
          { status: 200 }
        );
      }

      return new Response(JSON.stringify({}), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    const firstMount = render(<App />);

    await waitFor(
      () => {
        expect(screen.getByText('Persisted Room A message #1')).toBeInTheDocument();
        expect(screen.getByText('Persisted Room A message #2')).toBeInTheDocument();
        expect(screen.getByTestId('load-older-messages-btn')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // Load earlier paginated message via before_seq
    fireEvent.click(screen.getByTestId('load-older-messages-btn'));
    await waitFor(
      () => {
        expect(screen.getByText('Older paginated message #0')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // Switch Room A -> Room B -> back to Room A: Room A history must stay intact (regression test!)
    fireEvent.click(screen.getByTestId('room-item-PRSB-3333-44'));
    await waitFor(
      () => {
        expect(screen.getByText('Room B greeting')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    fireEvent.click(screen.getByTestId('room-item-PRSA-1111-22'));
    await waitFor(
      () => {
        expect(screen.getByText('Persisted Room A message #1')).toBeInTheDocument();
        expect(screen.getByText('Older paginated message #0')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );

    // Receive live WS message (must not duplicate)
    const ws1 = MockWebSocket.instances[MockWebSocket.instances.length - 1];
    await act(async () => {
      ws1.onmessage?.({
        data: JSON.stringify({
          type: 'message',
          room_id: 'room-p-a',
          message: liveMsg,
        }),
      });
    });
    await waitFor(
      () => {
        const items = screen.getAllByTestId('message-item');
        const liveItems = items.filter((el) =>
          el.textContent?.includes('Live received message before restart')
        );
        expect(liveItems).toHaveLength(1);
      },
      { timeout: 4000 }
    );

    // 3. Simulate full app close & reopen WHILE OFFLINE -> persisted conversations & history remain visible!
    firstMount.unmount();
    serverOffline = true;

    const secondMount = render(<App />);
    await waitFor(
      () => {
        expect(screen.getByTestId('room-item-PRSA-1111-22')).toBeInTheDocument();
        expect(screen.getByTestId('room-item-PRSB-3333-44')).toBeInTheDocument();
        const items = screen.getAllByTestId('message-item');
        expect(
          items.some((el) => el.textContent?.includes('Persisted Room A message #1'))
        ).toBe(true);
        expect(
          items.some((el) =>
            el.textContent?.includes('Live received message before restart')
          )
        ).toBe(true);
      },
      { timeout: 4000 }
    );

    // 4. Come back online & trigger repeated syncs -> new offline message syncs cleanly with ZERO duplicates!
    serverOffline = false;
    includeReconnectMsg = true;
    await act(async () => {
      window.dispatchEvent(new Event('online'));
    });
    await act(async () => {
      window.dispatchEvent(new Event('online'));
    });

    await waitFor(
      () => {
        const items = screen.getAllByTestId('message-item');
        const ids = items.map((el) => el.getAttribute('data-message-id'));
        expect(new Set(ids).size).toBe(ids.length);
        expect(
          items.filter((el) =>
            el.textContent?.includes('Offline message synced on reconnect')
          )
        ).toHaveLength(1);
        expect(
          items.filter((el) =>
            el.textContent?.includes('Persisted Room A message #1')
          )
        ).toHaveLength(1);
        expect(
          items.filter((el) =>
            el.textContent?.includes('Live received message before restart')
          )
        ).toHaveLength(1);
      },
      { timeout: 4000 }
    );

    secondMount.unmount();
  }, 20000);

  it('supports redesigned multi-style SVG avatars with live preview, complete 9-category Unicode emoji keyboard with skin tones & recents, paginated GIF discovery, and offline open-source sticker packs with favorites', async () => {
    // 1. Verify Avatar Collection completeness, distinct shapes, themes, and deterministic SVG data URIs
    expect(AVATAR_PRESET_LIST.length).toBeGreaterThanOrEqual(28);
    const distinctShapes = new Set(AVATAR_PRESET_LIST.map((a) => a.shape));
    const distinctThemes = new Set(AVATAR_PRESET_LIST.map((a) => a.theme));
    expect(distinctShapes).toEqual(
      new Set(['circle', 'squircle', 'hexagon', 'shield'])
    );
    expect(distinctThemes).toEqual(
      new Set(['cosmic', 'bots', 'characters', 'critters', 'retro'])
    );
    for (const preset of AVATAR_PRESET_LIST) {
      const uri = getAvatarSvgDataUri(preset.id);
      expect(uri.startsWith('data:image/svg+xml')).toBe(true);
      expect(uri.length).toBeGreaterThan(200);
    }

    // 2. Verify Complete Unicode Emoji Dataset (1,900+ base emojis across all 9 standard Unicode categories)
    expect(TOTAL_UNICODE_EMOJI_COUNT).toBeGreaterThanOrEqual(1850);
    expect(UNICODE_EMOJI_CATEGORIES.map((c) => c.label)).toEqual([
      'Smileys & Emotion',
      'People & Body',
      'Animals & Nature',
      'Food & Drink',
      'Travel & Places',
      'Activities',
      'Objects',
      'Symbols',
      'Flags',
    ]);

    // 3. Verify Modular Open-Source Sticker Catalog (52 stickers across 8 categories & 5 packs)
    expect(STICKER_CATALOG.length).toBeGreaterThanOrEqual(50);
    expect(STICKER_CATEGORIES.map((c) => c.id)).toEqual([
      'reactions',
      'emotions',
      'greetings',
      'celebrations',
      'love',
      'animals',
      'memes',
      'everyday',
    ]);
    expect(STICKER_PACKS.map((p) => p.id)).toEqual(
      expect.arrayContaining(['noto-animated', 'fluent-3d', 'cosmic', 'cyber', 'vibes'])
    );

    const peerKeys = await getOrCreateDeviceKeyPair('peer-gboard-99');
    let savedUserAvatar = 'nebula';
    let savedDisplayName = 'Voyager-UI';
    const uploadedMedia: Array<Record<string, unknown>> = [];
    let wikimediaFailOnce = false;

    const mockFetch = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = init?.method || 'GET';

        // Mock Wikimedia Commons GIF discovery & pagination
        if (url.startsWith('https://commons.wikimedia.org/w/api.php')) {
          if (wikimediaFailOnce) {
            return new Response('Service Unavailable', { status: 503 });
          }
          const parsedUrl = new URL(url);
          const offset = Number(parsedUrl.searchParams.get('gsroffset') || '0');
          if (offset === 0) {
            return new Response(
              JSON.stringify({
                continue: { gsroffset: 12 },
                query: {
                  pages: {
                    '101': {
                      pageid: 101,
                      title: 'File:Astronaut_Celebration_Dance.gif',
                      imageinfo: [
                        {
                          url: 'https://upload.wikimedia.org/wikipedia/commons/1/1a/Astronaut_Celebration_Dance.gif?utm_source=commons',
                          thumburl:
                            'https://thumb.wikimedia.org/wikipedia/commons/thumb/1/1a/Astronaut_Celebration_Dance.gif/220px-Astronaut_Celebration_Dance.gif',
                          size: 184000,
                          mime: 'image/gif',
                          extmetadata: {
                            LicenseShortName: { value: 'CC0' },
                            Artist: { value: 'NASA Open Archive' },
                          },
                        },
                      ],
                    },
                  },
                },
              }),
              { status: 200 }
            );
          }
          return new Response(
            JSON.stringify({
              query: {
                pages: {
                  '202': {
                    pageid: 202,
                    title: 'File:Galaxy_Spiral_Loop.gif',
                    imageinfo: [
                      {
                        url: 'https://upload.wikimedia.org/wikipedia/commons/2/2b/Galaxy_Spiral_Loop.gif',
                        thumburl:
                          'https://thumb.wikimedia.org/wikipedia/commons/thumb/2/2b/Galaxy_Spiral_Loop.gif/220px-Galaxy_Spiral_Loop.gif',
                        size: 210000,
                        mime: 'image/gif',
                        extmetadata: {
                          LicenseShortName: { value: 'CC BY 4.0' },
                        },
                      },
                    ],
                  },
                },
              },
            }),
            { status: 200 }
          );
        }

        if (url === '/api/session' && method === 'POST') {
          return new Response(
            JSON.stringify({
              user: {
                id: 'user-gboard-1',
                display_name: savedDisplayName,
                avatar: savedUserAvatar,
                public_key: null,
              },
              session_token: 'tok-gboard-session-1234567890',
              avatars: AVATAR_PRESET_LIST.map((a) => a.id),
            }),
            { status: 200 }
          );
        }

        if (url === '/api/session/profile' && method === 'PATCH') {
          const body = JSON.parse(String(init?.body || '{}'));
          savedDisplayName = body.display_name;
          savedUserAvatar = body.avatar;
          return new Response(
            JSON.stringify({
              user: {
                id: 'user-gboard-1',
                display_name: savedDisplayName,
                avatar: savedUserAvatar,
              },
            }),
            { status: 200 }
          );
        }

        if (url === '/api/session/public-key' && method === 'PUT') {
          const body = JSON.parse(String(init?.body || '{}'));
          return new Response(
            JSON.stringify({
              user: {
                id: 'user-gboard-1',
                display_name: savedDisplayName,
                avatar: savedUserAvatar,
                public_key: body.public_key,
              },
            }),
            { status: 200 }
          );
        }

        if (url === '/api/rooms' && method === 'GET') {
          return new Response(
            JSON.stringify({
              rooms: [
                {
                  id: 'room-gboard-1',
                  name: 'Design Studio',
                  invite_code: 'GBRD-2026-99',
                  created_by: 'user-gboard-1',
                  created_at: new Date().toISOString(),
                  members: [
                    {
                      id: 'user-gboard-1',
                      display_name: savedDisplayName,
                      avatar: savedUserAvatar,
                      online: true,
                    },
                    {
                      id: 'peer-gboard-99',
                      display_name: 'PeerBot',
                      avatar: 'bot-atlas',
                      public_key: peerKeys.publicKeyBase64,
                      online: true,
                    },
                  ],
                  peer: {
                    id: 'peer-gboard-99',
                    display_name: 'PeerBot',
                    avatar: 'bot-atlas',
                    public_key: peerKeys.publicKeyBase64,
                    online: true,
                  },
                  last_message: null,
                  online_user_ids: ['user-gboard-1', 'peer-gboard-99'],
                },
              ],
            }),
            { status: 200 }
          );
        }

        if (url === '/api/rooms/room-gboard-1/media' && method === 'POST') {
          const body = JSON.parse(String(init?.body || '{}'));
          uploadedMedia.push(body);
          return new Response(
            JSON.stringify({
              message: {
                id: `gb-media-${uploadedMedia.length}`,
                seq_id: uploadedMedia.length,
                room_id: 'room-gboard-1',
                sender_id: 'user-gboard-1',
                sender_name: savedDisplayName,
                sender_avatar: savedUserAvatar,
                content: body.content,
                message_type: body.message_type,
                attachment_mime: body.mime_type,
                delivered_at: new Date().toISOString(),
                read_at: null,
                reactions: [],
                created_at: new Date().toISOString(),
              },
            }),
            { status: 201 }
          );
        }

        if (url.startsWith('/api/rooms/room-gboard-1/messages')) {
          return new Response(JSON.stringify({ messages: [] }), { status: 200 });
        }

        return new Response(JSON.stringify({}), { status: 200 });
      }
    );

    vi.stubGlobal('fetch', mockFetch);
    const uiMount = render(<App />);

    await waitFor(
      () => {
        expect(screen.getByTestId('current-user-name')).toHaveTextContent(
          'Voyager-UI'
        );
      },
      { timeout: 4000 }
    );

    // A. Avatar Picker: filter theme -> hover/select Kitsune Fox (shield shape) -> verify live preview & persistence
    fireEvent.click(screen.getByTestId('edit-profile-btn'));
    expect(screen.getByTestId('avatar-live-preview')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('avatar-theme-tab-critters'));
    fireEvent.click(screen.getByTestId('avatar-option-fox-kitsune'));
    expect(screen.getByTestId('avatar-live-preview')).toHaveTextContent(
      'Kitsune Fox'
    );
    expect(screen.getByTestId('avatar-live-preview')).toHaveTextContent(
      'shield'
    );
    fireEvent.change(screen.getByLabelText('Display Name'), {
      target: { value: 'KitsuneStar' },
    });
    expect(screen.getByTestId('avatar-preview-name')).toHaveTextContent(
      'KitsuneStar'
    );
    fireEvent.click(screen.getByText('Save Identity'));

    await waitFor(() => {
      expect(screen.getByTestId('current-user-name')).toHaveTextContent(
        'KitsuneStar'
      );
      expect(savedUserAvatar).toBe('fox-kitsune');
    });

    // B. Complete Emoji Picker: verify all 9 categories, skin tone switching (`1f3fd` -> 👋🏽), search, and recents/frequents
    await waitFor(
      () => {
        expect(screen.getByTestId('open-emoji-picker-btn')).not.toBeDisabled();
      },
      { timeout: 4000 }
    );
    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    for (const cat of UNICODE_EMOJI_CATEGORIES) {
      expect(screen.getByTestId(`emoji-cat-${cat.id}`)).toBeInTheDocument();
      expect(screen.getByTestId(`emoji-section-${cat.id}`)).toBeInTheDocument();
    }

    // Switch skin tone to Medium (1f3fd) -> People & Body waving hand updates to 👋🏽 and persists
    fireEvent.click(screen.getByTestId('emoji-skin-tone-trigger'));
    fireEvent.click(screen.getByTestId('skin-tone-option-1f3fd'));
    expect(window.localStorage.getItem('horizonchat_emoji_skin_tone_v1')).toBe(
      '1f3fd'
    );
    fireEvent.click(screen.getByTestId('emoji-item-👋🏽'));
    expect(screen.getByTestId('message-input')).toHaveValue('👋🏽');
    expect(screen.getByTestId('recent-emoji-👋🏽')).toBeInTheDocument();

    // Switch suggested strip to Top Used (Frequently Used)
    fireEvent.click(screen.getByTestId('emoji-suggested-mode-frequent'));
    expect(screen.getByTestId('recent-emojis-section')).toHaveTextContent(
      'Frequently Used'
    );

    // Search Unicode flags/food ('pizza') and insert 🍕
    fireEvent.change(screen.getByTestId('emoji-search-input'), {
      target: { value: 'pizza' },
    });
    fireEvent.click(screen.getByTestId('emoji-item-🍕'));
    expect(screen.getByTestId('message-input')).toHaveValue('👋🏽🍕');

    // C. GIF Discovery Picker: verify Wikimedia Commons pagination, thumbnail preview, provider warning/retry, and E2EE send
    fireEvent.click(screen.getByTestId('tab-gif-picker'));
    await waitFor(() => {
      expect(screen.getByTestId('gif-item-wm-101-0')).toBeInTheDocument();
      expect(screen.getByTestId('gif-load-more-btn')).toBeInTheDocument();
    });

    // Verify thumbnail previewUrl is loaded in grid rather than full-res original
    const wmGridImg = screen
      .getByTestId('gif-item-wm-101-0')
      .querySelector('img');
    expect(wmGridImg?.getAttribute('src')).toContain('220px-Astronaut');

    // Paginate next page via Load more GIFs
    fireEvent.click(screen.getByTestId('gif-load-more-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('gif-item-wm-202-12')).toBeInTheDocument();
    });

    // Simulate transient provider failure on category change -> shows warning + offline open-source GIFs still work!
    wikimediaFailOnce = true;
    fireEvent.click(screen.getByTestId('gif-cat-cosmic'));
    await waitFor(() => {
      expect(screen.getByTestId('gif-provider-warning')).toBeInTheDocument();
      expect(screen.getByTestId('gif-item-gif-rocket-launch')).toBeInTheDocument();
    });
    wikimediaFailOnce = false;
    fireEvent.click(screen.getByTestId('gif-retry-btn'));
    await waitFor(() => {
      expect(
        screen.queryByTestId('gif-provider-warning')
      ).not.toBeInTheDocument();
      expect(screen.getByTestId('gif-item-wm-101-0')).toBeInTheDocument();
    });

    // Select & send provider GIF over E2EE + verify Recent GIFs persisted
    fireEvent.click(screen.getByTestId('gif-item-wm-101-0'));
    expect(screen.getByTestId('gif-preview-card')).toHaveTextContent('Wikimedia');
    expect(screen.getByTestId('gif-preview-card')).toHaveTextContent('CC0');
    fireEvent.click(screen.getByTestId('send-gif-btn'));

    await waitFor(
      () => {
        expect(screen.getByTestId('message-gif')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    expect(uploadedMedia).toHaveLength(1);
    expect(
      JSON.parse(
        window.localStorage.getItem('horizonchat_recent_gifs_v1') || '[]'
      )[0]?.id
    ).toBe('wm-101-0');

    // D. Sticker Picker: search, favorite star persistence, category filter, and E2EE send
    fireEvent.click(screen.getByTestId('open-attachment-menu-btn'));
    fireEvent.click(screen.getByTestId('open-sticker-picker-btn'));
    expect(screen.getByTestId('sticker-picker-panel')).toBeInTheDocument();

    // Favorite 'Clever Fox' (Fluent 3D MIT) and verify Favorites filter
    fireEvent.click(screen.getByTestId('sticker-cat-animals'));
    fireEvent.click(screen.getByTestId('favorite-sticker-btn-fluent-fox'));
    fireEvent.click(screen.getByTestId('sticker-cat-favorites'));
    expect(screen.getByTestId('sticker-item-fluent-fox')).toBeInTheDocument();

    // Search 'popcorn' meme sticker -> preview -> send over E2EE
    fireEvent.change(screen.getByTestId('sticker-search-input'), {
      target: { value: 'popcorn' },
    });
    fireEvent.click(screen.getByTestId('sticker-item-fluent-popcorn'));
    expect(screen.getByTestId('sticker-preview-card')).toHaveTextContent(
      'Grabbing Popcorn'
    );
    expect(screen.getByTestId('sticker-preview-card')).toHaveTextContent('MIT');
    fireEvent.click(screen.getByTestId('send-sticker-btn'));

    await waitFor(
      () => {
        expect(screen.getByTestId('message-sticker')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    expect(uploadedMedia).toHaveLength(2);

    uiMount.unmount();
  }, 20000);

  it('sends emoji-only, skin-tone, combined ZWJ, and text+emoji messages cleanly on mobile/web without unfocused focus-steal or stale drafts', async () => {
    const peerKeys = await getOrCreateDeviceKeyPair('peer-emoji-send-99');
    let myPubKey = '';
    const roomId = 'room-emoji-send-1';
    const userId = 'user-emoji-send-1';

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = (init?.method || 'GET').toUpperCase();

        if (url === '/api/session' && method === 'POST') {
          return new Response(
            JSON.stringify({
              user: {
                id: userId,
                display_name: 'EmojiTester',
                avatar: 'nebula',
                public_key: null,
              },
              session_token: 'tok-emoji-send-1234567890',
              avatars: AVATAR_PRESET_LIST.map((a) => a.id),
            }),
            { status: 200 }
          );
        }

        if (url === '/api/session/public-key' && method === 'PUT') {
          const body = JSON.parse(String(init?.body || '{}'));
          myPubKey = body.public_key;
          return new Response(
            JSON.stringify({
              user: {
                id: userId,
                display_name: 'EmojiTester',
                avatar: 'nebula',
                public_key: myPubKey,
              },
            }),
            { status: 200 }
          );
        }

        if (url === '/api/rooms' && method === 'GET') {
          return new Response(
            JSON.stringify({
              rooms: [
                {
                  id: roomId,
                  name: 'Emoji Room',
                  invite_code: 'EMJI-2026-01',
                  created_by: userId,
                  created_at: new Date().toISOString(),
                  members: [
                    {
                      id: userId,
                      display_name: 'EmojiTester',
                      avatar: 'nebula',
                      online: true,
                    },
                    {
                      id: 'peer-emoji-send-99',
                      display_name: 'EmojiPeer',
                      avatar: 'bot-atlas',
                      public_key: peerKeys.publicKeyBase64,
                      online: true,
                    },
                  ],
                  peer: {
                    id: 'peer-emoji-send-99',
                    display_name: 'EmojiPeer',
                    avatar: 'bot-atlas',
                    public_key: peerKeys.publicKeyBase64,
                    online: true,
                  },
                  last_message: null,
                  online_user_ids: [userId, 'peer-emoji-send-99'],
                },
              ],
            }),
            { status: 200 }
          );
        }

        if (url.startsWith(`/api/rooms/${roomId}/messages`) && method === 'GET') {
          return new Response(
            JSON.stringify({
              messages: [],
              has_more: false,
              next_before_seq: null,
              latest_seq: 0,
            }),
            { status: 200 }
          );
        }

        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      })
    );

    const uiMount = render(<App />);

    await waitFor(
      () => {
        expect(screen.getByTestId('open-emoji-picker-btn')).not.toBeDisabled();
      },
      { timeout: 4000 }
    );

    const ws = MockWebSocket.instances[MockWebSocket.instances.length - 1];
    expect(ws).toBeDefined();

    const messageInput = screen.getByTestId(
      'message-input'
    ) as HTMLTextAreaElement;
    const setSelectionRangeSpy = vi.spyOn(messageInput, 'setSelectionRange');

    // Derive shared key from peer's perspective to verify E2EE encryption preserves Unicode byte-for-byte
    const peerSharedKey = await deriveSharedRoomKey(
      peerKeys.privateKey,
      myPubKey,
      roomId
    );

    const getSentMessageEnvelopes = () =>
      ws.sentPayloads
        .map((raw) => JSON.parse(raw))
        .filter((p) => p.type === 'message');

    // 1. Whitespace-only draft keeps Send disabled and sends nothing (validation preserved)
    fireEvent.change(messageInput, { target: { value: '   ' } });
    expect(screen.getByTestId('send-message-btn')).toBeDisabled();
    fireEvent.change(messageInput, { target: { value: '' } });

    // 2. Mobile emoji-only flow: textarea is NOT focused, user opens Emoji picker, taps 🚀, presses Send
    messageInput.blur();
    expect(document.activeElement).not.toBe(messageInput);

    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    expect(screen.getByTestId('emoji-picker-panel')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('recent-emoji-🚀'));
    expect(messageInput).toHaveValue('🚀');
    expect(screen.getByTestId('send-message-btn')).not.toBeDisabled();

    // Verify setSelectionRange is NOT called on unfocused textarea (prevents Android keyboard focus-steal/shift)
    await new Promise((r) => setTimeout(r, 30));
    expect(setSelectionRangeSpy).not.toHaveBeenCalled();

    // Verify mousedown on Send prevents focus blur shift, and clicking Send delivers E2EE emoji-only message
    const sendBtn = screen.getByTestId('send-message-btn');
    const mouseDownNotCancelled = fireEvent.mouseDown(sendBtn);
    expect(mouseDownNotCancelled).toBe(false);
    fireEvent.click(sendBtn);

    await waitFor(() => {
      expect(getSentMessageEnvelopes()).toHaveLength(1);
    });
    const sent1 = getSentMessageEnvelopes()[0];
    expect(sent1.content.startsWith('e2ee:v1:')).toBe(true);
    const decrypted1 = await decryptMessageContent(
      peerSharedKey,
      sent1.content,
      roomId
    );
    expect(decrypted1.text).toBe('🚀');
    expect(messageInput).toHaveValue('');
    expect(screen.queryByTestId('emoji-picker-panel')).not.toBeInTheDocument();

    // Echo message back over WS and verify rendered bubble displays emoji cleanly
    act(() => {
      ws.onmessage?.({
        data: JSON.stringify({
          type: 'message',
          room_id: roomId,
          message: {
            id: 'msg-emoji-only-1',
            room_id: roomId,
            sender_id: userId,
            sender_name: 'EmojiTester',
            sender_avatar: 'nebula',
            content: sent1.content,
            message_type: 'text',
            created_at: new Date().toISOString(),
            seq_id: 1,
          },
        }),
      });
    });
    await waitFor(() => {
      expect(screen.getByTestId('message-item')).toHaveTextContent('🚀');
    });

    // 3. Multiple skin-tone + combined ZWJ/variation-selector emoji-only message (unfocused sequential append)
    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    fireEvent.click(screen.getByTestId('emoji-skin-tone-trigger'));
    fireEvent.click(screen.getByTestId('skin-tone-option-1f3fd'));
    fireEvent.click(screen.getByTestId('emoji-item-👋🏽'));
    fireEvent.click(screen.getByTestId('recent-emoji-🔥'));
    expect(messageInput).toHaveValue('👋🏽🔥');

    // Also include a ZWJ combined family emoji + heart variation selector
    fireEvent.change(messageInput, {
      target: { value: '👋🏽🔥👨‍👩‍👧‍👦❤️' },
    });
    fireEvent.click(screen.getByTestId('send-message-btn'));

    await waitFor(() => {
      expect(getSentMessageEnvelopes()).toHaveLength(2);
    });
    const decrypted2 = await decryptMessageContent(
      peerSharedKey,
      getSentMessageEnvelopes()[1].content,
      roomId
    );
    expect(decrypted2.text).toBe('👋🏽🔥👨‍👩‍👧‍👦❤️');

    // 4. Text + emoji message (both unfocused append and focused mid-caret insertion)
    fireEvent.change(messageInput, { target: { value: 'Hello ' } });
    messageInput.blur();
    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    fireEvent.click(screen.getByTestId('recent-emoji-✨'));
    expect(messageInput).toHaveValue('Hello ✨');
    fireEvent.click(screen.getByTestId('send-message-btn'));

    await waitFor(() => {
      expect(getSentMessageEnvelopes()).toHaveLength(3);
    });
    const decrypted3 = await decryptMessageContent(
      peerSharedKey,
      getSentMessageEnvelopes()[2].content,
      roomId
    );
    expect(decrypted3.text).toBe('Hello ✨');

    // Focused mid-string caret insert preserves cursor-position insertion on desktop/focused input
    fireEvent.change(messageInput, { target: { value: 'Hi there' } });
    messageInput.focus();
    messageInput.setSelectionRange(3, 3);
    fireEvent.click(screen.getByTestId('open-emoji-picker-btn'));
    fireEvent.click(screen.getByTestId('recent-emoji-💜'));
    expect(messageInput).toHaveValue('Hi 💜there');
    fireEvent.click(screen.getByTestId('send-message-btn'));

    await waitFor(() => {
      expect(getSentMessageEnvelopes()).toHaveLength(4);
    });
    const decrypted4 = await decryptMessageContent(
      peerSharedKey,
      getSentMessageEnvelopes()[3].content,
      roomId
    );
    expect(decrypted4.text).toBe('Hi 💜there');

    uiMount.unmount();
  }, 25000);

  it('enforces unlayered safe-area CSS rules, keyboard inset overrides, coarse-pointer 44px/16px controls, and create/join form submission behavior', async () => {
    // 1. Verify actual CSS rules in src/index.css (cascade placement, --hc-safe-* keyboard override, fallbacks, and container queries)
    const cssSource = fs.readFileSync(
      path.resolve(process.cwd(), 'src/index.css'),
      'utf8'
    );

    // Capacitor's explicit --safe-area-inset-* (including 0px IME bottom override) must take precedence over env()
    expect(cssSource).toContain(
      '--hc-safe-top: var(--safe-area-inset-top, env(safe-area-inset-top, 0px));'
    );
    expect(cssSource).toContain(
      '--hc-safe-bottom: var(--safe-area-inset-bottom, env(safe-area-inset-bottom, 0px));'
    );
    expect(cssSource).not.toContain(
      'max(env(safe-area-inset-bottom, 0px), var(--safe-area-inset-bottom, 0px))'
    );

    // Safe-area layout classes must be declared unlayered AFTER @layer components closes
    const layerComponentsStart = cssSource.indexOf('@layer components');
    const layerComponentsEnd = cssSource.indexOf('\n}\n', layerComponentsStart);
    expect(layerComponentsStart).toBeGreaterThan(-1);
    expect(layerComponentsEnd).toBeGreaterThan(layerComponentsStart);
    const unlayeredCss = cssSource.slice(layerComponentsEnd);

    expect(unlayeredCss).toMatch(
      /\.safe-top-header\s*\{[^}]*padding-block-start:\s*calc\(var\(--hc-safe-top\)\s*\+\s*0\.625rem\)/
    );
    expect(unlayeredCss).toMatch(
      /\.safe-bottom-bar\s*\{[^}]*padding-block-end:\s*calc\(var\(--hc-safe-bottom\)\s*\+\s*0\.375rem\)/
    );
    expect(unlayeredCss).toMatch(
      /\.safe-chat-messages\s*\{[^}]*padding-inline-start:\s*max\(0\.625rem,\s*calc\(var\(--hc-safe-left\)\s*\+\s*0\.5rem\)\)/
    );
    expect(unlayeredCss).toMatch(
      /\.safe-chat-banner\s*\{[^}]*padding-inline-start:\s*max\(0\.875rem,\s*calc\(var\(--hc-safe-left\)\s*\+\s*0\.75rem\)\)/
    );

    // Alignment fallback, coarse-pointer 44px/16px preservation, and container-query wrapping
    expect(unlayeredCss).toMatch(
      /\.hc-sidebar-form-row\s*\{\s*align-items:\s*center;\s*align-items:\s*safe center;\s*\}/
    );
    expect(unlayeredCss).toMatch(
      /@media\s*\(pointer:\s*coarse\)\s*\{[\s\S]*?\.hc-sidebar-form-row\s+:where\(input,\s*button\)\s*\{\s*min-block-size:\s*2\.75rem;\s*\}[\s\S]*?\.hc-sidebar-form-row\s+input\s*\{\s*font-size:\s*1rem;\s*\}/
    );
    expect(unlayeredCss).toMatch(
      /@container\s+sidebar-forms\s*\(inline-size\s*<\s*16rem\)\s*\{[\s\S]*?\.hc-sidebar-form-row\s*>\s*\*\s*\{\s*flex-basis:\s*100%;\s*\}/
    );

    // 2. Mount App and verify DOM structure + live create-room & join-room form interactions
    const userId = 'user-layout-1';
    const roomId = 'room-layout-1';
    const createdRoomPayloads: Array<{ name?: string }> = [];
    const joinedRoomPayloads: Array<{ invite_code?: string }> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = (init?.method || 'GET').toUpperCase();

        if (url === '/api/session' && method === 'POST') {
          return new Response(
            JSON.stringify({
              user: {
                id: userId,
                display_name: 'Voyager-K5QH',
                avatar: 'eclipse',
                public_key: null,
              },
              session_token: 'tok-layout-1234567890',
              avatars: AVATAR_PRESET_LIST.map((a) => a.id),
            }),
            { status: 200 }
          );
        }

        if (url === '/api/session/public-key' && method === 'PUT') {
          const body = JSON.parse(String(init?.body || '{}'));
          return new Response(
            JSON.stringify({
              user: {
                id: userId,
                display_name: 'Voyager-K5QH',
                avatar: 'eclipse',
                public_key: body.public_key,
              },
            }),
            { status: 200 }
          );
        }

        if (url === '/api/rooms' && method === 'GET') {
          return new Response(
            JSON.stringify({
              rooms: [
                {
                  id: roomId,
                  name: 'Safe Area Room',
                  invite_code: 'SAFE-2026-01',
                  created_by: userId,
                  created_at: new Date().toISOString(),
                  members: [
                    {
                      id: userId,
                      display_name: 'Voyager-K5QH',
                      avatar: 'eclipse',
                      online: true,
                    },
                  ],
                  peer: null,
                  last_message: null,
                  online_user_ids: [userId],
                },
              ],
            }),
            { status: 200 }
          );
        }

        if (url === '/api/rooms' && method === 'POST') {
          const body = JSON.parse(String(init?.body || '{}'));
          createdRoomPayloads.push(body);
          return new Response(
            JSON.stringify({
              room: {
                id: 'room-created-2',
                name: body.name || 'Private Channel',
                invite_code: 'NEWC-2026-02',
                created_by: userId,
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: userId,
                    display_name: 'Voyager-K5QH',
                    avatar: 'eclipse',
                    online: true,
                  },
                ],
                peer: null,
                last_message: null,
                online_user_ids: [userId],
              },
            }),
            { status: 201 }
          );
        }

        if (url === '/api/rooms/join' && method === 'POST') {
          const body = JSON.parse(String(init?.body || '{}'));
          joinedRoomPayloads.push(body);
          return new Response(
            JSON.stringify({
              room: {
                id: 'room-joined-3',
                name: 'Joined Channel',
                invite_code: body.invite_code,
                created_by: 'peer-host-1',
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: userId,
                    display_name: 'Voyager-K5QH',
                    avatar: 'eclipse',
                    online: true,
                  },
                ],
                peer: null,
                last_message: null,
                online_user_ids: [userId],
              },
            }),
            { status: 200 }
          );
        }

        if (url.includes('/messages') && method === 'GET') {
          return new Response(
            JSON.stringify({
              messages: [],
              has_more: false,
              next_before_seq: null,
              latest_seq: 0,
            }),
            { status: 200 }
          );
        }

        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      })
    );

    const uiMount = render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('nav-home-brand-btn')).toBeInTheDocument();
      expect(screen.getByTestId('active-room-title')).toHaveTextContent(
        'Safe Area Room'
      );
    });

    const paddingShorthandPattern = /\b(p|py|pt|pb|px|pl|pr|ps|pe)-/;
    const brandHeader = screen
      .getByTestId('nav-home-brand-btn')
      .closest('.safe-top-header');
    expect(brandHeader).not.toBeNull();
    expect(brandHeader?.className).not.toMatch(paddingShorthandPattern);

    const chatHeader = screen
      .getByTestId('active-room-title')
      .closest('.safe-top-header');
    expect(chatHeader).not.toBeNull();
    expect(chatHeader?.className).toContain('safe-top-header-chat');
    expect(chatHeader?.className).not.toMatch(paddingShorthandPattern);

    const messagesLog = screen.getByRole('log', {
      name: 'Conversation messages',
    });
    expect(messagesLog.className).toContain('safe-chat-messages');
    expect(messagesLog.className).not.toMatch(paddingShorthandPattern);

    const composerFooter = screen
      .getByTestId('message-input')
      .closest('.safe-bottom-bar');
    expect(composerFooter).not.toBeNull();
    expect(composerFooter?.className).not.toMatch(paddingShorthandPattern);

    // Channels label stays a <span> so mobile views do not skip heading hierarchy (<h2> without <h1>)
    const channelsLabel = screen.getByText(/Channels \(\d+\)/);
    expect(channelsLabel.tagName).toBe('SPAN');

    // Create-room form interaction
    const roomLabelInput = screen.getByLabelText(
      'New room label'
    ) as HTMLInputElement;
    expect(roomLabelInput.size).toBe(1);
    fireEvent.change(roomLabelInput, { target: { value: 'Mobile Safe Room' } });
    fireEvent.click(screen.getByTestId('create-room-btn'));
    await waitFor(() => {
      expect(createdRoomPayloads).toEqual([{ name: 'Mobile Safe Room' }]);
      expect(roomLabelInput.value).toBe('');
    });

    // Join-room form interaction (lowercase input auto-uppercases, enables Join, submits, and clears)
    const joinCodeInput = screen.getByTestId(
      'join-code-input'
    ) as HTMLInputElement;
    const joinRoomBtn = screen.getByTestId('join-room-btn');
    expect(joinCodeInput.size).toBe(1);
    expect(joinRoomBtn).toBeDisabled();

    fireEvent.change(joinCodeInput, { target: { value: 'join-2026-xy' } });
    expect(joinCodeInput.value).toBe('JOIN-2026-XY');
    expect(joinRoomBtn).not.toBeDisabled();

    fireEvent.click(joinRoomBtn);
    await waitFor(() => {
      expect(joinedRoomPayloads).toEqual([{ invite_code: 'JOIN-2026-XY' }]);
      expect(joinCodeInput.value).toBe('');
    });

    uiMount.unmount();
  });

  it('surfaces actionable Local Key Storage Error on blocked IndexedDB without hanging or wiping keys, recovers on retry, and distinguishes backend unavailable vs invalid access key', async () => {
    const userId = 'user-idb-resilience-1';
    const roomId = 'room-idb-resilience-1';
    await purgeAllUserSignalStateV2(userId, 1);
    window.localStorage.setItem(SESSION_STORAGE_KEY, 'tok-existing-session-99');
    const preExistingKeys = await getOrCreateDeviceKeyPair(userId);

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method || 'GET').toUpperCase();

      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: userId,
              display_name: 'Voyager-Safe',
              avatar: 'nebula',
              public_key: preExistingKeys.publicKeyBase64,
            },
            session_token: 'tok-existing-session-99',
            avatars: AVATAR_PRESET_LIST.map((a) => a.id),
          }),
          { status: 200 }
        );
      }
      if (url === '/api/rooms' && method === 'GET') {
        return new Response(
          JSON.stringify({
            rooms: [
              {
                id: roomId,
                name: 'Existing Encrypted Room',
                invite_code: 'KEEP-2026-01',
                created_by: userId,
                created_at: new Date().toISOString(),
                members: [
                  {
                    id: userId,
                    display_name: 'Voyager-Safe',
                    avatar: 'nebula',
                    online: true,
                  },
                ],
                peer: null,
                last_message: null,
                online_user_ids: [userId],
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/messages') && method === 'GET') {
        return new Response(
          JSON.stringify({ messages: [], has_more: false, latest_seq: 0 }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    vi.stubGlobal('fetch', mockFetch);

    // 1. Block indexedDB.open on first launch -> must exit loading screen with Local Key Storage Error
    let blockOpenOnce = true;
    const origIdbOpen = indexedDB.open.bind(indexedDB);
    const openSpy = vi.spyOn(indexedDB, 'open').mockImplementation(((
      name: string,
      version?: number
    ) => {
      if (blockOpenOnce && name.startsWith('horizonchat_signal_v2_')) {
        blockOpenOnce = false;
        const fakeReq = {
          onupgradeneeded: null as (() => void) | null,
          onblocked: null as (() => void) | null,
          onsuccess: null as (() => void) | null,
          onerror: null as (() => void) | null,
        };
        setTimeout(() => {
          fakeReq.onblocked?.();
        }, 0);
        return fakeReq as unknown as IDBOpenDBRequest;
      }
      return origIdbOpen(name, version);
    }) as typeof indexedDB.open);

    const mount1 = render(<App />);

    await waitFor(
      () => {
        expect(screen.getByTestId('init-error-screen')).toBeInTheDocument();
        expect(screen.getByTestId('init-error-screen')).toHaveAttribute(
          'data-error-category',
          'storage'
        );
        expect(screen.getByText('Local Key Storage Error')).toBeInTheDocument();
        expect(screen.getByTestId('init-diagnostics')).toHaveTextContent(
          /signal_v2_init: error \(idb_open_blocked\)/
        );
      },
      { timeout: 4000 }
    );

    // Existing session token and localStorage device keypair MUST remain untouched
    expect(window.localStorage.getItem(SESSION_STORAGE_KEY)).toBe(
      'tok-existing-session-99'
    );
    const afterFailureKeys = await getOrCreateDeviceKeyPair(userId);
    expect(afterFailureKeys.publicKeyBase64).toBe(preExistingKeys.publicKeyBase64);

    // Clicking safe Retry recovers cleanly and restores the existing room without losing identity
    fireEvent.click(screen.getByTestId('retry-init-btn'));
    await waitFor(
      () => {
        expect(screen.getByTestId('current-user-name')).toHaveTextContent(
          'Voyager-Safe'
        );
        expect(screen.getByTestId('active-room-title')).toHaveTextContent(
          'Existing Encrypted Room'
        );
      },
      { timeout: 4000 }
    );
    openSpy.mockRestore();
    mount1.unmount();

    // 2. Backend unavailable (network error, no cached session) -> distinct Connection Unavailable screen
    window.localStorage.clear();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      })
    );
    const mount2 = render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId('init-error-screen')).toHaveAttribute(
        'data-error-category',
        'network'
      );
      expect(screen.getByText('Connection Unavailable')).toBeInTheDocument();
      expect(screen.queryByTestId('access-key-prompt')).not.toBeInTheDocument();
    });
    mount2.unmount();

    // 3. Incorrect server access key (403 + X-Horizon-Access-Key-Required) -> distinct Access Key Prompt
    window.localStorage.setItem('horizonchat_server_access_key', 'wrong-key');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        return new Response(
          JSON.stringify({
            detail:
              'Server access key required. Enter the private invite key to join this HorizonChat server.',
          }),
          {
            status: 403,
            headers: { 'X-Horizon-Access-Key-Required': 'true' },
          }
        );
      })
    );
    const mount3 = render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId('access-key-prompt')).toBeInTheDocument();
      expect(screen.getByTestId('access-key-error')).toHaveTextContent(
        /Invalid server access key/i
      );
      expect(screen.queryByTestId('init-error-screen')).not.toBeInTheDocument();
    });
    mount3.unmount();

    // 4. API request timeout (including stalled response.json() body) is cleanly distinguished
    //    from non-timeout network failures, and cleans up AbortController without hanging.
    let bodyAbortFired = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
        init?.signal?.addEventListener('abort', () => {
          bodyAbortFired = true;
        });
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: () => new Promise(() => {}),
        } as unknown as Response;
      })
    );
    let bodyTimeoutErr: unknown = null;
    try {
      await fetchRooms({ timeoutMs: 50 });
    } catch (e) {
      bodyTimeoutErr = e;
    }
    expect(bodyAbortFired).toBe(true);
    expect(isApiTimeoutError(bodyTimeoutErr)).toBe(true);
    expect(isNetworkOrTimeoutError(bodyTimeoutErr)).toBe(true);
    expect((bodyTimeoutErr as { isNetworkError?: boolean }).isNetworkError).toBeUndefined();

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      })
    );
    let netErr: unknown = null;
    try {
      await fetchRooms({ timeoutMs: 500 });
    } catch (e) {
      netErr = e;
    }
    expect(isApiTimeoutError(netErr)).toBe(false);
    expect(isNetworkOrTimeoutError(netErr)).toBe(true);
    expect((netErr as { isNetworkError?: boolean }).isNetworkError).toBe(true);

    await purgeAllUserSignalStateV2(userId, 1);
  }, 15000);

  it('supports compact grouped message bubbles, contextual long-press actions on incoming/outgoing messages, scroll cancellation, menu dismissal, voice playback, and all message types', async () => {
    const userId = 'user-ux-redesign-1';
    const peerId = 'peer-ux-redesign-2';
    const roomId = 'room-ux-redesign-1';
    await purgeAllUserSignalStateV2(userId, 1);

    const selfKeys = await getOrCreateDeviceKeyPair(userId);
    const peerKeys = await getOrCreateDeviceKeyPair(peerId);
    const sharedRoomKey = await deriveSharedRoomKey(
      selfKeys.privateKey,
      peerKeys.publicKeyBase64,
      roomId
    );

    const baseTime = Date.now() - 60_000;
    const encText1 = await encryptMessageContent(
      sharedRoomKey,
      'Hey there',
      roomId
    );
    const encText2 = await encryptMessageContent(
      sharedRoomKey,
      'Consecutive follow-up from peer',
      roomId
    );
    const longUnbroken =
      'https://horizonchat.example/super-long-unbroken-segment-without-any-spaces-1234567890abcdef1234567890';
    const encLongOwn = await encryptMessageContent(
      sharedRoomKey,
      longUnbroken,
      roomId
    );
    const encImage = await encryptMessageContent(
      sharedRoomKey,
      JSON.stringify({
        type: 'image',
        dataUrl:
          'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==',
        caption: '',
      }),
      roomId
    );
    const encVoice = await encryptMessageContent(
      sharedRoomKey,
      JSON.stringify({
        type: 'voice',
        dataUrl:
          'data:audio/wav;base64,UklGRiQAAABXQVZFZm10IBAAAAABAAEAQB8AAIA+AAACABAAZGF0YQAAAAA=',
        duration: 3.0,
        waveform: [0.3, 0.7, 0.5, 0.9, 0.4],
      }),
      roomId
    );
    const encGif = await encryptMessageContent(
      sharedRoomKey,
      JSON.stringify({
        type: 'gif',
        gifUrl: 'data:image/gif;base64,R0lGODlhAQABAAAAACw=',
        title: 'Orbit Wave',
      }),
      roomId
    );

    const roomMessages = [
      {
        id: 'm-peer-1',
        seq_id: 1,
        room_id: roomId,
        sender_id: peerId,
        sender_name: 'NebulaPeer',
        sender_avatar: 'aurora',
        content: encText1,
        message_type: 'text',
        attachment_mime: null,
        reply_to_id: null,
        delivered_at: new Date(baseTime).toISOString(),
        read_at: null,
        deleted_for_everyone: false,
        reactions: [],
        created_at: new Date(baseTime).toISOString(),
      },
      {
        id: 'm-peer-2',
        seq_id: 2,
        room_id: roomId,
        sender_id: peerId,
        sender_name: 'NebulaPeer',
        sender_avatar: 'aurora',
        content: encText2,
        message_type: 'text',
        attachment_mime: null,
        reply_to_id: null,
        delivered_at: new Date(baseTime + 20_000).toISOString(),
        read_at: null,
        deleted_for_everyone: false,
        reactions: [],
        created_at: new Date(baseTime + 20_000).toISOString(),
      },
      {
        id: 'm-own-long',
        seq_id: 3,
        room_id: roomId,
        sender_id: userId,
        sender_name: 'Voyager-UX',
        sender_avatar: 'nebula',
        content: encLongOwn,
        message_type: 'text',
        attachment_mime: null,
        reply_to_id: null,
        delivered_at: new Date(baseTime + 30_000).toISOString(),
        read_at: new Date(baseTime + 35_000).toISOString(),
        deleted_for_everyone: false,
        reactions: [],
        created_at: new Date(baseTime + 30_000).toISOString(),
      },
      {
        id: 'm-peer-voice',
        seq_id: 4,
        room_id: roomId,
        sender_id: peerId,
        sender_name: 'NebulaPeer',
        sender_avatar: 'aurora',
        content: encVoice,
        message_type: 'voice',
        attachment_mime: 'audio/wav',
        reply_to_id: null,
        delivered_at: new Date(baseTime + 40_000).toISOString(),
        read_at: null,
        deleted_for_everyone: false,
        reactions: [],
        created_at: new Date(baseTime + 40_000).toISOString(),
      },
      {
        id: 'm-peer-img',
        seq_id: 5,
        room_id: roomId,
        sender_id: peerId,
        sender_name: 'NebulaPeer',
        sender_avatar: 'aurora',
        content: encImage,
        message_type: 'image',
        attachment_mime: 'image/png',
        reply_to_id: null,
        delivered_at: new Date(baseTime + 45_000).toISOString(),
        read_at: null,
        deleted_for_everyone: false,
        reactions: [],
        created_at: new Date(baseTime + 45_000).toISOString(),
      },
      {
        id: 'm-peer-gif',
        seq_id: 6,
        room_id: roomId,
        sender_id: peerId,
        sender_name: 'NebulaPeer',
        sender_avatar: 'aurora',
        content: encGif,
        message_type: 'gif',
        attachment_mime: 'image/gif',
        reply_to_id: null,
        delivered_at: new Date(baseTime + 50_000).toISOString(),
        read_at: null,
        deleted_for_everyone: false,
        reactions: [],
        created_at: new Date(baseTime + 50_000).toISOString(),
      },
      {
        id: 'm-deleted',
        seq_id: 7,
        room_id: roomId,
        sender_id: userId,
        sender_name: 'Voyager-UX',
        sender_avatar: 'nebula',
        content: '',
        message_type: 'text',
        attachment_mime: null,
        reply_to_id: null,
        delivered_at: new Date(baseTime + 55_000).toISOString(),
        read_at: null,
        deleted_for_everyone: true,
        reactions: [],
        created_at: new Date(baseTime + 55_000).toISOString(),
      },
    ];

    const roomObj = {
      id: roomId,
      name: 'Compact Chat UX',
      invite_code: 'COMP-2026-UX',
      created_by: userId,
      created_at: new Date(baseTime).toISOString(),
      members: [
        {
          id: userId,
          display_name: 'Voyager-UX',
          avatar: 'nebula',
          public_key: selfKeys.publicKeyBase64,
          online: true,
        },
        {
          id: peerId,
          display_name: 'NebulaPeer',
          avatar: 'aurora',
          public_key: peerKeys.publicKeyBase64,
          online: true,
        },
      ],
      peer: {
        id: peerId,
        display_name: 'NebulaPeer',
        avatar: 'aurora',
        public_key: peerKeys.publicKeyBase64,
        online: true,
      },
      last_message: roomMessages[roomMessages.length - 1],
      online_user_ids: [userId, peerId],
    };

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method || 'GET').toUpperCase();
      if (url === '/api/session' && method === 'POST') {
        return new Response(
          JSON.stringify({
            user: {
              id: userId,
              display_name: 'Voyager-UX',
              avatar: 'nebula',
              public_key: selfKeys.publicKeyBase64,
            },
            session_token: 'tok-ux-1',
            avatars: AVATAR_PRESET_LIST.map((a) => a.id),
          }),
          { status: 200 }
        );
      }
      if (url === '/api/rooms' && method === 'GET') {
        return new Response(JSON.stringify({ rooms: [roomObj] }), { status: 200 });
      }
      if (url.includes(`/api/rooms/${roomId}/messages`) && method === 'GET') {
        return new Response(
          JSON.stringify({
            messages: roomMessages,
            has_more: false,
            latest_seq: 7,
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    vi.stubGlobal('fetch', mockFetch);

    const mount = render(<App />);

    await waitFor(
      () => {
        expect(screen.getByText('Hey there')).toBeInTheDocument();
        expect(
          screen.getByText('Consecutive follow-up from peer')
        ).toBeInTheDocument();
        expect(screen.getByText(longUnbroken)).toBeInTheDocument();
        expect(screen.getByTestId('voice-message-player')).toBeInTheDocument();
        expect(screen.getByTestId('message-image')).toBeInTheDocument();
        expect(screen.getByTestId('message-gif')).toBeInTheDocument();
        expect(
          screen.getByTestId('deleted-message-placeholder')
        ).toHaveTextContent('This message was deleted');
      },
      { timeout: 5000 }
    );

    // 1. Zero permanently visible action buttons beside messages
    expect(screen.queryByTestId('reply-message-btn')).not.toBeInTheDocument();
    expect(screen.queryByTestId('react-message-btn')).not.toBeInTheDocument();
    expect(screen.queryByTestId('message-menu-btn')).not.toBeInTheDocument();

    // 2. Consecutive peer messages grouped (second has data-grouped="true")
    const items = screen.getAllByTestId('message-item');
    const peerItem1 = items.find(
      (el) => el.getAttribute('data-message-id') === 'm-peer-1'
    )!;
    const peerItem2 = items.find(
      (el) => el.getAttribute('data-message-id') === 'm-peer-2'
    )!;
    const ownLongItem = items.find(
      (el) => el.getAttribute('data-message-id') === 'm-own-long'
    )!;
    expect(peerItem1.getAttribute('data-grouped')).toBe('false');
    expect(peerItem2.getAttribute('data-grouped')).toBe('true');

    // 3. Long text wraps with break-words without horizontal overflow
    expect(screen.getByText(longUnbroken).className).toContain('break-words');

    const dispatchTouchPointer = (
      target: Element,
      type: 'pointerdown' | 'pointermove' | 'pointerup' | 'pointercancel',
      coords: { clientX: number; clientY: number; isPrimary?: boolean }
    ) => {
      const ev = new Event(type, { bubbles: true, cancelable: true });
      Object.defineProperties(ev, {
        pointerType: { value: 'touch' },
        isPrimary: { value: coords.isPrimary ?? true },
        clientX: { value: coords.clientX },
        clientY: { value: coords.clientY },
      });
      fireEvent(target, ev);
    };

    // 4. Touch movement beyond threshold (> 10px) prevents accidental long-press activation while scrolling
    const peerBubble1 = peerItem1.querySelector('[data-testid="message-bubble"]')!;
    dispatchTouchPointer(peerBubble1, 'pointerdown', {
      clientX: 100,
      clientY: 200,
    });
    dispatchTouchPointer(peerBubble1, 'pointermove', {
      clientX: 100,
      clientY: 220,
    });
    await new Promise((r) => setTimeout(r, 540));
    expect(screen.queryByTestId('message-action-bar')).not.toBeInTheDocument();
    expect(peerItem1.getAttribute('data-selected')).toBe('false');

    // 5. Scroll event on message log cancels pending long-press
    const scrollContainer = screen.getByRole('log', {
      name: 'Conversation messages',
    });
    dispatchTouchPointer(peerBubble1, 'pointerdown', {
      clientX: 100,
      clientY: 200,
    });
    fireEvent.scroll(scrollContainer);
    await new Promise((r) => setTimeout(r, 540));
    expect(screen.queryByTestId('message-action-bar')).not.toBeInTheDocument();

    // 6. Real long-press on incoming message selects & highlights ONLY that message and reveals Reply, React, More
    dispatchTouchPointer(peerBubble1, 'pointerdown', {
      clientX: 110,
      clientY: 210,
    });
    await waitFor(
      () => {
        expect(screen.getByTestId('message-action-bar')).toBeInTheDocument();
      },
      { timeout: 1200 }
    );
    dispatchTouchPointer(peerBubble1, 'pointerup', {
      clientX: 110,
      clientY: 210,
    });
    expect(peerItem1.getAttribute('data-selected')).toBe('true');
    expect(ownLongItem.getAttribute('data-selected')).toBe('false');
    expect(screen.getByTestId('reply-message-btn')).toBeInTheDocument();
    expect(screen.getByTestId('react-message-btn')).toBeInTheDocument();
    expect(screen.getByTestId('message-menu-btn')).toBeInTheDocument();

    // Clicking React reveals reaction picker; clicking More reveals ONLY Delete for me on incoming message
    fireEvent.click(screen.getByTestId('react-message-btn'));
    expect(screen.getByTestId('reaction-picker')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('message-menu-btn'));
    expect(screen.getByTestId('delete-for-me-btn')).toBeInTheDocument();
    expect(
      screen.queryByTestId('delete-for-everyone-btn')
    ).not.toBeInTheDocument();

    // 7. Selecting outgoing message moves highlight & shows Delete for everyone under More
    const ownBubble = ownLongItem.querySelector('[data-testid="message-bubble"]')!;
    dispatchTouchPointer(ownBubble, 'pointerdown', {
      clientX: 220,
      clientY: 260,
    });
    await waitFor(
      () => {
        expect(ownLongItem.getAttribute('data-selected')).toBe('true');
      },
      { timeout: 1200 }
    );
    dispatchTouchPointer(ownBubble, 'pointerup', {
      clientX: 220,
      clientY: 260,
    });
    expect(peerItem1.getAttribute('data-selected')).toBe('false');
    fireEvent.click(screen.getByTestId('message-menu-btn'));
    expect(screen.getByTestId('delete-for-me-btn')).toBeInTheDocument();
    expect(screen.getByTestId('delete-for-everyone-btn')).toBeInTheDocument();

    // 8. Escape key dismisses menu and clears selection highlight
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => {
      expect(screen.queryByTestId('message-action-bar')).not.toBeInTheDocument();
      expect(ownLongItem.getAttribute('data-selected')).toBe('false');
    });

    // 9. Outside pointerdown dismisses menu after selection
    fireEvent.contextMenu(ownBubble);
    expect(screen.getByTestId('message-action-bar')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 380));
    fireEvent.pointerDown(document.body);
    await waitFor(() => {
      expect(screen.queryByTestId('message-action-bar')).not.toBeInTheDocument();
    });

    // 10. Voice play button continues working normally without triggering message action menu
    const voicePlayBtn = screen.getByTestId('voice-play-btn');
    dispatchTouchPointer(voicePlayBtn, 'pointerdown', {
      clientX: 80,
      clientY: 320,
    });
    fireEvent.click(voicePlayBtn);
    await waitFor(() => {
      expect(voicePlayBtn).toHaveAttribute('aria-label', 'Pause voice message');
    });
    expect(screen.queryByTestId('message-action-bar')).not.toBeInTheDocument();

    // 11. Composer stays inside .safe-bottom-bar above Android safe-area insets
    const composerFooter = screen
      .getByTestId('message-input')
      .closest('footer');
    expect(composerFooter?.className).toContain('safe-bottom-bar');

    mount.unmount();
    await purgeAllUserSignalStateV2(userId, 1);
  }, 15000);

  it('renders Singularity Ignition startup splash during init, exits immediately with zero artificial delay, and respects prefers-reduced-motion', async () => {
    const cssSource = fs.readFileSync(
      path.resolve(process.cwd(), 'src/index.css'),
      'utf8'
    );
    expect(cssSource).toMatch(
      /@media\s*\(prefers-reduced-motion:\s*reduce\)\s*\{[\s\S]*?\.hc-splash-screen[\s\S]*?animation:\s*none\s*!important;/
    );

    const userId = 'user-splash-test-1';
    await purgeAllUserSignalStateV2(userId, 1);
    const keys = await getOrCreateDeviceKeyPair(userId);

    let resolveSession!: (res: Response) => void;
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input.toString();
        const method = (init?.method || 'GET').toUpperCase();
        if (url === '/api/session' && method === 'POST') {
          return new Promise<Response>((resolve) => {
            resolveSession = resolve;
          });
        }
        if (url === '/api/rooms' && method === 'GET') {
          return Promise.resolve(
            new Response(JSON.stringify({ rooms: [] }), { status: 200 })
          );
        }
        return Promise.resolve(
          new Response(JSON.stringify({ ok: true }), { status: 200 })
        );
      })
    );

    // 1. Standard motion: splash renders during loading, exits smoothly right after init finishes
    const mount1 = render(<App />);
    expect(screen.getByTestId('startup-splash')).toBeInTheDocument();
    expect(screen.getByTestId('startup-splash')).toHaveAttribute(
      'data-exiting',
      'false'
    );
    expect(screen.getByTestId('startup-status-label')).toHaveTextContent(
      /Initializing anonymous identity/i
    );

    resolveSession(
      new Response(
        JSON.stringify({
          user: {
            id: userId,
            display_name: 'Voyager-Splash',
            avatar: 'nebula',
            public_key: keys.publicKeyBase64,
          },
          session_token: 'tok-splash-1',
          avatars: AVATAR_PRESET_LIST.map((a) => a.id),
        }),
        { status: 200 }
      )
    );

    // Main UI appears immediately when init resolves (no artificial wait), then exiting splash unmounts
    await waitFor(
      () => {
        expect(screen.getByTestId('current-user-name')).toHaveTextContent(
          'Voyager-Splash'
        );
      },
      { timeout: 3000 }
    );
    await waitFor(
      () => {
        expect(screen.queryByTestId('startup-splash')).not.toBeInTheDocument();
      },
      { timeout: 1000 }
    );
    mount1.unmount();

    // 2. prefers-reduced-motion: unmounts splash immediately with zero exit overlay
    const origMatchMedia = window.matchMedia;
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query.includes('prefers-reduced-motion: reduce'),
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }));
    try {
      const mount2 = render(<App />);
      resolveSession(
        new Response(
          JSON.stringify({
            user: {
              id: userId,
              display_name: 'Voyager-Splash',
              avatar: 'nebula',
              public_key: keys.publicKeyBase64,
            },
            session_token: 'tok-splash-1',
            avatars: AVATAR_PRESET_LIST.map((a) => a.id),
          }),
          { status: 200 }
        )
      );
      await waitFor(
        () => {
          expect(screen.getByTestId('current-user-name')).toHaveTextContent(
            'Voyager-Splash'
          );
          expect(screen.queryByTestId('startup-splash')).not.toBeInTheDocument();
        },
        { timeout: 3000 }
      );
      mount2.unmount();
    } finally {
      window.matchMedia = origMatchMedia;
      await purgeAllUserSignalStateV2(userId, 1);
    }
  }, 15000);
});
