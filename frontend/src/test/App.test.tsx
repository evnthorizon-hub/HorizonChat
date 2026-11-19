import React, { act } from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { SESSION_STORAGE_KEY } from '../api';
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
  setPeerKeyTrustDecision,
} from '../crypto';

class MockWebSocket {
  static OPEN = 1;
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

    // 3. Click Reply -> shows reply composer banner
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

    // 5. Delete own message
    fireEvent.click(screen.getByTestId('delete-message-btn'));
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

    await waitFor(() => {
      expect(screen.getByTestId('message-gif')).toBeInTheDocument();
    });
    expect(String(uploadedMediaPayloads[0].content).startsWith('e2ee:v1:')).toBe(true);

    // 3. Sticker Picker -> select pack, preview and send encrypted animated sticker
    fireEvent.click(screen.getByTestId('open-sticker-picker-btn'));
    fireEvent.click(screen.getByTestId('sticker-pack-cosmic'));
    fireEvent.click(screen.getByTestId('sticker-item-cosmic-rocket'));
    expect(screen.getByTestId('sticker-preview-card')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('send-sticker-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('message-sticker')).toBeInTheDocument();
    });
    expect(String(uploadedMediaPayloads[1].content).startsWith('e2ee:v1:')).toBe(true);

    // 4. Voice Recording -> start & cancel, then start & send encrypted voice message
    fireEvent.click(screen.getByTestId('voice-record-btn'));
    expect(screen.getByTestId('voice-recording-bar')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('cancel-voice-btn'));
    expect(screen.queryByTestId('voice-recording-bar')).not.toBeInTheDocument();

    fireEvent.click(screen.getByTestId('voice-record-btn'));
    expect(screen.getByTestId('voice-recording-bar')).toBeInTheDocument();
    fireEvent.click(screen.getByTestId('send-voice-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('voice-message-player')).toBeInTheDocument();
      expect(screen.getByTestId('voice-waveform')).toBeInTheDocument();
    });
    expect(String(uploadedMediaPayloads[2].content).startsWith('e2ee:v1:')).toBe(true);
  });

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
  });
});
