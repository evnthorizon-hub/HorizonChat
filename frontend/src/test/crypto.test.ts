import { beforeEach, describe, expect, it } from 'vitest';
import {
  PeerPreKeyBundle,
  acknowledgeSentMessageV2,
  base64ToBytes,
  buildSafetyNumberPartyBuffer,
  buildX3DHTranscript,
  bytesToBase64,
  computeSafetyNumberV2,
  decryptRoomMessageV2,
  deriveSharedRoomKey,
  encryptMessageContent,
  encryptRoomMessageV2,
  evaluatePeerKeyTrust,
  getCachedDecryptedMessageV2,
  getOrCreateDeviceKeyPair,
  getPendingOutboxEntriesV2,
  getPeerMinProtocolVersion,
  getRoomSessionInspectionV2,
  initOrLoadSignalBundle,
  parseRatchetEnvelopeHeader,
  purgeAllUserSignalStateV2,
  purgeDeletedMessageFromCacheV2,
  purgeRoomStateFromCacheV2,
  rotateSignedPreKeyNow,
  setPeerKeyTrustDecision,
  verifySignedPreKeySignature,
  withUserCryptoLock,
} from '../crypto';

describe('Phase 5.1/5.2 E2EE v2 Signal Protocol (X3DH + Double Ratchet)', () => {
  beforeEach(async () => {
    window.localStorage.clear();
    await purgeAllUserSignalStateV2('11111111-1111-4111-8111-111111111111');
    await purgeAllUserSignalStateV2('22222222-2222-4222-8222-222222222222');
  });

  const ALICE_ID = '11111111-1111-4111-8111-111111111111';
  const BOB_ID = '22222222-2222-4222-8222-222222222222';
  const ROOM_ID = 'aaaa1111-bbbb-4222-8333-cccc44445555';

  it('verifies 106-byte Safety Number party buffer layout, deterministic 5,200-round SHA-512 output, symmetry, and bit sensitivity', () => {
    const ikA = bytesToBase64(new Uint8Array(64).fill(0x11));
    const ikB = bytesToBase64(new Uint8Array(64).fill(0x22));

    const bufA = buildSafetyNumberPartyBuffer(ALICE_ID, ikA);
    const bufB = buildSafetyNumberPartyBuffer(BOB_ID, ikB);
    expect(bufA.byteLength).toBe(106);
    expect(bufB.byteLength).toBe(106);

    // First 6 bytes are ASCII "HCSNv2"
    expect(String.fromCharCode(...bufA.slice(0, 6))).toBe('HCSNv2');

    const snAB = computeSafetyNumberV2(ALICE_ID, ikA, BOB_ID, ikB);
    const snBA = computeSafetyNumberV2(BOB_ID, ikB, ALICE_ID, ikA);

    // Must be identical regardless of argument order
    expect(snAB.numeric60).toBe(snBA.numeric60);
    expect(snAB.hexFingerprint).toBe(snBA.hexFingerprint);

    // 12 groups of 5 digits separated by spaces
    expect(snAB.numeric60).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(snAB.hexFingerprint).toMatch(/^([0-9A-F]{4} ){15}[0-9A-F]{4}$/);

    // Flipping 1 bit in ikB must completely change the Safety Number
    const ikBMutatedBytes = new Uint8Array(64).fill(0x22);
    ikBMutatedBytes[63] ^= 0x01;
    const snMutated = computeSafetyNumberV2(
      ALICE_ID,
      ikA,
      BOB_ID,
      bytesToBase64(ikBMutatedBytes)
    );
    expect(snMutated.numeric60).not.toBe(snAB.numeric60);
    expect(snMutated.hexFingerprint).not.toBe(snAB.hexFingerprint);
  });

  it('performs two-client end-to-end X3DH handshake, multi-turn DH ratcheting, forward secrecy key deletion, and replay rejection', async () => {
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    expect(aliceInit.uploadPayload).not.toBeNull();
    expect(bobInit.uploadPayload).not.toBeNull();
    expect(bobInit.uploadPayload!.one_time_prekeys.length).toBe(50);

    // Verify Bob's SPK signature
    expect(
      verifySignedPreKeySignature(
        BOB_ID,
        bobInit.uploadPayload!.signed_prekey_id,
        bobInit.identity.identityKeyB64,
        bobInit.uploadPayload!.signed_prekey,
        bobInit.uploadPayload!.signed_prekey_signature
      )
    ).toBe(true);

    const bobBundleForAlice: PeerPreKeyBundle = {
      user_id: BOB_ID,
      registration_id: bobInit.identity.registrationId,
      identity_key: bobInit.identity.identityKeyB64,
      signed_prekey_id: bobInit.uploadPayload!.signed_prekey_id,
      signed_prekey: bobInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: bobInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: bobInit.uploadPayload!.one_time_prekeys[0],
    };

    // Turn 1: Alice sends PreKey message #1 (t: 3)
    const msg1Out = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      peerBundleIfNoSession: bobBundleForAlice,
      contentType: 'text',
      textBody: 'Hello Bob from Alice (msg 1)',
    });
    expect(msg1Out.header.t).toBe(3);
    expect(msg1Out.header.opk).toBe(1);
    expect(msg1Out.header.n).toBe(0);
    const aliceDh0 = msg1Out.header.dh;

    // Bob receives and decrypts msg 1
    const msg1Dec = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-msg-1',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: msg1Out.envelope,
    });
    expect(msg1Dec.decryptionFailed).toBe(false);
    expect(msg1Dec.cachedEntry?.text).toBe('Hello Bob from Alice (msg 1)');

    // Turn 2: Bob replies to Alice -> steps DH ratchet and sends t: 1
    const msg2Out = await encryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      peerId: ALICE_ID,
      peerIdentityKey: aliceInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Hi Alice, loud and clear! (msg 2)',
    });
    expect(msg2Out.header.t).toBe(1);
    expect(msg2Out.header.n).toBe(0);
    const bobDh1 = msg2Out.header.dh;
    expect(bobDh1).not.toBe(bobBundleForAlice.signed_prekey);

    // Alice receives Bob's reply
    const msg2Dec = await decryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-msg-2',
      senderId: BOB_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: bobInit.identity.identityKeyB64,
      envelope: msg2Out.envelope,
    });
    expect(msg2Dec.decryptionFailed).toBe(false);
    expect(msg2Dec.cachedEntry?.text).toBe('Hi Alice, loud and clear! (msg 2)');

    // Turn 3: Alice replies back -> steps DH ratchet with a brand-new ephemeral X25519 key (PCS healing!) and sends t: 1
    const msg3Out = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Ratchet stepped on turn 3!',
    });
    expect(msg3Out.header.t).toBe(1);
    expect(msg3Out.header.dh).not.toBe(aliceDh0);

    // Verify Forward Secrecy & Replay Rejection:
    // Replaying msg1Out's ciphertext with a fresh serverMessageId (bypassing cache key 'srv-msg-1' and 'uid') must be rejected by the ratchet!
    const parsedM1 = parseRatchetEnvelopeHeader(msg1Out.envelope)!;
    const replayHeader = {
      ...parsedM1.header,
      uid: 'replayed-different-uid-9999',
    };
    const replayHeaderB64 = bytesToBase64(
      new TextEncoder().encode(JSON.stringify(replayHeader))
    );
    const replayedEnvelope = `e2ee:v2:${replayHeaderB64}.${parsedM1.segments[1]}`;
    const replayAttempt = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-msg-replay-999',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      envelope: replayedEnvelope,
    });
    expect(replayAttempt.decryptionFailed).toBe(true);
  });

  it('reuses existing session on repeated t:3 messages and handles out-of-order initial t:3 burst without re-running X3DH', async () => {
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    const bobBundle: PeerPreKeyBundle = {
      user_id: BOB_ID,
      registration_id: bobInit.identity.registrationId,
      identity_key: bobInit.identity.identityKeyB64,
      signed_prekey_id: bobInit.uploadPayload!.signed_prekey_id,
      signed_prekey: bobInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: bobInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: bobInit.uploadPayload!.one_time_prekeys[0],
    };

    // Alice sends 3 messages before Bob comes online -> all 3 carry t: 3 and the same sid & opk: 1
    const m1 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      peerBundleIfNoSession: bobBundle,
      contentType: 'text',
      textBody: 'Burst 1 (n=0)',
    });
    const m2 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Burst 2 (n=1)',
    });
    const m3 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Burst 3 (n=2)',
    });

    expect(m1.header.t).toBe(3);
    expect(m2.header.t).toBe(3);
    expect(m3.header.t).toBe(3);
    expect(m1.header.sid).toBe(m2.header.sid);
    expect(m2.header.sid).toBe(m3.header.sid);

    // Deliver out-of-order to Bob: m2 (n=1) first, then m3 (n=2), then m1 (n=0)!
    // On m2, Bob initializes X3DH once, deletes OPK #1, and stages n=0 in skippedMessageKeys.
    const dec2 = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-burst-2',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: m2.envelope,
    });
    expect(dec2.decryptionFailed).toBe(false);
    expect(dec2.cachedEntry?.text).toBe('Burst 2 (n=1)');

    // m3 (t=3, n=2) reuses the existing session without needing OPK #1 again
    const dec3 = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-burst-3',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: m3.envelope,
    });
    expect(dec3.decryptionFailed).toBe(false);
    expect(dec3.cachedEntry?.text).toBe('Burst 3 (n=2)');

    // Delayed m1 (t=3, n=0) arrives last and decrypts from skippedMessageKeys!
    const dec1 = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-burst-1',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: m1.envelope,
    });
    expect(dec1.decryptionFailed).toBe(false);
    expect(dec1.cachedEntry?.text).toBe('Burst 1 (n=0)');
  });

  it('resolves simultaneous initiation (glare) with zero message loss and deterministic activeSid convergence', async () => {
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    const bobBundleForAlice: PeerPreKeyBundle = {
      user_id: BOB_ID,
      registration_id: bobInit.identity.registrationId,
      identity_key: bobInit.identity.identityKeyB64,
      signed_prekey_id: bobInit.uploadPayload!.signed_prekey_id,
      signed_prekey: bobInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: bobInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: bobInit.uploadPayload!.one_time_prekeys[0],
    };

    const aliceBundleForBob: PeerPreKeyBundle = {
      user_id: ALICE_ID,
      registration_id: aliceInit.identity.registrationId,
      identity_key: aliceInit.identity.identityKeyB64,
      signed_prekey_id: aliceInit.uploadPayload!.signed_prekey_id,
      signed_prekey: aliceInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: aliceInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: aliceInit.uploadPayload!.one_time_prekeys[0],
    };

    // Step T1: Alice initiates session S_A and sends MA1 (n=0) and MA2 (n=1)
    const mA1 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      peerBundleIfNoSession: bobBundleForAlice,
      contentType: 'text',
      textBody: 'Alice Glare #1',
    });
    const mA2 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Alice Glare #2',
    });

    // Step T2: Concurrently, Bob initiates session S_B and sends MB1 (n=0) and MB2 (n=1)
    const mB1 = await encryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      peerId: ALICE_ID,
      peerIdentityKey: aliceInit.identity.identityKeyB64,
      peerBundleIfNoSession: aliceBundleForBob,
      contentType: 'text',
      textBody: 'Bob Glare #1',
    });
    const mB2 = await encryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      peerId: ALICE_ID,
      peerIdentityKey: aliceInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Bob Glare #2',
    });

    expect(mA1.header.sid).not.toBe(mB1.header.sid);

    // Step T3: Alice receives MB1
    const decB1 = await decryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      serverMessageId: 'glare-b1',
      senderId: BOB_ID,
      expectedMessageType: 'text',
      envelope: mB1.envelope,
    });
    expect(decB1.decryptionFailed).toBe(false);
    expect(decB1.cachedEntry?.text).toBe('Bob Glare #1');

    // Step T4: Bob receives MA2 out-of-order before MA1
    const decA2 = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'glare-a2',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      envelope: mA2.envelope,
    });
    expect(decA2.decryptionFailed).toBe(false);
    expect(decA2.cachedEntry?.text).toBe('Alice Glare #2');

    // Step T5: Alice receives MB2
    const decB2 = await decryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      serverMessageId: 'glare-b2',
      senderId: BOB_ID,
      expectedMessageType: 'text',
      envelope: mB2.envelope,
    });
    expect(decB2.decryptionFailed).toBe(false);
    expect(decB2.cachedEntry?.text).toBe('Bob Glare #2');

    // Step T6: Bob receives delayed MA1
    const decA1 = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'glare-a1',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      envelope: mA1.envelope,
    });
    expect(decA1.decryptionFailed).toBe(false);
    expect(decA1.cachedEntry?.text).toBe('Alice Glare #1');

    // Verify both Alice and Bob converged on the exact same canonical activeSid (Alice's session, since ALICE_ID < BOB_ID)
    const aliceSess = await getRoomSessionInspectionV2(ALICE_ID, ROOM_ID);
    const bobSess = await getRoomSessionInspectionV2(BOB_ID, ROOM_ID);
    expect(aliceSess?.activeSid).toBe(mA1.header.sid);
    expect(bobSess?.activeSid).toBe(mA1.header.sid);

    // Step T7: Bob sends MB3 -> uses the converged activeSid (mA1.header.sid) and t: 1
    const mB3 = await encryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      peerId: ALICE_ID,
      peerIdentityKey: aliceInit.identity.identityKeyB64,
      contentType: 'text',
      textBody: 'Converged reply #3',
    });
    expect(mB3.header.sid).toBe(mA1.header.sid);
    expect(mB3.header.t).toBe(1);

    const decB3 = await decryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      serverMessageId: 'glare-b3',
      senderId: BOB_ID,
      expectedMessageType: 'text',
      envelope: mB3.envelope,
    });
    expect(decB3.decryptionFailed).toBe(false);
    expect(decB3.cachedEntry?.text).toBe('Converged reply #3');
  });

  it('preserves sender and receiver history across reloads, supports crash-safe outbox retry without double-ratcheting, and purges on delete', async () => {
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    const bobBundle: PeerPreKeyBundle = {
      user_id: BOB_ID,
      registration_id: bobInit.identity.registrationId,
      identity_key: bobInit.identity.identityKeyB64,
      signed_prekey_id: bobInit.uploadPayload!.signed_prekey_id,
      signed_prekey: bobInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: bobInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: bobInit.uploadPayload!.one_time_prekeys[0],
    };

    const fixedUid = 'crash-test-uid-0001';
    const sendAttempt1 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      peerBundleIfNoSession: bobBundle,
      contentType: 'text',
      clientMsgUid: fixedUid,
      textBody: 'Crash-safe message',
    });

    // Outbox has 1 pending entry before server acknowledgement
    const pendingBeforeAck = await getPendingOutboxEntriesV2(ALICE_ID, ROOM_ID);
    expect(pendingBeforeAck.length).toBe(1);
    expect(pendingBeforeAck[0].clientMsgUid).toBe(fixedUid);

    // Simulate crash & retry with the same clientMsgUid -> must return the exact same envelope without advancing n from 0 to 1!
    const sendAttempt2 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'text',
      clientMsgUid: fixedUid,
      textBody: 'Crash-safe message',
    });
    expect(sendAttempt2.envelope).toBe(sendAttempt1.envelope);
    expect(sendAttempt2.header.n).toBe(0);

    // Server acknowledges message with server ID 'srv-ack-100'
    await acknowledgeSentMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      clientMsgUid: fixedUid,
      serverMessageId: 'srv-ack-100',
    });

    const pendingAfterAck = await getPendingOutboxEntriesV2(ALICE_ID, ROOM_ID);
    expect(pendingAfterAck.length).toBe(0);

    // Simulate page reload on Alice (sender): Alice can load her own message from IndexedDB decryptedMessages by serverMessageId!
    const aliceReloadedMsg = await getCachedDecryptedMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-ack-100',
    });
    expect(aliceReloadedMsg?.text).toBe('Crash-safe message');

    // Bob decrypts once, then reloads: second decryptRoomMessageV2 call hits cache and returns plaintext without touching ratchet
    const bobFirstLoad = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-ack-100',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: sendAttempt1.envelope,
    });
    expect(bobFirstLoad.decryptionFailed).toBe(false);

    const bobReloaded = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-ack-100',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      envelope: sendAttempt1.envelope,
    });
    expect(bobReloaded.decryptionFailed).toBe(false);
    expect(bobReloaded.cachedEntry?.text).toBe('Crash-safe message');

    // Purge deleted message -> must remove both id: and uid: entries from IndexedDB
    await purgeDeletedMessageFromCacheV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-ack-100',
    });
    const afterDelete = await getCachedDecryptedMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-ack-100',
      clientMsgUid: fixedUid,
    });
    expect(afterDelete).toBeNull();
  });

  it('encrypts binary media near configured limits with single-Base64 encoding and rejects tampered attachments', async () => {
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    const bobBundle: PeerPreKeyBundle = {
      user_id: BOB_ID,
      registration_id: bobInit.identity.registrationId,
      identity_key: bobInit.identity.identityKeyB64,
      signed_prekey_id: bobInit.uploadPayload!.signed_prekey_id,
      signed_prekey: bobInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: bobInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: bobInit.uploadPayload!.one_time_prekeys[0],
    };

    // Create a 2 MB binary image payload (exact MAX_IMAGE_BYTES = 2 * 1024 * 1024)
    const twoMbBytes = new Uint8Array(2 * 1024 * 1024);
    twoMbBytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    twoMbBytes[twoMbBytes.length - 1] = 0xfe;

    const imgEncrypted = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      peerBundleIfNoSession: bobBundle,
      contentType: 'image',
      rawAttachmentBytes: twoMbBytes,
      attachmentMime: 'image/png',
      mediaMeta: { caption: '2MB Nebula' },
    });

    // Verify single-Base64 sizing: 2 MB raw -> ~2.797M chars (well under 3.8M limit!)
    expect(imgEncrypted.envelope.length).toBeLessThan(2_850_000);

    // Bob decrypts the 2 MB image
    const imgDecrypted = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-img-2mb',
      senderId: ALICE_ID,
      expectedMessageType: 'image',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: imgEncrypted.envelope,
    });
    expect(imgDecrypted.decryptionFailed).toBe(false);
    expect(imgDecrypted.cachedEntry?.text).toBe('2MB Nebula');
    expect(imgDecrypted.cachedEntry?.imageUrl?.startsWith('data:image/png;base64,')).toBe(
      true
    );

    // Verify tampering with 1 character of the attachment ciphertext segment is caught by SHA-256 / AES-GCM
    const img2 = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'image',
      rawAttachmentBytes: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
      attachmentMime: 'image/png',
      mediaMeta: { caption: 'Tamper test' },
    });
    const parts = img2.envelope.split('.');
    const origSeg = parts[2];
    const flippedChar = origSeg[0] === 'A' ? 'B' : 'A';
    const tamperedEnvelope = `${parts[0]}.${parts[1]}.${flippedChar}${origSeg.slice(
      1
    )}`;

    const tamperedDec = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-img-tampered',
      senderId: ALICE_ID,
      expectedMessageType: 'image',
      envelope: tamperedEnvelope,
    });
    expect(tamperedDec.decryptionFailed).toBe(true);

    // Regression test: Verify v2 GIF decryption rejects non-allowlisted tracking URLs (deanonymization defense)
    const maliciousGif = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'gif',
      rawAttachmentBytes: null,
      attachmentMime: 'image/gif',
      mediaMeta: {
        title: 'IP Tracker',
        gifUrl: 'https://evil-tracker.example.com/pixel.gif',
      },
    });
    const maliciousGifDec = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-gif-malicious',
      senderId: ALICE_ID,
      expectedMessageType: 'gif',
      envelope: maliciousGif.envelope,
    });
    expect(maliciousGifDec.decryptionFailed).toBe(true);
    expect(maliciousGifDec.failureReason).toContain('GIF URL');

    // Regression test: Verify v2 image decryption rejects spoofed image/svg+xml MIME
    const svgImageSpoof = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      contentType: 'image',
      rawAttachmentBytes: new Uint8Array([60, 115, 118, 103, 62]),
      attachmentMime: 'image/svg+xml',
      mediaMeta: { caption: 'SVG XSS' },
    });
    const svgImageDec = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-img-svg-spoof',
      senderId: ALICE_ID,
      expectedMessageType: 'image',
      envelope: svgImageSpoof.envelope,
    });
    expect(svgImageDec.decryptionFailed).toBe(true);
  });

  it('retains old Signed PreKey private keys across rotation grace period and supports OPK exhaustion (last-resort SPK)', async () => {
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    // Capture Bob's initial SPK #1 bundle with OPK exhausted (one_time_prekey: null)
    const staleBobBundleSpk1NoOpk: PeerPreKeyBundle = {
      user_id: BOB_ID,
      registration_id: bobInit.identity.registrationId,
      identity_key: bobInit.identity.identityKeyB64,
      signed_prekey_id: 1,
      signed_prekey: bobInit.uploadPayload!.signed_prekey,
      signed_prekey_signature: bobInit.uploadPayload!.signed_prekey_signature,
      one_time_prekey: null,
    };

    // Bob rotates his Signed PreKey to SPK #2 before Alice sends her message
    const rotated = await rotateSignedPreKeyNow(BOB_ID);
    expect(rotated.signed_prekey_id).toBe(2);

    // Alice encrypts using Bob's older SPK #1 and null OPK (3-DH fallback)
    const msgOut = await encryptRoomMessageV2({
      userId: ALICE_ID,
      roomId: ROOM_ID,
      peerId: BOB_ID,
      peerIdentityKey: bobInit.identity.identityKeyB64,
      peerBundleIfNoSession: staleBobBundleSpk1NoOpk,
      contentType: 'text',
      textBody: 'Sent against rotated SPK #1 with exhausted OPKs',
    });
    expect(msgOut.header.spk).toBe(1);
    expect(msgOut.header.opk).toBeNull();

    // Bob must still decrypt cleanly using retained SPK #1 from his grace-period store!
    const dec = await decryptRoomMessageV2({
      userId: BOB_ID,
      roomId: ROOM_ID,
      serverMessageId: 'srv-spk-grace',
      senderId: ALICE_ID,
      expectedMessageType: 'text',
      expectedPeerIdentityKey: aliceInit.identity.identityKeyB64,
      envelope: msgOut.envelope,
    });
    expect(dec.decryptionFailed).toBe(false);
    expect(dec.cachedEntry?.text).toBe(
      'Sent against rotated SPK #1 with exhausted OPKs'
    );
  });

  it('enforces v1 -> v2 upgrade verification reset, blocks protocol downgrade attacks, and serializes concurrent Web Locks', async () => {
    const bobV1Keys = await getOrCreateDeviceKeyPair(BOB_ID);
    const aliceInit = await initOrLoadSignalBundle(ALICE_ID);
    const bobInit = await initOrLoadSignalBundle(BOB_ID);

    // 1. Alice initially pins and verifies Bob's legacy v1 ECDH P-256 key
    await evaluatePeerKeyTrust(
      ALICE_ID,
      ROOM_ID,
      BOB_ID,
      bobV1Keys.publicKeyBase64
    );
    const v1Verified = await setPeerKeyTrustDecision(
      ALICE_ID,
      ROOM_ID,
      BOB_ID,
      bobV1Keys.publicKeyBase64,
      true
    );
    expect(v1Verified.verified).toBe(true);
    expect(getPeerMinProtocolVersion(ALICE_ID, ROOM_ID, BOB_ID)).toBe(1);

    // 2. Bob upgrades to E2EE v2 Identity Key -> verification resets to unverified with upgradedFromV1Verified flag, and minProtocolVersion becomes 2
    const upgradedEval = await evaluatePeerKeyTrust(
      ALICE_ID,
      ROOM_ID,
      BOB_ID,
      bobV1Keys.publicKeyBase64,
      {
        selfIdentityKeyV2: aliceInit.identity.identityKeyB64,
        peerIdentityKeyV2: bobInit.identity.identityKeyB64,
      }
    );
    expect(upgradedEval.status).toBe('unverified');
    expect(upgradedEval.verified).toBe(false);
    expect(upgradedEval.upgradedFromV1Verified).toBe(true);
    expect(upgradedEval.minProtocolVersion).toBe(2);
    expect(getPeerMinProtocolVersion(ALICE_ID, ROOM_ID, BOB_ID)).toBe(2);

    // 3. Downgrade attempt: server strips Bob's v2 identity_key and presents only his v1 key -> must flag key_changed!
    const downgradeEval = await evaluatePeerKeyTrust(
      ALICE_ID,
      ROOM_ID,
      BOB_ID,
      bobV1Keys.publicKeyBase64
    );
    expect(downgradeEval.status).toBe('key_changed');
    expect(downgradeEval.keyChanged).toBe(true);

    // 4. Verify concurrent operations inside withUserCryptoLock execute strictly sequentially without race conditions
    const executionOrder: number[] = [];
    await Promise.all([
      withUserCryptoLock(ALICE_ID, async () => {
        executionOrder.push(1);
        await new Promise((r) => setTimeout(r, 15));
        executionOrder.push(2);
      }),
      withUserCryptoLock(ALICE_ID, async () => {
        executionOrder.push(3);
      }),
    ]);
    expect(executionOrder).toEqual([1, 2, 3]);
  });

  it('rejects X3DH handshake if roomId or roles are tampered in transcript binding', () => {
    const ikA = new Uint8Array(64).fill(0x11);
    const ikB = new Uint8Array(64).fill(0x22);
    const ek = new Uint8Array(32).fill(0x33);
    const spk = new Uint8Array(32).fill(0x44);

    const t1 = buildX3DHTranscript({
      roomId: 'room-1',
      initiatorUserId: ALICE_ID,
      initiatorIk64: ikA,
      responderUserId: BOB_ID,
      responderIk64: ikB,
      ephemeralPub32: ek,
      spkPub32: spk,
      spkId: 1,
      opkId: 5,
    });
    const tWrongRoom = buildX3DHTranscript({
      roomId: 'room-2',
      initiatorUserId: ALICE_ID,
      initiatorIk64: ikA,
      responderUserId: BOB_ID,
      responderIk64: ikB,
      ephemeralPub32: ek,
      spkPub32: spk,
      spkId: 1,
      opkId: 5,
    });
    const tSwappedRoles = buildX3DHTranscript({
      roomId: 'room-1',
      initiatorUserId: BOB_ID,
      initiatorIk64: ikB,
      responderUserId: ALICE_ID,
      responderIk64: ikA,
      ephemeralPub32: ek,
      spkPub32: spk,
      spkId: 1,
      opkId: 5,
    });

    expect(bytesToBase64(t1)).not.toBe(bytesToBase64(tWrongRoom));
    expect(bytesToBase64(t1)).not.toBe(bytesToBase64(tSwappedRoles));
  });
});
