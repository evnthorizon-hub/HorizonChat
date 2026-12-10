import os
import sqlite3
import tempfile
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect
import pytest

from backend.database import Database, hash_session_token
from backend.main import SlidingWindowRateLimiter, create_app, get_allowed_origins


@pytest.fixture()
def db_and_client():
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    app = create_app(db_path=db_path)
    with TestClient(app) as test_client:
        yield db_path, test_client
    if os.path.exists(db_path):
        try:
            os.remove(db_path)
        except OSError:
            pass


@pytest.fixture()
def client(db_and_client):
    _, test_client = db_and_client
    return test_client


def create_session(client: TestClient, display_name: str | None = None, avatar: str | None = None):
    payload = {}
    if display_name is not None:
        payload["display_name"] = display_name
    if avatar is not None:
        payload["avatar"] = avatar
    res = client.post("/api/session", json=payload)
    assert res.status_code == 200
    data = res.json()
    return data["user"], data["session_token"]


def test_session_persistence_and_validation(client: TestClient):
    user1, token1 = create_session(client, display_name="Nova", avatar="nebula")
    assert user1["display_name"] == "Nova"
    assert user1["avatar"] == "nebula"
    assert len(token1) >= 32

    # Restoring session with valid token returns same user identity
    res_restore = client.post(
        "/api/session", headers={"Authorization": f"Bearer {token1}"}
    )
    assert res_restore.status_code == 200
    assert res_restore.json()["user"]["id"] == user1["id"]

    # GET /api/session with valid token works
    res_get = client.get("/api/session", headers={"Authorization": f"Bearer {token1}"})
    assert res_get.status_code == 200
    assert res_get.json()["user"]["id"] == user1["id"]

    # Invalid token is rejected with 401
    res_invalid = client.get(
        "/api/session", headers={"Authorization": "Bearer forged-token-123"}
    )
    assert res_invalid.status_code == 401


def test_session_token_hashed_at_rest(db_and_client):
    db_path, client = db_and_client
    user, raw_token = create_session(client, display_name="Cipher", avatar="eclipse")

    conn = sqlite3.connect(db_path)
    row = conn.execute(
        "SELECT session_token FROM users WHERE id = ?", (user["id"],)
    ).fetchone()
    conn.close()

    assert row is not None
    stored_value = row[0]
    assert stored_value != raw_token
    assert stored_value == hash_session_token(raw_token)


def test_profile_update_and_validation(client: TestClient):
    user, token = create_session(client)
    headers = {"Authorization": f"Bearer {token}"}

    res_ok = client.patch(
        "/api/session/profile",
        json={"display_name": "  Orion Star  ", "avatar": "quasar"},
        headers=headers,
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["user"]["display_name"] == "Orion Star"
    assert res_ok.json()["user"]["avatar"] == "quasar"

    # Empty or whitespace-only display name rejected
    res_bad_name = client.patch(
        "/api/session/profile",
        json={"display_name": "   ", "avatar": "quasar"},
        headers=headers,
    )
    assert res_bad_name.status_code == 422

    # Invalid avatar preset rejected
    res_bad_avatar = client.patch(
        "/api/session/profile",
        json={"display_name": "Orion", "avatar": "invalid_avatar"},
        headers=headers,
    )
    assert res_bad_avatar.status_code == 422


def test_unicode_spoofing_sanitization_and_security_headers(client: TestClient):
    _, token = create_session(client)
    headers = {"Authorization": f"Bearer {token}"}

    # Zero-width / bidi-only display name is rejected after sanitization
    res_zw = client.patch(
        "/api/session/profile",
        json={"display_name": "\u200b\u202e\ufeff", "avatar": "nebula"},
        headers=headers,
    )
    assert res_zw.status_code == 422
    assert res_zw.headers.get("X-Content-Type-Options") == "nosniff"
    assert res_zw.headers.get("X-Frame-Options") == "DENY"
    assert res_zw.headers.get("Referrer-Policy") == "no-referrer"

    # Bidi override chars embedded inside a valid name are stripped
    res_clean = client.patch(
        "/api/session/profile",
        json={"display_name": "Ve\u202ega\u200b", "avatar": "nebula"},
        headers=headers,
    )
    assert res_clean.status_code == 200
    assert res_clean.json()["user"]["display_name"] == "Vega"


def test_room_creation_join_and_one_to_one_limit(client: TestClient):
    alice, alice_token = create_session(client, "Alice", "nebula")
    bob, bob_token = create_session(client, "Bob", "pulsar")
    eve, eve_token = create_session(client, "Eve", "vortex")

    # Alice creates a room
    res_create = client.post(
        "/api/rooms",
        json={"name": "Deep Space Link"},
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert res_create.status_code == 201
    room = res_create.json()["room"]
    invite_code = room["invite_code"]
    assert len(invite_code) == 12  # XXXX-XXXX-XX

    # Bob joins using lowercase/unformatted code
    raw_lower = invite_code.replace("-", "").lower()
    res_join = client.post(
        "/api/rooms/join",
        json={"invite_code": raw_lower},
        headers={"Authorization": f"Bearer {bob_token}"},
    )
    assert res_join.status_code == 200
    joined_room = res_join.json()["room"]
    assert joined_room["id"] == room["id"]
    assert joined_room["peer"]["id"] == alice["id"]

    # Eve (3rd user) cannot join 1-to-1 room
    res_eve = client.post(
        "/api/rooms/join",
        json={"invite_code": invite_code},
        headers={"Authorization": f"Bearer {eve_token}"},
    )
    assert res_eve.status_code == 403

    # Eve also cannot read messages in Alice & Bob's room
    res_eve_msgs = client.get(
        f"/api/rooms/{room['id']}/messages",
        headers={"Authorization": f"Bearer {eve_token}"},
    )
    assert res_eve_msgs.status_code == 403


def test_join_room_rate_limiting(client: TestClient):
    _, attacker_token = create_session(client, "Attacker", "vortex")
    headers = {"Authorization": f"Bearer {attacker_token}"}

    # 10 invalid join attempts return 404; 11th triggers 429 brute-force protection
    for _ in range(10):
        r = client.post(
            "/api/rooms/join",
            json={"invite_code": "2345-6789-AB"},
            headers=headers,
        )
        assert r.status_code == 404

    r_limited = client.post(
        "/api/rooms/join",
        json={"invite_code": "2345-6789-AB"},
        headers=headers,
    )
    assert r_limited.status_code == 429


def test_websocket_authorization_and_bidirectional_messaging(client: TestClient):
    alice, alice_token = create_session(client, "Alice", "nebula")
    bob, bob_token = create_session(client, "Bob", "pulsar")
    eve, eve_token = create_session(client, "Eve", "vortex")

    room = client.post(
        "/api/rooms",
        json={"name": "Horizon Channel"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    room_id = room["id"]

    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_token}"},
    )

    # Unauthorized user (Eve) rejected from WebSocket
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/ws/{room_id}?token={eve_token}"):
            pass
    assert exc_info.value.code == 1008

    # Invalid token rejected from WebSocket
    with pytest.raises(WebSocketDisconnect) as exc_info2:
        with client.websocket_connect(f"/ws/{room_id}?token=invalid"):
            pass
    assert exc_info2.value.code == 1008

    # Alice connects using Sec-WebSocket-Protocol (no token in query URL!)
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_token}"],
    ) as ws_alice:
        pres1 = ws_alice.receive_json()
        assert pres1["type"] == "presence"
        assert alice["id"] in pres1["online_user_ids"]

        with client.websocket_connect(
            f"/ws/{room_id}",
            subprotocols=["horizonchat", f"bearer.{bob_token}"],
        ) as ws_bob:
            pres_alice = ws_alice.receive_json()
            pres_bob = ws_bob.receive_json()
            assert pres_alice["type"] == "presence"
            assert set(pres_bob["online_user_ids"]) == {alice["id"], bob["id"]}

            # Bob sends typing indicator
            ws_bob.send_json({"type": "typing", "is_typing": True})
            typing_evt = ws_alice.receive_json()
            assert typing_evt["type"] == "typing"
            assert typing_evt["user_id"] == bob["id"]
            assert typing_evt["is_typing"] is True

            # Alice sends a message (even attempting to spoof sender_id, server must use Alice's session)
            ws_alice.send_json(
                {
                    "type": "message",
                    "content": "Hello across the horizon!",
                    "sender_id": bob["id"],
                    "client_msg_id": "msg-1",
                }
            )
            msg_alice = ws_alice.receive_json()
            msg_bob = ws_bob.receive_json()
            assert msg_alice["type"] == "message"
            assert msg_bob["type"] == "message"
            assert msg_bob["message"]["content"] == "Hello across the horizon!"
            assert msg_bob["message"]["sender_id"] == alice["id"]
            assert msg_bob["message"]["sender_name"] == "Alice"

            # Bob replies
            ws_bob.send_json(
                {
                    "type": "message",
                    "content": "Signal received loud and clear.",
                    "client_msg_id": "msg-2",
                }
            )
            reply_alice = ws_alice.receive_json()
            reply_bob = ws_bob.receive_json()
            assert reply_alice["message"]["sender_id"] == bob["id"]
            assert reply_bob["message"]["content"] == "Signal received loud and clear."

            # Oversized raw frame (>16384 chars) is rejected safely
            ws_alice.send_text("x" * 17000)
            err_evt = ws_alice.receive_json()
            assert err_evt["type"] == "error"
            assert "maximum allowed frame size" in err_evt["message"]

    # Verify persisted chat history
    res_history = client.get(
        f"/api/rooms/{room_id}/messages",
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert res_history.status_code == 200
    messages = res_history.json()["messages"]
    assert len(messages) == 2
    assert messages[0]["content"] == "Hello across the horizon!"
    assert messages[1]["content"] == "Signal received loud and clear."


def test_message_history_returns_newest_in_chronological_order(client: TestClient):
    _, alice_token = create_session(client, "Alice", "nebula")
    room = client.post(
        "/api/rooms",
        json={"name": "History Room"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    room_id = room["id"]

    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_token}"],
    ) as ws:
        ws.receive_json()  # initial presence
        for i in range(1, 6):
            ws.send_json({"type": "message", "content": f"Message #{i}"})
            ws.receive_json()

    res = client.get(
        f"/api/rooms/{room_id}/messages?limit=3",
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert res.status_code == 200
    msgs = [m["content"] for m in res.json()["messages"]]
    assert msgs == ["Message #3", "Message #4", "Message #5"]


def test_e2ee_public_key_registration_and_exchange(db_and_client):
    db_path, client = db_and_client
    alice, alice_token = create_session(client, "Alice", "nebula")
    bob, bob_token = create_session(client, "Bob", "pulsar")

    # Sample valid 91-byte SPKI P-256 public key encoded in base64
    sample_spki_alice = (
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
        + "A" * 86
        + "=="
    )
    sample_spki_bob = (
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
        + "B" * 86
        + "=="
    )

    # Reject invalid base64 or wrong-length public key
    res_bad_key = client.put(
        "/api/session/public-key",
        json={"public_key": "not-a-valid-spki-key"},
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert res_bad_key.status_code == 422

    # Register Alice and Bob public keys
    res_alice_key = client.put(
        "/api/session/public-key",
        json={"public_key": sample_spki_alice},
        headers={"Authorization": f"Bearer {alice_token}"},
    )
    assert res_alice_key.status_code == 200
    assert res_alice_key.json()["user"]["public_key"] == sample_spki_alice

    res_bob_key = client.put(
        "/api/session/public-key",
        json={"public_key": sample_spki_bob},
        headers={"Authorization": f"Bearer {bob_token}"},
    )
    assert res_bob_key.status_code == 200

    # Create room as Alice and join as Bob -> verify both receive each other's public_key
    room = client.post(
        "/api/rooms",
        json={"name": "E2EE Room"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]

    join_res = client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_token}"},
    ).json()["room"]

    assert join_res["peer"]["id"] == alice["id"]
    assert join_res["peer"]["public_key"] == sample_spki_alice

    alice_room = client.get(
        f"/api/rooms/{room['id']}",
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    assert alice_room["peer"]["id"] == bob["id"]
    assert alice_room["peer"]["public_key"] == sample_spki_bob


def test_delivery_read_receipts_replies_reactions_and_deletion(client: TestClient):
    alice, alice_token = create_session(client, "Alice", "nebula")
    bob, bob_token = create_session(client, "Bob", "pulsar")

    room = client.post(
        "/api/rooms",
        json={"name": "Phase 2 Room"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    room_id = room["id"]

    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_token}"},
    )

    # Alice connects while Bob is offline and sends a message
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_token}"],
    ) as ws_alice:
        ws_alice.receive_json()  # initial presence
        ws_alice.send_json({"type": "message", "content": "e2ee:v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBB"})
        msg_evt = ws_alice.receive_json()
        assert msg_evt["type"] == "message"
        msg1 = msg_evt["message"]
        assert msg1["delivered_at"] is None
        assert msg1["read_at"] is None

        # Bob connects -> server automatically marks msg1 as delivered and broadcasts receipt_update
        with client.websocket_connect(
            f"/ws/{room_id}",
            subprotocols=["horizonchat", f"bearer.{bob_token}"],
        ) as ws_bob:
            ws_alice.receive_json()  # presence update
            ws_bob.receive_json()  # presence update

            deliv_alice = ws_alice.receive_json()
            deliv_bob = ws_bob.receive_json()
            assert deliv_alice["type"] == "receipt_update"
            assert deliv_alice["status"] == "delivered"
            assert msg1["id"] in deliv_alice["message_ids"]
            assert deliv_bob["status"] == "delivered"

            # Bob marks msg1 as read
            ws_bob.send_json({"type": "read_receipt", "message_ids": [msg1["id"]]})
            read_alice = ws_alice.receive_json()
            read_bob = ws_bob.receive_json()
            assert read_alice["type"] == "receipt_update"
            assert read_alice["status"] == "read"
            assert msg1["id"] in read_alice["message_ids"]
            assert read_bob["status"] == "read"

            # Bob replies to msg1 while Alice is online -> immediately delivered
            ws_bob.send_json(
                {
                    "type": "message",
                    "content": "e2ee:v1:AAAAAAAAAAAAAAAA:CCCCCCCCCCCCCCCCCCCCCCCC",
                    "reply_to_id": msg1["id"],
                }
            )
            reply_alice = ws_alice.receive_json()
            ws_bob.receive_json()
            msg2 = reply_alice["message"]
            assert msg2["reply_to_id"] == msg1["id"]
            assert msg2["delivered_at"] is not None

            # Alice reacts with ❤️ to Bob's reply
            ws_alice.send_json(
                {"type": "reaction", "message_id": msg2["id"], "emoji": "❤️"}
            )
            react_alice = ws_alice.receive_json()
            ws_bob.receive_json()
            assert react_alice["type"] == "reaction_updated"
            assert react_alice["message_id"] == msg2["id"]
            assert len(react_alice["reactions"]) == 1
            assert react_alice["reactions"][0]["emoji"] == "❤️"
            assert react_alice["reactions"][0]["user_id"] == alice["id"]

            # Disallowed reaction emoji rejected via REST
            bad_react = client.post(
                f"/api/rooms/{room_id}/messages/{msg2['id']}/reactions",
                json={"emoji": "💀"},
                headers={"Authorization": f"Bearer {alice_token}"},
            )
            assert bad_react.status_code == 422

            # Bob cannot delete Alice's message (403 Forbidden)
            res_forbid = client.delete(
                f"/api/rooms/{room_id}/messages/{msg1['id']}",
                headers={"Authorization": f"Bearer {bob_token}"},
            )
            assert res_forbid.status_code == 403

            # Alice deletes her own message (200 OK)
            res_del = client.delete(
                f"/api/rooms/{room_id}/messages/{msg1['id']}",
                headers={"Authorization": f"Bearer {alice_token}"},
            )
            assert res_del.status_code == 200
            del_evt_alice = ws_alice.receive_json()
            ws_bob.receive_json()
            assert del_evt_alice["type"] == "message_deleted"
            assert del_evt_alice["message_id"] == msg1["id"]


def test_encrypted_image_upload_validation_and_limits(client: TestClient):
    _, alice_token = create_session(client, "Alice", "nebula")
    room = client.post(
        "/api/rooms",
        json={"name": "Image Room"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    room_id = room["id"]
    headers = {"Authorization": f"Bearer {alice_token}"}

    valid_envelope = "e2ee:v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBB"

    # 1. Disallowed MIME type (e.g., SVG) rejected with 415
    res_svg = client.post(
        f"/api/rooms/{room_id}/images",
        json={
            "mime_type": "image/svg+xml",
            "size_bytes": 1024,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_svg.status_code == 415

    # 2. Oversized image (> 2 MB) rejected with 413
    res_large = client.post(
        f"/api/rooms/{room_id}/images",
        json={
            "mime_type": "image/png",
            "size_bytes": 3 * 1024 * 1024,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_large.status_code == 413

    # 3. Unencrypted / plaintext payload rejected with 422
    res_plain = client.post(
        f"/api/rooms/{room_id}/images",
        json={
            "mime_type": "image/png",
            "size_bytes": 1024,
            "content": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUA",
        },
        headers=headers,
    )
    assert res_plain.status_code == 422

    # 4. Valid encrypted image upload succeeds with 201
    res_ok = client.post(
        f"/api/rooms/{room_id}/images",
        json={
            "mime_type": "image/png",
            "size_bytes": 2048,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_ok.status_code == 201
    saved_msg = res_ok.json()["message"]
    assert saved_msg["message_type"] == "image"
    assert saved_msg["attachment_mime"] == "image/png"
    assert saved_msg["content"] == valid_envelope


def test_phase3_encrypted_voice_gif_and_sticker_uploads_and_validation(client: TestClient):
    _, alice_token = create_session(client, "Alice", "nebula")
    room = client.post(
        "/api/rooms",
        json={"name": "Phase 3 Media Room"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    room_id = room["id"]
    headers = {"Authorization": f"Bearer {alice_token}"}

    valid_envelope = "e2ee:v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBB"

    # 1. Voice upload: reject invalid MIME (415) and oversized >5MB (413)
    res_bad_voice = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "voice",
            "mime_type": "application/x-executable",
            "size_bytes": 1024,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_bad_voice.status_code == 415

    res_large_voice = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "voice",
            "mime_type": "audio/wav",
            "size_bytes": 6 * 1024 * 1024,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_large_voice.status_code == 413

    # Valid E2EE voice upload (201)
    res_ok_voice = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "voice",
            "mime_type": "audio/wav",
            "size_bytes": 16044,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_ok_voice.status_code == 201
    assert res_ok_voice.json()["message"]["message_type"] == "voice"
    assert res_ok_voice.json()["message"]["attachment_mime"] == "audio/wav"

    # 2. GIF upload: reject non-gif MIME (415) and plaintext content (422), accept valid E2EE GIF (201)
    res_bad_gif = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "gif",
            "mime_type": "text/html",
            "size_bytes": 512,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_bad_gif.status_code == 415

    res_plain_gif = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "gif",
            "mime_type": "image/gif",
            "size_bytes": 512,
            "content": "https://example.com/plaintext.gif",
        },
        headers=headers,
    )
    assert res_plain_gif.status_code == 422

    res_ok_gif = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "gif",
            "mime_type": "image/gif",
            "size_bytes": 512,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_ok_gif.status_code == 201
    assert res_ok_gif.json()["message"]["message_type"] == "gif"

    # 3. Sticker upload: reject oversized >512KB (413), accept valid E2EE sticker (201)
    res_large_sticker = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "sticker",
            "mime_type": "application/x-horizon-sticker",
            "size_bytes": 700 * 1024,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_large_sticker.status_code == 413

    res_ok_sticker = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "sticker",
            "mime_type": "application/x-horizon-sticker",
            "size_bytes": 1024,
            "content": valid_envelope,
        },
        headers=headers,
    )
    assert res_ok_sticker.status_code == 201
    assert res_ok_sticker.json()["message"]["message_type"] == "sticker"


def test_phase5_ecdh_spki_and_full_e2ee_envelope_validation(client: TestClient):
    _, alice_token = create_session(client, "Alice", "nebula")
    headers = {"Authorization": f"Bearer {alice_token}"}

    # 1. 91-byte base64 payload with wrong ASN.1 header (not P-256 SPKI) must be rejected
    fake_91_byte_key = "A" * 122 + "=="
    res_bad_spki = client.put(
        "/api/session/public-key",
        json={"public_key": fake_91_byte_key},
        headers=headers,
    )
    assert res_bad_spki.status_code == 422

    room = client.post(
        "/api/rooms",
        json={"name": "Hardened E2EE Room"},
        headers=headers,
    ).json()["room"]
    room_id = room["id"]

    # 2. E2EE envelope with corrupted base64 after the 64th ciphertext char must be rejected
    corrupted_tail_envelope = "e2ee:v1:AAAAAAAAAAAAAAAA:" + ("B" * 64) + "not_b64!"
    res_corrupt_tail = client.post(
        f"/api/rooms/{room_id}/images",
        json={
            "mime_type": "image/png",
            "size_bytes": 512,
            "content": corrupted_tail_envelope,
        },
        headers=headers,
    )
    assert res_corrupt_tail.status_code == 422

    # 3. Malformed e2ee:v1: envelope sent over WebSocket is rejected with an error event
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_token}"],
    ) as ws:
        ws.receive_json()  # initial presence
        ws.send_json({"type": "message", "content": corrupted_tail_envelope})
        err_evt = ws.receive_json()
        assert err_evt["type"] == "error"
        assert "base64" in err_evt["message"].lower() or "ciphertext" in err_evt["message"].lower()


def test_phase5_session_revocation_ttl_and_rate_limiter_bounds(db_and_client):
    db_path, client = db_and_client
    user, token = create_session(client, "Voyager", "cosmos")
    headers = {"Authorization": f"Bearer {token}"}

    room = client.post("/api/rooms", json={"name": "Revoke Room"}, headers=headers).json()["room"]
    room_id = room["id"]

    # 1. DELETE /api/session revokes session token and returns Clear-Site-Data header
    res_revoke = client.delete("/api/session", headers=headers)
    assert res_revoke.status_code == 200
    assert res_revoke.json()["revoked"] is True
    assert '"storage"' in res_revoke.headers.get("Clear-Site-Data", "")

    # Subsequent REST and WebSocket use of revoked token fails
    assert client.get("/api/session", headers=headers).status_code == 401
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(
            f"/ws/{room_id}",
            subprotocols=["horizonchat", f"bearer.{token}"],
        ):
            pass
    assert exc_info.value.code == 1008

    # 2. Expired session TTL check in Database
    short_ttl_db = Database(db_path=db_path, session_ttl_seconds=1)
    created = short_ttl_db.create_anonymous_user(display_name="Ephemeral")
    with short_ttl_db.connect() as conn:
        conn.execute(
            "UPDATE users SET created_at = '2020-01-01T00:00:00+00:00' WHERE id = ?",
            (created["id"],),
        )
    assert short_ttl_db.get_user_by_token(created["session_token"]) is None

    # 3. SlidingWindowRateLimiter evicts expired keys and enforces max_buckets cap
    limiter = SlidingWindowRateLimiter(max_buckets=5)
    for i in range(10):
        assert limiter.allow(f"key-{i}", max_events=2, window_seconds=60.0) is True
    assert len(limiter._buckets) <= 5


def test_phase5_websocket_no_query_token_and_origin_validation(client: TestClient):
    _, alice_token = create_session(client, "Alice", "nebula")
    room = client.post(
        "/api/rooms",
        json={"name": "WS Security Room"},
        headers={"Authorization": f"Bearer {alice_token}"},
    ).json()["room"]
    room_id = room["id"]

    # 1. Valid member token passed only via URL query string (?token=...) must be rejected
    with pytest.raises(WebSocketDisconnect) as exc_query:
        with client.websocket_connect(f"/ws/{room_id}?token={alice_token}"):
            pass
    assert exc_query.value.code == 1008

    # 2. Untrusted Origin header on WebSocket handshake must be rejected (CSWSH defense)
    with pytest.raises(WebSocketDisconnect) as exc_origin:
        with client.websocket_connect(
            f"/ws/{room_id}",
            headers={"Origin": "https://evil-attacker.example.com"},
            subprotocols=["horizonchat", f"bearer.{alice_token}"],
        ):
            pass
    assert exc_origin.value.code == 1008

    # 3. Trusted Origin header + Sec-WebSocket-Protocol succeeds
    with client.websocket_connect(
        f"/ws/{room_id}",
        headers={"Origin": "http://localhost:5173"},
        subprotocols=["horizonchat", f"bearer.{alice_token}"],
    ) as ws_ok:
        pres = ws_ok.receive_json()
        assert pres["type"] == "presence"


def test_phase5_security_headers_cors_and_body_limits(client: TestClient, monkeypatch):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "no-referrer"
    assert "frame-ancestors 'none'" in res.headers.get("Content-Security-Policy", "")
    assert "object-src 'none'" in res.headers.get("Content-Security-Policy", "")
    assert "base-uri 'none'" in res.headers.get("Content-Security-Policy", "")
    assert "camera=(self)" in res.headers.get("Permissions-Policy", "")
    assert res.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert res.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert "max-age=31536000" in res.headers.get("Strict-Transport-Security", "")
    assert res.headers.get("Cache-Control") == "no-store"

    # Wildcard '*' in HORIZON_ALLOWED_ORIGINS must be rejected
    monkeypatch.setenv("HORIZON_ALLOWED_ORIGINS", "*,https://chat.horizon.example")
    origins = get_allowed_origins()
    assert "*" not in origins
    assert origins == ["https://chat.horizon.example"]

    # Oversized HTTP Content-Length (> 8 MB) rejected with 413 by middleware
    res_oversized = client.post(
        "/api/session",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "Content-Length": str(9 * 1024 * 1024),
        },
    )
    assert res_oversized.status_code == 413


def _ed25519_sign_test_helper(seed32: bytes, msg: bytes) -> tuple[bytes, bytes]:
    """RFC 8032 Ed25519 keygen + sign helper using cryptography.hazmat.primitives.asymmetric.ed25519."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.from_private_bytes(seed32)
    pub32 = priv.public_key().public_bytes_raw()
    sig64 = priv.sign(msg)
    return pub32, sig64


def _build_valid_v2_prekey_bundle(
    user_id: str,
    seed_byte: int = 1,
    spk_id: int = 1,
    opk_ids: list[int] | None = None,
) -> dict:
    import base64
    import struct

    dh_pub = bytes([seed_byte]) * 32
    ed_seed = bytes([seed_byte + 10]) * 32
    spk_pub = bytes([seed_byte + 20]) * 32
    # Derive Ed25519 public key first
    ed_pub, _ = _ed25519_sign_test_helper(ed_seed, b"init")
    ik_raw64 = dh_pub + ed_pub
    transcript = (
        b"HorizonChat-X3DH-SPK-v2|"
        + user_id.encode("ascii")
        + b"|"
        + struct.pack(">I", spk_id)
        + ik_raw64
        + spk_pub
    )
    _, sig64 = _ed25519_sign_test_helper(ed_seed, transcript)

    opks = []
    for kid in opk_ids or [1, 2, 3]:
        opk_bytes = bytes([(seed_byte + kid) % 250 + 1]) * 32
        opks.append(
            {
                "key_id": kid,
                "public_key": base64.b64encode(opk_bytes).decode("ascii"),
            }
        )

    return {
        "registration_id": 100 + seed_byte,
        "identity_key": base64.b64encode(ik_raw64).decode("ascii"),
        "signed_prekey_id": spk_id,
        "signed_prekey": base64.b64encode(spk_pub).decode("ascii"),
        "signed_prekey_signature": base64.b64encode(sig64).decode("ascii"),
        "one_time_prekeys": opks,
    }


def _build_valid_v2_envelope(
    msg_t: int = 3,
    uid: str = "uid-test-12345678",
    sid: str = "a" * 32,
    spk: int = 1,
    opk: int | None = 1,
    n: int = 0,
    ik_b64: str | None = None,
) -> str:
    import base64
    import json

    dh_b64 = base64.b64encode(b"\x11" * 32).decode("ascii")
    hdr: dict = {
        "v": 2,
        "t": msg_t,
        "sid": sid,
        "uid": uid,
        "dh": dh_b64,
        "pn": 0,
        "n": n,
    }
    if msg_t == 3:
        if not ik_b64:
            ed_pub, _ = _ed25519_sign_test_helper(b"\x42" * 32, b"test")
            ik_b64 = base64.b64encode((b"\x21" * 32) + ed_pub).decode("ascii")
        hdr["ik"] = ik_b64
        hdr["ek"] = base64.b64encode(b"\x33" * 32).decode("ascii")
        hdr["spk"] = spk
        hdr["opk"] = opk

    hdr_b64 = base64.b64encode(json.dumps(hdr).encode("utf-8")).decode("ascii")
    ct_b64 = base64.b64encode(b"\xaa" * 32).decode("ascii")
    return f"e2ee:v2:{hdr_b64}.{ct_b64}"


def test_phase5_2_prekey_bundle_signature_verification_and_targeted_opk_lifecycle(
    client: TestClient,
):
    alice, alice_tok = create_session(client, "Alice", "nebula")
    bob, bob_tok = create_session(client, "Bob", "pulsar")
    charlie, charlie_tok = create_session(client, "Charlie", "quasar")

    # 1. Invalid Ed25519 signature on Signed PreKey must be rejected with 422
    bad_bundle = _build_valid_v2_prekey_bundle(bob["id"], seed_byte=2, spk_id=1)
    bad_bundle["signed_prekey_signature"] = "A" * 86 + "=="
    res_bad = client.put(
        "/api/session/prekey-bundle",
        json=bad_bundle,
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert res_bad.status_code == 422

    # 2. Valid bundle upload succeeds and reports remaining_opks
    good_bundle = _build_valid_v2_prekey_bundle(
        bob["id"], seed_byte=2, spk_id=1, opk_ids=[10, 11, 12]
    )
    res_ok = client.put(
        "/api/session/prekey-bundle",
        json=good_bundle,
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["remaining_opks"] == 3

    # 3. Identity key change without force_identity_reset=True is rejected with 409
    different_ik_bundle = _build_valid_v2_prekey_bundle(
        bob["id"], seed_byte=9, spk_id=1, opk_ids=[20]
    )
    res_conflict = client.put(
        "/api/session/prekey-bundle",
        json=different_ik_bundle,
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert res_conflict.status_code == 409

    # Create Room 1 (Alice + Bob) and Room 2 (Charlie + Bob)
    room1 = client.post(
        "/api/rooms",
        json={"name": "Room 1"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    ).json()["room"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room1["invite_code"]},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )

    room2 = client.post(
        "/api/rooms",
        json={"name": "Room 2"},
        headers={"Authorization": f"Bearer {charlie_tok}"},
    ).json()["room"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room2["invite_code"]},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )

    # 4. Alice claims Bob's bundle in Room 1 -> binds OPK #10
    claim1 = client.post(
        f"/api/rooms/{room1['id']}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert claim1.status_code == 200
    assert claim1.json()["bundle"]["one_time_prekey"]["key_id"] == 10

    # Retrying initial claim in Room 1 before sending a message is idempotent -> returns OPK #10 again without burning #11!
    claim1_retry = client.post(
        f"/api/rooms/{room1['id']}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert claim1_retry.status_code == 200
    assert claim1_retry.json()["bundle"]["one_time_prekey"]["key_id"] == 10

    # 5. Charlie claims Bob's bundle in Room 2 -> gets distinct OPK #11
    claim2 = client.post(
        f"/api/rooms/{room2['id']}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {charlie_tok}"},
    )
    assert claim2.status_code == 200
    assert claim2.json()["bundle"]["one_time_prekey"]["key_id"] == 11

    #Also create Room 3 (Alice + Bob second room) and have Alice claim OPK #12 in Room 3
    room3 = client.post(
        "/api/rooms",
        json={"name": "Room 3"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    ).json()["room"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room3["invite_code"]},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    claim3 = client.post(
        f"/api/rooms/{room3['id']}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert claim3.status_code == 200
    assert claim3.json()["bundle"]["one_time_prekey"]["key_id"] == 12

    # 6. Alice sends e2ee:v2 message in Room 1 referencing opk=10 -> deletes ONLY OPK #10 (leaving Room 3's OPK #12 intact!)
    with client.websocket_connect(
        f"/ws/{room1['id']}",
        subprotocols=["horizonchat", f"bearer.{alice_tok}"],
    ) as ws_alice:
        ws_alice.receive_json()  # presence
        env_v2 = _build_valid_v2_envelope(
            msg_t=3, uid="uid-room1-msg1", opk=10
        )
        ws_alice.send_json(
            {
                "type": "message",
                "content": env_v2,
                "client_msg_id": "uid-room1-msg1",
            }
        )
        msg_echo = ws_alice.receive_json()
        assert msg_echo["type"] == "message"
        assert msg_echo["message"]["client_msg_id"] == "uid-room1-msg1"
        assert isinstance(msg_echo["message"]["seq_id"], int)

    # Verify Room 3 still returns its bound OPK #12 for Alice
    claim3_again = client.post(
        f"/api/rooms/{room3['id']}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert claim3_again.status_code == 200
    assert claim3_again.json()["bundle"]["one_time_prekey"]["key_id"] == 12

    # Verify OPK exhaustion fallback in Room 1: now that #10 is consumed and #11/#12 are bound, a reset in Room 1 returns one_time_prekey=None
    claim1_exhausted = client.post(
        f"/api/rooms/{room1['id']}/prekey-bundle",
        json={"reason": "session_reset"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert claim1_exhausted.status_code == 200
    assert claim1_exhausted.json()["bundle"]["one_time_prekey"] is None


def test_phase5_2_idempotent_client_msg_id_seq_pagination_and_feature_flags(
    client: TestClient, monkeypatch
):
    _, alice_tok = create_session(client, "Alice", "nebula")
    _, bob_tok = create_session(client, "Bob", "pulsar")

    room = client.post(
        "/api/rooms",
        json={"name": "Pagination Room"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    ).json()["room"]
    room_id = room["id"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )

    # 1. Idempotent client_msg_id deduplication on upload / WS send
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_tok}"],
    ) as ws_alice:
        ws_alice.receive_json()  # presence
        for i in range(1, 6):
            env = _build_valid_v2_envelope(
                msg_t=1, uid=f"uid-seq-{i}", n=i - 1
            )
            ws_alice.send_json(
                {
                    "type": "message",
                    "content": env,
                    "client_msg_id": f"uid-seq-{i}",
                }
            )
            echo = ws_alice.receive_json()
            assert echo["type"] == "message"

        # Re-send duplicate client_msg_id 'uid-seq-3' -> returns existing row without creating a 6th row!
        dup_env = _build_valid_v2_envelope(msg_t=1, uid="uid-seq-3", n=2)
        ws_alice.send_json(
            {
                "type": "message",
                "content": dup_env,
                "client_msg_id": "uid-seq-3",
            }
        )
        dup_echo = ws_alice.receive_json()
        assert dup_echo["type"] == "message"

    all_msgs_res = client.get(
        f"/api/rooms/{room_id}/messages",
        headers={"Authorization": f"Bearer {alice_tok}"},
    ).json()
    all_msgs = all_msgs_res["messages"]
    assert len(all_msgs) == 5
    seq_ids = [m["seq_id"] for m in all_msgs]
    assert seq_ids == sorted(seq_ids)

    # 2. Delete message #2 (boundary message) and verify integer after_seq cursor pagination still works!
    msg2_id = all_msgs[1]["id"]
    msg2_seq = all_msgs[1]["seq_id"]
    del_res = client.delete(
        f"/api/rooms/{room_id}/messages/{msg2_id}",
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert del_res.status_code == 200

    page1 = client.get(
        f"/api/rooms/{room_id}/messages?after_seq={msg2_seq}&limit=2",
        headers={"Authorization": f"Bearer {bob_tok}"},
    ).json()
    assert len(page1["messages"]) == 2
    assert page1["has_more"] is True
    assert page1["messages"][0]["client_msg_id"] == "uid-seq-3"
    assert page1["messages"][1]["client_msg_id"] == "uid-seq-4"

    page2 = client.get(
        f"/api/rooms/{room_id}/messages?after_seq={page1['messages'][-1]['seq_id']}&limit=2",
        headers={"Authorization": f"Bearer {bob_tok}"},
    ).json()
    assert len(page2["messages"]) == 1
    assert page2["has_more"] is False
    assert page2["messages"][0]["client_msg_id"] == "uid-seq-5"

    # 3. Verify HORIZON_ALLOW_LEGACY_V1_SEND=false blocks new e2ee:v1 messages while historical ones remain readable
    monkeypatch.setenv("HORIZON_ALLOW_LEGACY_V1_SEND", "false")
    res_v1_blocked = client.post(
        f"/api/rooms/{room_id}/media",
        json={
            "message_type": "gif",
            "mime_type": "image/gif",
            "size_bytes": 64,
            "content": "e2ee:v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBB",
        },
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert res_v1_blocked.status_code == 422
    assert "v1 sending is disabled" in res_v1_blocked.json()["detail"]


def test_phase5_2_rfc8032_ed25519_verification_edge_cases():
    from backend.main import _ED_L, _ED_P, ed25519_verify

    # 1. Official RFC 8032 Section 7.1 Test Vector 1 (empty message)
    pub_tv1 = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    )
    sig_tv1 = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    assert ed25519_verify(pub_tv1, sig_tv1, b"") is True
    assert ed25519_verify(pub_tv1, sig_tv1, b"x") is False

    # 2. Official RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72)
    pub_tv2 = bytes.fromhex(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    )
    sig_tv2 = bytes.fromhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_verify(pub_tv2, sig_tv2, b"\x72") is True

    # 3. Reject non-canonical S >= L (signature malleability check)
    s_orig = int.from_bytes(sig_tv1[32:], "little")
    s_malleated = (s_orig + _ED_L).to_bytes(32, "little")
    assert ed25519_verify(pub_tv1, sig_tv1[:32] + s_malleated, b"") is False

    # 4. Reject non-canonical y >= P in public key or R
    non_canon_y = _ED_P.to_bytes(32, "little")
    assert ed25519_verify(non_canon_y, sig_tv1, b"") is False
    assert ed25519_verify(pub_tv1, non_canon_y + sig_tv1[32:], b"") is False

    # 5. Reject x == 0 with sign bit 1 (y = 1, sign = 1 -> 0x01..0080)
    neg_zero_x = bytearray(32)
    neg_zero_x[0] = 1
    neg_zero_x[31] = 0x80
    assert ed25519_verify(bytes(neg_zero_x), sig_tv1, b"") is False

    # 6. Reject low-order torsion identity point (y = 1, sign = 0)
    identity_pt = bytearray(32)
    identity_pt[0] = 1
    assert ed25519_verify(bytes(identity_pt), sig_tv1, b"") is False
    assert ed25519_verify(pub_tv1, bytes(identity_pt) + sig_tv1[32:], b"") is False


def test_phase1_sliding_session_ttl_renewal_and_migration(db_and_client):
    from datetime import datetime, timedelta, timezone

    db_path, _ = db_and_client
    # 30-day TTL database
    ttl_seconds = 30 * 24 * 3600
    db = Database(db_path=db_path, session_ttl_seconds=ttl_seconds)

    # 1. Verify schema migration added last_active_at column
    with db.connect() as conn:
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(users);").fetchall()]
    assert "last_active_at" in cols

    # 2. User created 45 days ago (> 30 days TTL) with recent activity (2 hours ago)
    # must NOT expire and must have last_active_at renewed (throttled at >= 1 hour)
    created = db.create_anonymous_user(display_name="LongTermUser")
    now = datetime.now(timezone.utc)
    created_45d_ago = (now - timedelta(days=45)).isoformat()
    active_2h_ago = (now - timedelta(hours=2)).isoformat()

    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET created_at = ?, last_active_at = ? WHERE id = ?",
            (created_45d_ago, active_2h_ago, created["id"]),
        )

    restored = db.get_user_by_token(created["session_token"])
    assert restored is not None
    assert restored["id"] == created["id"]
    # Because 2h >= 1h throttle interval, last_active_at was renewed to ~now
    renewed_dt = datetime.fromisoformat(restored["last_active_at"])
    assert (now - renewed_dt).total_seconds() < 10

    # 3. Subsequent request within the 1-hour throttle window does NOT write to SQLite again
    second_restore = db.get_user_by_token(created["session_token"])
    assert second_restore is not None
    assert second_restore["last_active_at"] == restored["last_active_at"]

    # 4. User inactive for 31 days (> 30 days TTL) is properly expired
    inactive_31d_ago = (now - timedelta(days=31)).isoformat()
    with db.connect() as conn:
        conn.execute(
            "UPDATE users SET last_active_at = ? WHERE id = ?",
            (inactive_31d_ago, created["id"]),
        )
    assert db.get_user_by_token(created["session_token"]) is None


def _sign_device_cert_link(
    user_id: str,
    issuer_device_id: int,
    issuer_ik_b64: str,
    issuer_sig_priv: bytes,
    subject_device_id: int,
    subject_ik_b64: str,
    issued_at: str,
) -> dict[str, object]:
    import base64
    import struct

    iss_raw = base64.b64decode(issuer_ik_b64)
    sub_raw = base64.b64decode(subject_ik_b64)
    transcript = (
        b"HorizonChat-DeviceCert-v2|"
        + user_id.encode("ascii")
        + b"|"
        + struct.pack(">I", int(issuer_device_id))
        + iss_raw
        + struct.pack(">I", int(subject_device_id))
        + sub_raw
        + issued_at.encode("utf-8")
    )
    _, sig64 = _ed25519_sign_test_helper(issuer_sig_priv, transcript)
    sig_b64 = base64.b64encode(sig64).decode("ascii")
    return {
        "issuer_device_id": int(issuer_device_id),
        "issuer_identity_key": issuer_ik_b64,
        "subject_device_id": int(subject_device_id),
        "subject_identity_key": subject_ik_b64,
        "issued_at": issued_at,
        "signature": sig_b64,
    }


def _sign_device_revocation(
    user_id: str,
    revoker_device_id: int,
    revoker_sig_priv: bytes,
    target_device_id: int,
    target_ik_b64: str,
    revoked_at: str,
) -> str:
    import base64
    import struct

    tgt_raw = base64.b64decode(target_ik_b64)
    transcript = (
        b"HorizonChat-DeviceRevoke-v2|"
        + user_id.encode("ascii")
        + b"|"
        + struct.pack(">I", int(revoker_device_id))
        + struct.pack(">I", int(target_device_id))
        + tgt_raw
        + revoked_at.encode("utf-8")
    )
    _, sig64 = _ed25519_sign_test_helper(revoker_sig_priv, transcript)
    return base64.b64encode(sig64).decode("ascii")


def test_phase2_multi_device_linking_delegated_certificates_opk_lifecycle_and_revocation(
    client: TestClient,
):
    import base64
    import json
    from datetime import datetime, timedelta, timezone

    alice, alice_d1_token = create_session(client, "Alice", "nebula")
    bob, bob_d1_token = create_session(client, "Bob", "pulsar")

    # 1. Upload initial E2EE v2 PreKey bundles for Alice D1 and Bob D1
    alice_d1_bundle = _build_valid_v2_prekey_bundle(
        alice["id"], seed_byte=0x21, spk_id=1, opk_ids=[101, 102, 103]
    )
    alice_d1_sig_priv = bytes([0x21 + 10]) * 32
    bob_d1_bundle = _build_valid_v2_prekey_bundle(
        bob["id"], seed_byte=0x31, spk_id=1, opk_ids=[201, 202, 203]
    )
    assert (
        client.put(
            "/api/session/prekey-bundle",
            json=alice_d1_bundle,
            headers={"Authorization": f"Bearer {alice_d1_token}"},
        ).status_code
        == 200
    )
    assert (
        client.put(
            "/api/session/prekey-bundle",
            json=bob_d1_bundle,
            headers={"Authorization": f"Bearer {bob_d1_token}"},
        ).status_code
        == 200
    )

    # 2. Link Alice Device #2 (approved by Device #1)
    alice_d2_bundle = _build_valid_v2_prekey_bundle(
        "device-link", seed_byte=0x22, spk_id=1, opk_ids=[301, 302, 303]
    )
    alice_d2_sig_priv = bytes([0x22 + 10]) * 32
    eph_pub_d2 = base64.b64encode(bytes([0x99]) * 32).decode("ascii")

    init_d2_res = client.post(
        "/api/devices/link/init",
        json={
            "device_name": "Alice Phone",
            "link_ephemeral_pub": eph_pub_d2,
            "device_identity_key": alice_d2_bundle["identity_key"],
            "registration_id": 222,
            "signed_prekey_id": 1,
            "signed_prekey": alice_d2_bundle["signed_prekey"],
            "signed_prekey_signature": alice_d2_bundle["signed_prekey_signature"],
            "one_time_prekeys": alice_d2_bundle["one_time_prekeys"],
        },
    )
    assert init_d2_res.status_code == 201
    init_d2 = init_d2_res.json()
    link_id_d2 = init_d2["link_id"]
    link_tok_d2 = init_d2["link_token"]

    # Before approval, /complete returns HTTP 202
    pending_res = client.post(
        f"/api/devices/link/{link_id_d2}/complete",
        json={"link_token": link_tok_d2},
    )
    assert pending_res.status_code == 202

    # Approving device fetches link request details -> candidate_device_id == 2
    details_d2 = client.get(
        f"/api/devices/link/{link_id_d2}",
        headers={"Authorization": f"Bearer {alice_d1_token}"},
    )
    assert details_d2.status_code == 200
    assert details_d2.json()["candidate_device_id"] == 2

    # Forged certificate (signed by wrong key) must be rejected with HTTP 422
    t_now = datetime.now(timezone.utc)
    t1_iso = (t_now - timedelta(minutes=5)).isoformat()
    forged_link = _sign_device_cert_link(
        user_id=alice["id"],
        issuer_device_id=1,
        issuer_ik_b64=alice_d1_bundle["identity_key"],
        issuer_sig_priv=bytes([0x77]) * 32,  # wrong private key!
        subject_device_id=2,
        subject_ik_b64=alice_d2_bundle["identity_key"],
        issued_at=t1_iso,
    )
    forged_res = client.post(
        f"/api/devices/link/{link_id_d2}/approve",
        json={
            "assigned_device_id": 2,
            "device_certificate": [forged_link],
        },
        headers={"Authorization": f"Bearer {alice_d1_token}"},
    )
    assert forged_res.status_code == 422

    # Valid certificate link D1 -> D2 succeeds
    link_1_to_2 = _sign_device_cert_link(
        user_id=alice["id"],
        issuer_device_id=1,
        issuer_ik_b64=alice_d1_bundle["identity_key"],
        issuer_sig_priv=alice_d1_sig_priv,
        subject_device_id=2,
        subject_ik_b64=alice_d2_bundle["identity_key"],
        issued_at=t1_iso,
    )
    approver_eph_pub = base64.b64encode(bytes([0x88]) * 32).decode("ascii")
    approve_d2 = client.post(
        f"/api/devices/link/{link_id_d2}/approve",
        json={
            "assigned_device_id": 2,
            "device_certificate": [link_1_to_2],
            "approver_ephemeral_pub": approver_eph_pub,
            "encrypted_sync_payload": "encrypted-history-sync-ciphertext-b64",
        },
        headers={"Authorization": f"Bearer {alice_d1_token}"},
    )
    assert approve_d2.status_code == 200

    complete_d2 = client.post(
        f"/api/devices/link/{link_id_d2}/complete",
        json={"link_token": link_tok_d2},
    )
    assert complete_d2.status_code == 200
    d2_data = complete_d2.json()
    alice_d2_token = d2_data["session_token"]
    assert d2_data["device_id"] == 2
    assert d2_data["encrypted_sync_payload"] == "encrypted-history-sync-ciphertext-b64"
    assert d2_data["user"]["id"] == alice["id"]
    assert len(d2_data["user"]["devices"]) == 2

    # 3. Delegated linking: Device #2 links Device #3 (D1 -> D2 -> D3 chain) WITHOUT possessing D1's private key!
    alice_d3_bundle = _build_valid_v2_prekey_bundle(
        "device-link", seed_byte=0x23, spk_id=1, opk_ids=[401, 402]
    )
    init_d3 = client.post(
        "/api/devices/link/init",
        json={
            "device_name": "Alice Tablet",
            "link_ephemeral_pub": eph_pub_d2,
            "device_identity_key": alice_d3_bundle["identity_key"],
            "registration_id": 333,
            "signed_prekey_id": 1,
            "signed_prekey": alice_d3_bundle["signed_prekey"],
            "signed_prekey_signature": alice_d3_bundle["signed_prekey_signature"],
            "one_time_prekeys": alice_d3_bundle["one_time_prekeys"],
        },
    ).json()
    t2_iso = (t_now - timedelta(minutes=3)).isoformat()
    link_2_to_3 = _sign_device_cert_link(
        user_id=alice["id"],
        issuer_device_id=2,
        issuer_ik_b64=alice_d2_bundle["identity_key"],
        issuer_sig_priv=alice_d2_sig_priv,
        subject_device_id=3,
        subject_ik_b64=alice_d3_bundle["identity_key"],
        issued_at=t2_iso,
    )
    approve_d3 = client.post(
        f"/api/devices/link/{init_d3['link_id']}/approve",
        json={
            "assigned_device_id": 3,
            "device_certificate": [link_1_to_2, link_2_to_3],
        },
        headers={"Authorization": f"Bearer {alice_d2_token}"},
    )
    assert approve_d3.status_code == 200
    complete_d3 = client.post(
        f"/api/devices/link/{init_d3['link_id']}/complete",
        json={"link_token": init_d3["link_token"]},
    )
    assert complete_d3.status_code == 200
    alice_d3_token = complete_d3.json()["session_token"]

    # 4. Link Device #4, then verify 5th device is blocked by MAX_DEVICES_PER_USER = 4
    alice_d4_bundle = _build_valid_v2_prekey_bundle(
        "device-link", seed_byte=0x24, spk_id=1, opk_ids=[501]
    )
    init_d4 = client.post(
        "/api/devices/link/init",
        json={
            "device_name": "Alice Laptop",
            "link_ephemeral_pub": eph_pub_d2,
            "device_identity_key": alice_d4_bundle["identity_key"],
            "registration_id": 444,
            "signed_prekey_id": 1,
            "signed_prekey": alice_d4_bundle["signed_prekey"],
            "signed_prekey_signature": alice_d4_bundle["signed_prekey_signature"],
            "one_time_prekeys": alice_d4_bundle["one_time_prekeys"],
        },
    ).json()
    t3_iso = (t_now - timedelta(minutes=2)).isoformat()
    link_2_to_4 = _sign_device_cert_link(
        user_id=alice["id"],
        issuer_device_id=2,
        issuer_ik_b64=alice_d2_bundle["identity_key"],
        issuer_sig_priv=alice_d2_sig_priv,
        subject_device_id=4,
        subject_ik_b64=alice_d4_bundle["identity_key"],
        issued_at=t3_iso,
    )
    assert (
        client.post(
            f"/api/devices/link/{init_d4['link_id']}/approve",
            json={
                "assigned_device_id": 4,
                "device_certificate": [link_1_to_2, link_2_to_4],
            },
            headers={"Authorization": f"Bearer {alice_d2_token}"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/devices/link/{init_d4['link_id']}/complete",
            json={"link_token": init_d4["link_token"]},
        ).status_code
        == 200
    )

    # Attempt 5th device -> must return 409 Conflict (max_devices_reached)
    alice_d5_bundle = _build_valid_v2_prekey_bundle(
        "device-link", seed_byte=0x25, spk_id=1, opk_ids=[601]
    )
    init_d5 = client.post(
        "/api/devices/link/init",
        json={
            "device_name": "Alice Extra",
            "link_ephemeral_pub": eph_pub_d2,
            "device_identity_key": alice_d5_bundle["identity_key"],
            "registration_id": 555,
            "signed_prekey_id": 1,
            "signed_prekey": alice_d5_bundle["signed_prekey"],
            "signed_prekey_signature": alice_d5_bundle["signed_prekey_signature"],
            "one_time_prekeys": alice_d5_bundle["one_time_prekeys"],
        },
    ).json()
    over_limit_res = client.get(
        f"/api/devices/link/{init_d5['link_id']}",
        headers={"Authorization": f"Bearer {alice_d1_token}"},
    )
    assert over_limit_res.status_code == 409
    assert "Maximum of 4 active devices" in over_limit_res.json()["detail"]

    # 5. Create room between Alice and Bob, claim PreKey bundles from Bob D1 and Alice D1
    room = client.post(
        "/api/rooms",
        json={"name": "Multi-Device Room"},
        headers={"Authorization": f"Bearer {alice_d1_token}"},
    ).json()["room"]
    room_id = room["id"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_d1_token}"},
    )

    # Bob claims Alice's bundles -> receives all 4 of Alice's active device bundles
    bob_claim = client.post(
        f"/api/rooms/{room_id}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {bob_d1_token}"},
    )
    assert bob_claim.status_code == 200
    bob_claim_data = bob_claim.json()
    assert len(bob_claim_data["peer_device_bundles"]) == 4
    alice_d2_claimed_opk = bob_claim_data["peer_device_bundles"][1]["one_time_prekey"][
        "key_id"
    ]
    assert alice_d2_claimed_opk == 301

    # Alice D1 claims bundles -> receives Bob D1 in peer_device_bundles AND Alice D2, D3, D4 in self_companion_bundles!
    alice_claim = client.post(
        f"/api/rooms/{room_id}/prekey-bundle",
        json={"reason": "initial"},
        headers={"Authorization": f"Bearer {alice_d1_token}"},
    ).json()
    assert len(alice_claim["peer_device_bundles"]) == 1
    assert len(alice_claim["self_companion_bundles"]) == 3

    # 6. Send multi-device `e2ee:v2:m:` message from Bob D1 targeting Alice D1 and Alice D2 -> consumes claimed OPKs
    hdr_for_d1 = base64.b64encode(
        json.dumps(
            {
                "v": 2,
                "t": 3,
                "sid": "0123456789abcdef0123456789abcdef",
                "uid": "multi-msg-uid-1",
                "dh": bob_d1_bundle["signed_prekey"],
                "pn": 0,
                "n": 0,
                "ik": bob_d1_bundle["identity_key"],
                "ek": bob_d1_bundle["signed_prekey"],
                "spk": 1,
                "opk": 101,
            }
        ).encode("utf-8")
    ).decode("ascii")
    hdr_for_d2 = base64.b64encode(
        json.dumps(
            {
                "v": 2,
                "t": 3,
                "sid": "fedcba9876543210fedcba9876543210",
                "uid": "multi-msg-uid-1",
                "dh": bob_d1_bundle["signed_prekey"],
                "pn": 0,
                "n": 0,
                "ik": bob_d1_bundle["identity_key"],
                "ek": bob_d1_bundle["signed_prekey"],
                "spk": 1,
                "opk": 301,
            }
        ).encode("utf-8")
    ).decode("ascii")
    dummy_ct = base64.b64encode(b"x" * 48).decode("ascii")
    multi_header_b64 = base64.b64encode(
        json.dumps(
            {
                "v": 2,
                "uid": "multi-msg-uid-1",
                "sd": 1,
                "targets": {
                    f"{alice['id']}:1": {"h": hdr_for_d1, "c": dummy_ct},
                    f"{alice['id']}:2": {"h": hdr_for_d2, "c": dummy_ct},
                },
            }
        ).encode("utf-8")
    ).decode("ascii")

    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{bob_d1_token}"],
    ) as ws_bob, client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_d2_token}"],
    ) as ws_alice_d2:
        ws_bob.receive_json()  # initial presence
        ws_bob.receive_json()  # alice_d2 join presence
        ws_alice_d2.receive_json()  # initial presence

        ws_bob.send_json(
            {
                "type": "message",
                "content": f"e2ee:v2:m:{multi_header_b64}",
                "client_msg_id": "multi-msg-uid-1",
            }
        )
        evt_bob = ws_bob.receive_json()
        evt_alice_d2 = ws_alice_d2.receive_json()
        assert evt_bob["type"] == "message"
        assert evt_alice_d2["type"] == "message"
        assert evt_alice_d2["message"]["sender_device_id"] == 1

    # Verify Alice D2's OPK #301 was permanently deleted upon multi-target message receipt
    d2_status = client.get(
        "/api/session/prekey-status",
        headers={"Authorization": f"Bearer {alice_d2_token}"},
    ).json()
    assert d2_status["remaining_opks"] == 1

    # 7. Peer-equal revocation: Device #2 revokes Device #1 (primary device!) with a cryptographic revocation signature
    revoked_at_iso = datetime.now(timezone.utc).isoformat()
    rev_sig = _sign_device_revocation(
        user_id=alice["id"],
        revoker_device_id=2,
        revoker_sig_priv=alice_d2_sig_priv,
        target_device_id=1,
        target_ik_b64=alice_d1_bundle["identity_key"],
        revoked_at=revoked_at_iso,
    )
    revoke_res = client.post(
        "/api/session/devices/1/revoke",
        json={
            "revocation_signature": rev_sig,
            "revoked_at": revoked_at_iso,
        },
        headers={"Authorization": f"Bearer {alice_d2_token}"},
    )
    assert revoke_res.status_code == 200
    assert revoke_res.json()["revoked_device_id"] == 1
    assert len(revoke_res.json()["devices"]) == 3
    assert len(revoke_res.json()["revoked_devices"]) == 1

    # Revoked Device #1 token is immediately rejected with HTTP 401
    assert (
        client.get(
            "/api/session",
            headers={"Authorization": f"Bearer {alice_d1_token}"},
        ).status_code
        == 401
    )

    # Device #3 (whose delegation chain D1 -> D2 -> D3 was signed by D1 BEFORE D1's revoked_at) remains active and can upload prekeys!
    d3_refresh_bundle = _build_valid_v2_prekey_bundle(
        alice["id"], seed_byte=0x23, spk_id=2, opk_ids=[403]
    )
    d3_upload = client.put(
        "/api/session/prekey-bundle",
        json={
            **d3_refresh_bundle,
            "identity_key": alice_d1_bundle["identity_key"],
            "device_identity_key": alice_d3_bundle["identity_key"],
            "device_certificate": [link_1_to_2, link_2_to_3],
        },
        headers={"Authorization": f"Bearer {alice_d3_token}"},
    )
    assert d3_upload.status_code == 200


def test_phase3_private_deployment_origins_trusted_hosts_health_and_persistence(
    monkeypatch,
):
    import shutil

    temp_root = tempfile.mkdtemp(prefix="horizon_phase3_")
    nested_db_path = os.path.join(temp_root, "persistent_data", "horizonchat.db")
    try:
        monkeypatch.setenv("HORIZON_ENV", "production")
        monkeypatch.delenv("HORIZON_ALLOW_LEGACY_V1_SEND", raising=False)

        # 0. Production mode refuses to start when HORIZON_ALLOWED_ORIGINS is missing, wildcard, or placeholder
        monkeypatch.delenv("HORIZON_ALLOWED_ORIGINS", raising=False)
        with pytest.raises(RuntimeError, match="HORIZON_ALLOWED_ORIGINS"):
            create_app(db_path=nested_db_path)

        monkeypatch.setenv("HORIZON_ALLOWED_ORIGINS", "*,https://chat.friends.example")
        with pytest.raises(RuntimeError, match="Wildcard"):
            create_app(db_path=nested_db_path)

        monkeypatch.setenv("HORIZON_ALLOWED_ORIGINS", "https://chat.example.test")
        with pytest.raises(RuntimeError, match="placeholder"):
            create_app(db_path=nested_db_path)

        monkeypatch.setenv("HORIZON_ALLOWED_ORIGINS", "https://chat.friends.example")
        monkeypatch.setenv("HORIZON_TRUSTED_HOSTS", "chat.friends.example,127.0.0.1,localhost")

        # First server lifecycle: creates nested DB directory, runs WAL + normal sync, and persists state
        app1 = create_app(db_path=nested_db_path)
        with TestClient(app1) as client1:
            # 1. Production mode disables /docs and /openapi.json
            assert client1.get("/docs").status_code == 404
            assert client1.get("/openapi.json").status_code == 404

            # 2. Health check verifies live SQLite connectivity, allow_legacy_v1_send=False default in prod, and CSP directives
            health = client1.get("/api/health")
            assert health.status_code == 200
            assert health.json()["status"] == "ok"
            assert health.json()["database"] == "ok"
            assert health.json()["allow_legacy_v1_send"] is False
            csp = health.headers.get("Content-Security-Policy", "")
            assert "worker-src 'self'" in csp
            assert "manifest-src 'self'" in csp
            assert "Origin" in health.headers.get("Vary", "")

            # 3. Trusted Host enforcement rejects spoofed Host header with 400
            bad_host = client1.get(
                "/api/health",
                headers={"Host": "evil-host.attacker.example"},
            )
            assert bad_host.status_code == 400
            assert bad_host.headers.get("X-Frame-Options") == "DENY"

            # 4. State-changing API request with untrusted Origin is rejected with 403
            bad_origin_post = client1.post(
                "/api/session",
                json={"display_name": "Alice"},
                headers={"Origin": "https://evil.attacker.example"},
            )
            assert bad_origin_post.status_code == 403

            # 5. State-changing API request with trusted Origin succeeds
            ok_post = client1.post(
                "/api/session",
                json={"display_name": "Alice", "avatar": "nebula"},
                headers={"Origin": "https://chat.friends.example"},
            )
            assert ok_post.status_code == 200
            alice_id = ok_post.json()["user"]["id"]
            alice_tok = ok_post.json()["session_token"]

            room = client1.post(
                "/api/rooms",
                json={"name": "Persistent Friends Room"},
                headers={
                    "Authorization": f"Bearer {alice_tok}",
                    "Origin": "https://chat.friends.example",
                },
            ).json()["room"]
            room_id = room["id"]

            # 6. Production WebSocket rejects missing Origin header with 1008
            with pytest.raises(WebSocketDisconnect) as ws_no_origin:
                with client1.websocket_connect(
                    f"/ws/{room_id}",
                    subprotocols=["horizonchat", f"bearer.{alice_tok}"],
                ):
                    pass
            assert ws_no_origin.value.code == 1008

            # 7. Production WebSocket blocks legacy e2ee:v1 sending by default and accepts e2ee:v2 envelopes
            with client1.websocket_connect(
                f"/ws/{room_id}",
                headers={"Origin": "https://chat.friends.example"},
                subprotocols=["horizonchat", f"bearer.{alice_tok}"],
            ) as ws_ok:
                ws_ok.receive_json()  # presence
                ws_ok.send_json(
                    {
                        "type": "message",
                        "content": "e2ee:v1:AAAAAAAAAAAAAAAA:BBBBBBBBBBBBBBBBBBBBBBBB",
                        "client_msg_id": "legacy-v1-blocked",
                    }
                )
                v1_err = ws_ok.receive_json()
                assert v1_err["type"] == "error"
                assert "v1 sending is disabled" in v1_err["message"]

                v2_env = _build_valid_v2_envelope(
                    msg_t=3, uid="persist-msg-1", opk=None
                )
                ws_ok.send_json(
                    {
                        "type": "message",
                        "content": v2_env,
                        "client_msg_id": "persist-msg-1",
                    }
                )
                msg_evt = ws_ok.receive_json()
                assert msg_evt["type"] == "message"

        # Exiting TestClient context triggers lifespan shutdown (close_all + db.checkpoint())
        assert os.path.exists(nested_db_path)

        # Second server lifecycle (simulated restart / redeploy against same persistent DB path)
        app2 = create_app(db_path=nested_db_path)
        with TestClient(app2) as client2:
            restored_session = client2.get(
                "/api/session",
                headers={"Authorization": f"Bearer {alice_tok}"},
            )
            assert restored_session.status_code == 200
            assert restored_session.json()["user"]["id"] == alice_id

            persisted_msgs = client2.get(
                f"/api/rooms/{room_id}/messages",
                headers={"Authorization": f"Bearer {alice_tok}"},
            )
            assert persisted_msgs.status_code == 200
            msgs = persisted_msgs.json()["messages"]
            assert len(msgs) == 1
            assert msgs[0]["client_msg_id"] == "persist-msg-1"
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def test_private_distribution_server_access_key_gate_and_capacitor_origins(
    client: TestClient, monkeypatch
):
    import base64

    # 1. Verify Capacitor Android origins (https://localhost, capacitor://localhost) are accepted
    monkeypatch.setenv(
        "HORIZON_ALLOWED_ORIGINS",
        "https://chat.friends.example,https://localhost,capacitor://localhost",
    )
    allowed = get_allowed_origins()
    assert "https://localhost" in allowed
    assert "capacitor://localhost" in allowed

    # 2. Create an existing valid session BEFORE enabling HORIZON_SERVER_ACCESS_KEY
    alice, alice_tok = create_session(client, "Alice-Existing", "nebula")

    # 3. Enable HORIZON_SERVER_ACCESS_KEY for private friends-only mode
    monkeypatch.setenv("HORIZON_SERVER_ACCESS_KEY", "cosmic-friends-invite-2026")

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["access_key_required"] is True

    # 4. Existing valid session continues working on POST /api/session, GET /api/session, and POST /api/rooms WITHOUT X-Horizon-Access-Key
    restore_res = client.post(
        "/api/session",
        headers={
            "Authorization": f"Bearer {alice_tok}",
            "Origin": "https://localhost",
        },
    )
    assert restore_res.status_code == 200
    assert restore_res.json()["user"]["id"] == alice["id"]

    room_res = client.post(
        "/api/rooms",
        json={"name": "APK Friends Room"},
        headers={
            "Authorization": f"Bearer {alice_tok}",
            "Origin": "https://localhost",
        },
    )
    assert room_res.status_code == 201

    # 5. New anonymous session without X-Horizon-Access-Key (or with wrong key) is rejected with 403
    unauth_new = client.post(
        "/api/session",
        json={"display_name": "Uninvited"},
        headers={"Origin": "https://localhost"},
    )
    assert unauth_new.status_code == 403
    assert unauth_new.headers.get("X-Horizon-Access-Key-Required") == "true"

    wrong_key_new = client.post(
        "/api/session",
        json={"display_name": "WrongKey"},
        headers={
            "Origin": "https://localhost",
            "X-Horizon-Access-Key": "wrong-passphrase",
        },
    )
    assert wrong_key_new.status_code == 403

    # 6. New anonymous session WITH valid X-Horizon-Access-Key succeeds
    invited_new = client.post(
        "/api/session",
        json={"display_name": "Bob-APK", "avatar": "pulsar"},
        headers={
            "Origin": "https://localhost",
            "X-Horizon-Access-Key": "cosmic-friends-invite-2026",
        },
    )
    assert invited_new.status_code == 200
    assert invited_new.json()["user"]["display_name"] == "Bob-APK"

    # 7. Device-link initialization (POST /api/devices/link/init) requires X-Horizon-Access-Key
    link_bundle = _build_valid_v2_prekey_bundle(
        "device-link", seed_byte=0x55, spk_id=1, opk_ids=[1, 2]
    )
    eph_pub_b64 = base64.b64encode(b"\x77" * 32).decode("ascii")
    link_init_payload = {
        "device_name": "Bob Android APK",
        "link_ephemeral_pub": eph_pub_b64,
        "device_identity_key": link_bundle["identity_key"],
        "registration_id": link_bundle["registration_id"],
        "signed_prekey_id": link_bundle["signed_prekey_id"],
        "signed_prekey": link_bundle["signed_prekey"],
        "signed_prekey_signature": link_bundle["signed_prekey_signature"],
        "one_time_prekeys": link_bundle["one_time_prekeys"],
    }

    link_no_key = client.post(
        "/api/devices/link/init",
        json=link_init_payload,
        headers={"Origin": "https://localhost"},
    )
    assert link_no_key.status_code == 403
    assert link_no_key.headers.get("X-Horizon-Access-Key-Required") == "true"

    link_with_key = client.post(
        "/api/devices/link/init",
        json=link_init_payload,
        headers={
            "Origin": "https://localhost",
            "X-Horizon-Access-Key": "cosmic-friends-invite-2026",
        },
    )
    assert link_with_key.status_code == 201
    assert "link_id" in link_with_key.json()


def test_fcm_push_token_lifecycle_refresh_logout_and_device_revocation(
    client: TestClient,
):
    import base64

    db = client.app.state.db

    # 1. Create Alice (Device #1) and Bob (Device #1)
    alice, alice_tok = create_session(client, "AlicePush", "nebula")
    bob, bob_tok = create_session(client, "BobPush", "pulsar")

    # Reject malformed FCM token or non-android platform
    bad_short = client.put(
        "/api/session/push-token",
        json={"fcm_token": "too-short", "platform": "android"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert bad_short.status_code == 422

    bad_chars = client.put(
        "/api/session/push-token",
        json={"fcm_token": "invalid token with spaces 1234567890", "platform": "android"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert bad_chars.status_code == 422

    bad_platform = client.put(
        "/api/session/push-token",
        json={"fcm_token": "fcm_token_valid_1234567890_abcdef", "platform": "ios"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert bad_platform.status_code == 422

    # 2. Register initial FCM token for Alice Device #1
    tok_v1 = "fcm_alice_dev1_initial_token_1234567890"
    reg_res = client.put(
        "/api/session/push-token",
        json={"fcm_token": tok_v1, "platform": "android"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert reg_res.status_code == 200
    assert reg_res.json()["registered"] is True
    assert reg_res.json()["device_id"] == 1
    assert db.get_device_push_token(alice["id"], 1)["fcm_token"] == tok_v1

    # 3. Refresh token for Alice Device #1
    tok_v2 = "fcm_alice_dev1_refreshed_token_0987654321"
    refresh_res = client.put(
        "/api/session/push-token",
        json={"fcm_token": tok_v2, "platform": "android"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert refresh_res.status_code == 200
    assert db.get_device_push_token(alice["id"], 1)["fcm_token"] == tok_v2

    # 4. Cross-account reassignment safety: if Bob registers the same physical device token,
    # Alice's old binding is automatically removed
    reassign_res = client.put(
        "/api/session/push-token",
        json={"fcm_token": tok_v2, "platform": "android"},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert reassign_res.status_code == 200
    assert db.get_device_push_token(alice["id"], 1) is None
    assert db.get_device_push_token(bob["id"], 1)["fcm_token"] == tok_v2

    # 5. Explicit token removal via DELETE /api/session/push-token
    del_res = client.delete(
        "/api/session/push-token",
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert del_res.status_code == 200
    assert del_res.json()["removed"] is True
    assert del_res.json()["deleted"] is True
    assert db.get_device_push_token(bob["id"], 1) is None

    # 6. Link Alice Device #2, register push tokens on both Device #1 and Device #2,
    # then revoke Device #2 and verify Device #2's token is purged while Device #1's remains
    alice_b1 = _build_valid_v2_prekey_bundle(
        alice["id"], seed_byte=0x21, spk_id=1, opk_ids=[1, 2]
    )
    assert (
        client.put(
            "/api/session/prekey-bundle",
            json=alice_b1,
            headers={"Authorization": f"Bearer {alice_tok}"},
        ).status_code
        == 200
    )
    link_b2 = _build_valid_v2_prekey_bundle(
        "device-link", seed_byte=0x22, spk_id=1, opk_ids=[1, 2]
    )
    init_link = client.post(
        "/api/devices/link/init",
        json={
            "device_name": "Alice Android Phone",
            "link_ephemeral_pub": base64.b64encode(b"\x33" * 32).decode("ascii"),
            "device_identity_key": link_b2["identity_key"],
            "registration_id": link_b2["registration_id"],
            "signed_prekey_id": link_b2["signed_prekey_id"],
            "signed_prekey": link_b2["signed_prekey"],
            "signed_prekey_signature": link_b2["signed_prekey_signature"],
            "one_time_prekeys": link_b2["one_time_prekeys"],
        },
    ).json()
    cert_d2 = _sign_device_cert_link(
        user_id=alice["id"],
        issuer_device_id=1,
        issuer_ik_b64=alice_b1["identity_key"],
        issuer_sig_priv=bytes([0x21 + 10]) * 32,
        subject_device_id=2,
        subject_ik_b64=link_b2["identity_key"],
        issued_at="2026-03-29T12:00:00+00:00",
    )
    assert (
        client.post(
            f"/api/devices/link/{init_link['link_id']}/approve",
            json={
                "assigned_device_id": 2,
                "device_certificate": [cert_d2],
            },
            headers={"Authorization": f"Bearer {alice_tok}"},
        ).status_code
        == 200
    )
    comp_d2 = client.post(
        f"/api/devices/link/{init_link['link_id']}/complete",
        json={"link_token": init_link["link_token"]},
    ).json()
    alice_d2_tok = comp_d2["session_token"]

    client.put(
        "/api/session/push-token",
        json={"fcm_token": "fcm_alice_dev1_active_token_1111111111", "platform": "android"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    client.put(
        "/api/session/push-token",
        json={"fcm_token": "fcm_alice_dev2_active_token_2222222222", "platform": "android"},
        headers={"Authorization": f"Bearer {alice_d2_tok}"},
    )
    assert db.get_device_push_token(alice["id"], 1) is not None
    assert db.get_device_push_token(alice["id"], 2) is not None

    # Revoke Device #2 from Device #1 -> Device #2's FCM token is deleted
    rev_res = client.post(
        "/api/session/devices/2/revoke",
        json={},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert rev_res.status_code == 200
    assert db.get_device_push_token(alice["id"], 2) is None
    assert db.get_device_push_token(alice["id"], 1) is not None

    # Logout Device #1 via DELETE /api/session -> Device #1's FCM token is deleted
    logout_res = client.delete(
        "/api/session",
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert logout_res.status_code == 200
    assert db.get_device_push_token(alice["id"], 1) is None


def test_fcm_push_content_free_payload_offline_filtering_dedup_and_unregistered_cleanup(
    client: TestClient, monkeypatch
):
    import json as _json
    import httpx
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    # Generate an ephemeral RSA keypair for the test Firebase service account
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_str = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    sa_dict = {
        "type": "service_account",
        "project_id": "horizonchat-test-proj",
        "client_email": "firebase-adminsdk-test@horizonchat-test-proj.iam.gserviceaccount.com",
        "private_key": pem_str,
        "token_uri": "https://oauth2.googleapis.com/token",
    }
    monkeypatch.setenv("HORIZON_FCM_SERVICE_ACCOUNT_JSON", _json.dumps(sa_dict))
    monkeypatch.setenv("HORIZON_PUSH_COOLDOWN_SECONDS", "0")

    captured_fcm_requests: list[dict] = []
    unregistered_tokens: set[str] = set()

    async def mock_fcm_handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://oauth2.googleapis.com/token":
            return httpx.Response(
                200,
                json={"access_token": "ya29.mock_fcm_oauth_token", "expires_in": 3600},
            )
        if str(request.url).endswith("/messages:send"):
            body = _json.loads(request.content.decode("utf-8"))
            captured_fcm_requests.append(
                {
                    "url": str(request.url),
                    "auth": request.headers.get("Authorization"),
                    "body": body,
                    "raw_text": request.content.decode("utf-8"),
                }
            )
            target_tok = body.get("message", {}).get("token", "")
            if target_tok in unregistered_tokens:
                return httpx.Response(
                    404,
                    json={
                        "error": {
                            "code": 404,
                            "message": "Requested entity was not found.",
                            "status": "NOT_FOUND",
                            "details": [{"errorCode": "UNREGISTERED"}],
                        }
                    },
                )
            return httpx.Response(
                200,
                json={"name": "projects/horizonchat-test-proj/messages/msg-1"},
            )
        return httpx.Response(404)

    notifier = client.app.state.fcm_notifier
    notifier._transport = httpx.MockTransport(mock_fcm_handler)
    notifier.reload_credentials_from_env()
    assert notifier.is_configured() is True

    # Setup Alice and Bob in a shared room
    alice, alice_tok = create_session(client, "AliceSecretName", "nebula")
    bob, bob_tok = create_session(client, "BobSecretName", "pulsar")

    bob_fcm_token = "fcm_bob_android_phone_token_998877665544332211"
    reg = client.put(
        "/api/session/push-token",
        json={"fcm_token": bob_fcm_token, "platform": "android"},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert reg.status_code == 200
    assert reg.json()["push_enabled"] is True

    room_res = client.post(
        "/api/rooms",
        json={"name": "UltraSecretRoomName"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    room = room_res.json()["room"]
    room_id = room["id"]

    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )

    # 1. While Bob is ONLINE in the room WebSocket, Alice sending a message must NOT trigger FCM push
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{bob_tok}"],
    ) as ws_bob:
        ws_bob.receive_json()  # presence
        with client.websocket_connect(
            f"/ws/{room_id}",
            subprotocols=["horizonchat", f"bearer.{alice_tok}"],
        ) as ws_alice:
            ws_alice.receive_json()  # presence
            ws_bob.receive_json()  # presence

            v2_online_env = _build_valid_v2_envelope(
                msg_t=3, uid="online-msg-uid-1", opk=None
            )
            ws_alice.send_json(
                {
                    "type": "message",
                    "content": v2_online_env,
                    "client_msg_id": "online-msg-uid-1",
                }
            )
            assert ws_alice.receive_json()["type"] == "message"
            assert ws_bob.receive_json()["type"] == "message"
            assert len(captured_fcm_requests) == 0

    # 2. Now Bob's WebSocket is closed (Bob is OFFLINE). Alice sends a message.
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_tok}"],
    ) as ws_alice:
        ws_alice.receive_json()  # presence
        v2_offline_env = _build_valid_v2_envelope(
            msg_t=3, uid="offline-secret-uid-42", opk=None
        )
        ws_alice.send_json(
            {
                "type": "message",
                "content": v2_offline_env,
                "client_msg_id": "offline-secret-uid-42",
            }
        )
        assert ws_alice.receive_json()["type"] == "message"

        # Exactly 1 FCM notification must have been sent to Bob's offline Android device
        assert len(captured_fcm_requests) == 1
        sent = captured_fcm_requests[0]
        assert sent["auth"] == "Bearer ya29.mock_fcm_oauth_token"
        msg_payload = sent["body"]["message"]
        assert msg_payload["token"] == bob_fcm_token
        assert msg_payload["notification"] == {
            "title": "HorizonChat",
            "body": "New message",
        }
        assert msg_payload["data"] == {"event": "new_message"}
        assert msg_payload["android"]["collapse_key"] == "horizonchat_new_message"
        assert (
            msg_payload["android"]["notification"]["tag"]
            == "horizonchat_new_message"
        )
        assert msg_payload["android"]["notification"]["visibility"] == "PRIVATE"

        # CRITICAL PRIVACY CHECK: Verify zero metadata or content leakage in the FCM payload
        raw_fcm_json = sent["raw_text"]
        assert alice["id"] not in raw_fcm_json
        assert "AliceSecretName" not in raw_fcm_json
        assert "BobSecretName" not in raw_fcm_json
        assert room_id not in raw_fcm_json
        assert "UltraSecretRoomName" not in raw_fcm_json
        assert "offline-secret-uid-42" not in raw_fcm_json
        assert "e2ee:" not in raw_fcm_json

        # 3. Duplicate retry with the same client_msg_id must NOT trigger a second FCM push
        ws_alice.send_json(
            {
                "type": "message",
                "content": v2_offline_env,
                "client_msg_id": "offline-secret-uid-42",
            }
        )
        assert ws_alice.receive_json()["type"] == "message"
        assert len(captured_fcm_requests) == 1

        # 4. If FCM reports the token is UNREGISTERED (HTTP 404), the backend automatically prunes it
        unregistered_tokens.add(bob_fcm_token)
        v2_second_env = _build_valid_v2_envelope(
            msg_t=3, uid="offline-secret-uid-43", opk=None
        )
        ws_alice.send_json(
            {
                "type": "message",
                "content": v2_second_env,
                "client_msg_id": "offline-secret-uid-43",
            }
        )
        assert ws_alice.receive_json()["type"] == "message"
        assert len(captured_fcm_requests) == 2
        assert client.app.state.db.get_device_push_token(bob["id"], 1) is None


def test_web_push_vapid_subscription_lifecycle_aes128gcm_encryption_offline_dispatch_and_410_cleanup(
    client: TestClient, monkeypatch
):
    import json as _json
    import os as _os
    import struct as _struct
    import httpx
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from backend.main import _b64url_decode, _b64url_encode, generate_vapid_keypair

    # 1. Generate and configure VAPID P-256 keypair (also verify HORIZON_VAPID_SUBJECT overrides JSON file placeholder)
    import tempfile as _tempfile
    vapid_keys = generate_vapid_keypair()
    with _tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    ) as tf:
        _json.dump(
            {
                "public_key": vapid_keys["public_key"],
                "private_key": vapid_keys["private_key"],
                "subject": "mailto:placeholder@horizonchat.local",
            },
            tf,
        )
        temp_vapid_path = tf.name

    try:
        monkeypatch.delenv("HORIZON_VAPID_PUBLIC_KEY", raising=False)
        monkeypatch.delenv("HORIZON_VAPID_PRIVATE_KEY", raising=False)
        monkeypatch.setenv("HORIZON_VAPID_KEYS_PATH", temp_vapid_path)
        monkeypatch.setenv("HORIZON_VAPID_SUBJECT", "mailto:security@horizonchat.test")
        monkeypatch.setenv("HORIZON_PUSH_COOLDOWN_SECONDS", "0")

        web_notifier = client.app.state.web_push_notifier
        web_notifier.reload_credentials_from_env()
        assert web_notifier.is_configured() is True
        assert web_notifier._subject == "mailto:security@horizonchat.test"
    finally:
        try:
            _os.remove(temp_vapid_path)
        except OSError:
            pass
    monkeypatch.delenv("HORIZON_VAPID_KEYS_PATH", raising=False)
    monkeypatch.setenv("HORIZON_VAPID_PUBLIC_KEY", vapid_keys["public_key"])
    monkeypatch.setenv("HORIZON_VAPID_PRIVATE_KEY", vapid_keys["private_key"])
    web_notifier.reload_credentials_from_env()
    assert web_notifier.is_configured() is True

    vapid_res = client.get("/api/push/vapid-public-key")
    assert vapid_res.status_code == 200
    assert vapid_res.json() == {
        "vapid_public_key": vapid_keys["public_key"],
        "web_push_enabled": True,
    }
    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    assert health_res.json()["web_push_enabled"] is True
    assert health_res.json()["push_enabled"] is True

    # 2. Generate real client P-256 ECDH keypair (p256dh) and 16-byte auth secret for Bob's iOS 16.4+ PWA
    ua_priv = ec.generate_private_key(ec.SECP256R1())
    ua_pub_bytes = ua_priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    p256dh_b64 = _b64url_encode(ua_pub_bytes)
    auth_secret = _os.urandom(16)
    auth_b64 = _b64url_encode(auth_secret)

    alice, alice_tok = create_session(client, "AliceWebSender", "nebula")
    bob, bob_tok = create_session(client, "BobWebRecipient", "pulsar")

    # 3. Validate input rejection for SSRF/non-HTTPS endpoints and invalid keys
    bad_http = client.put(
        "/api/session/web-push-subscription",
        json={
            "endpoint": "http://web.push.apple.com/sub-12345",
            "keys": {"p256dh": p256dh_b64, "auth": auth_b64},
        },
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert bad_http.status_code == 422

    bad_ssrf = client.put(
        "/api/session/web-push-subscription",
        json={
            "endpoint": "https://127.0.0.1:8443/internal-hook",
            "keys": {"p256dh": p256dh_b64, "auth": auth_b64},
        },
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert bad_ssrf.status_code == 422

    bad_p256dh = client.put(
        "/api/session/web-push-subscription",
        json={
            "endpoint": "https://web.push.apple.com/Q1234567890abcdef",
            "keys": {
                "p256dh": _b64url_encode(b"\x04" + b"\x11" * 64),
                "auth": auth_b64,
            },
        },
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert bad_p256dh.status_code == 422

    # 4. Register valid Web Push subscription, test cross-user endpoint reassignment, removal, and re-registration
    apple_endpoint = "https://web.push.apple.com/Q1234567890abcdef_ios_pwa"
    reg_alice = client.put(
        "/api/session/web-push-subscription",
        json={
            "endpoint": apple_endpoint,
            "keys": {"p256dh": p256dh_b64, "auth": auth_b64},
        },
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    assert reg_alice.status_code == 200
    assert (
        client.app.state.db.get_device_web_push_subscription(alice["id"], 1)["endpoint"]
        == apple_endpoint
    )

    # Bob registers the same browser endpoint -> Alice's old binding is cleared automatically
    reg_bob = client.put(
        "/api/session/web-push-subscription",
        json={
            "endpoint": apple_endpoint,
            "keys": {"p256dh": p256dh_b64, "auth": auth_b64},
        },
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert reg_bob.status_code == 200
    assert client.app.state.db.get_device_web_push_subscription(alice["id"], 1) is None
    assert (
        client.app.state.db.get_device_web_push_subscription(bob["id"], 1)["endpoint"]
        == apple_endpoint
    )

    # Explicit removal and re-registration
    del_bob = client.delete(
        "/api/session/web-push-subscription",
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert del_bob.status_code == 200
    assert del_bob.json()["deleted"] is True
    assert client.app.state.db.get_device_web_push_subscription(bob["id"], 1) is None

    assert (
        client.put(
            "/api/session/web-push-subscription",
            json={
                "endpoint": apple_endpoint,
                "keys": {"p256dh": p256dh_b64, "auth": auth_b64},
            },
            headers={"Authorization": f"Bearer {bob_tok}"},
        ).status_code
        == 200
    )

    # 5. Mock Web Push gateway transport and test online suppression vs offline VAPID + aes128gcm push
    captured_web_push: list[dict] = []
    gone_endpoints: set[str] = set()

    async def mock_web_push_handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        captured_web_push.append(
            {
                "url": url_str,
                "headers": dict(request.headers),
                "content": bytes(request.content),
            }
        )
        if url_str in gone_endpoints:
            return httpx.Response(410, text="Gone")
        return httpx.Response(201)

    web_notifier._transport = httpx.MockTransport(mock_web_push_handler)

    room_res = client.post(
        "/api/rooms",
        json={"name": "PrivateWebPushRoom"},
        headers={"Authorization": f"Bearer {alice_tok}"},
    )
    room = room_res.json()["room"]
    room_id = room["id"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers={"Authorization": f"Bearer {bob_tok}"},
    )

    # While Bob is ONLINE over WebSocket, sending a message does NOT trigger Web Push
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{bob_tok}"],
    ) as ws_bob:
        ws_bob.receive_json()
        with client.websocket_connect(
            f"/ws/{room_id}",
            subprotocols=["horizonchat", f"bearer.{alice_tok}"],
        ) as ws_alice:
            ws_alice.receive_json()
            ws_bob.receive_json()
            ws_alice.send_json(
                {
                    "type": "message",
                    "content": _build_valid_v2_envelope(
                        msg_t=3, uid="webpush-online-1", opk=None
                    ),
                    "client_msg_id": "webpush-online-1",
                }
            )
            assert ws_alice.receive_json()["type"] == "message"
            assert ws_bob.receive_json()["type"] == "message"
            assert len(captured_web_push) == 0

    # Now Bob is OFFLINE; Alice sends a message -> triggers RFC 8292 VAPID + RFC 8291 aes128gcm Web Push
    with client.websocket_connect(
        f"/ws/{room_id}",
        subprotocols=["horizonchat", f"bearer.{alice_tok}"],
    ) as ws_alice:
        ws_alice.receive_json()
        offline_env = _build_valid_v2_envelope(
            msg_t=3, uid="webpush-offline-secret-99", opk=None
        )
        ws_alice.send_json(
            {
                "type": "message",
                "content": offline_env,
                "client_msg_id": "webpush-offline-secret-99",
            }
        )
        assert ws_alice.receive_json()["type"] == "message"
        assert len(captured_web_push) == 1

        req_data = captured_web_push[0]
        assert req_data["url"] == apple_endpoint
        hdrs = {k.lower(): v for k, v in req_data["headers"].items()}
        assert hdrs["content-encoding"] == "aes128gcm"
        assert hdrs["urgency"] == "high"
        assert hdrs["topic"] == "horizonchat-new-message"

        # Verify RFC 8292 VAPID ES256 JWT signature and claims
        auth_hdr = hdrs["authorization"]
        assert auth_hdr.startswith("vapid t=")
        jwt_part = auth_hdr.split("vapid t=", 1)[1].split(", k=", 1)[0]
        k_part = auth_hdr.split(", k=", 1)[1]
        assert k_part == vapid_keys["public_key"]

        jwt_h, jwt_c, jwt_s = jwt_part.split(".")
        claims = _json.loads(_b64url_decode(jwt_c).decode("utf-8"))
        assert claims["aud"] == "https://web.push.apple.com"
        assert claims["sub"] == "mailto:security@horizonchat.test"

        sig_raw = _b64url_decode(jwt_s)
        assert len(sig_raw) == 64
        r_int = int.from_bytes(sig_raw[:32], "big")
        s_int = int.from_bytes(sig_raw[32:], "big")
        der_sig = utils.encode_dss_signature(r_int, s_int)
        vapid_pub_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), _b64url_decode(vapid_keys["public_key"])
        )
        vapid_pub_key.verify(
            der_sig,
            f"{jwt_h}.{jwt_c}".encode("ascii"),
            ec.ECDSA(hashes.SHA256()),
        )

        # Decrypt RFC 8291 aes128gcm body using Bob's client P-256 private key and auth secret
        raw_body = req_data["content"]
        salt = raw_body[:16]
        rs = _struct.unpack(">I", raw_body[16:20])[0]
        idlen = raw_body[20]
        assert rs == 4096
        assert idlen == 65
        as_pub_bytes = raw_body[21:86]
        ciphertext = raw_body[86:]

        as_pub_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), as_pub_bytes
        )
        shared_secret = ua_priv.exchange(ec.ECDH(), as_pub_key)
        ikm = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=auth_secret,
            info=b"WebPush: info\x00" + ua_pub_bytes + as_pub_bytes,
        ).derive(shared_secret)
        cek = HKDF(
            algorithm=hashes.SHA256(),
            length=16,
            salt=salt,
            info=b"Content-Encoding: aes128gcm\x00",
        ).derive(ikm)
        nonce = HKDF(
            algorithm=hashes.SHA256(),
            length=12,
            salt=salt,
            info=b"Content-Encoding: nonce\x00",
        ).derive(ikm)
        padded_plain = AESGCM(cek).decrypt(nonce, ciphertext, None)
        assert padded_plain.endswith(b"\x02")
        plain_str = padded_plain[:-1].decode("utf-8")
        plain_json = _json.loads(plain_str)

        assert plain_json == {
            "title": "HorizonChat",
            "body": "New message",
            "tag": "horizonchat_new_message",
            "event": "new_message",
        }
        assert alice["id"] not in plain_str
        assert "AliceWebSender" not in plain_str
        assert room_id not in plain_str
        assert "PrivateWebPushRoom" not in plain_str
        assert "webpush-offline-secret-99" not in plain_str

        # Idempotent retry with same client_msg_id must NOT trigger duplicate Web Push
        ws_alice.send_json(
            {
                "type": "message",
                "content": offline_env,
                "client_msg_id": "webpush-offline-secret-99",
            }
        )
        assert ws_alice.receive_json()["type"] == "message"
        assert len(captured_web_push) == 1

        # HTTP 410 Gone from push service automatically prunes the expired Web Push subscription
        gone_endpoints.add(apple_endpoint)
        ws_alice.send_json(
            {
                "type": "message",
                "content": _build_valid_v2_envelope(
                    msg_t=3, uid="webpush-offline-secret-100", opk=None
                ),
                "client_msg_id": "webpush-offline-secret-100",
            }
        )
        assert ws_alice.receive_json()["type"] == "message"
        assert len(captured_web_push) == 2
        assert (
            client.app.state.db.get_device_web_push_subscription(bob["id"], 1)
            is None
        )


def test_trusted_proxy_client_ip_resolution_and_production_fail_fast(monkeypatch):
    from types import SimpleNamespace
    from backend.main import get_trusted_proxies, resolve_client_ip

    def _fake_req(peer_host: str, headers: dict[str, str] | None = None):
        lowered = {k.lower(): v for k, v in (headers or {}).items()}
        return SimpleNamespace(
            client=SimpleNamespace(host=peer_host),
            headers=lowered,
        )

    # 1. Default (HORIZON_TRUSTED_PROXIES unset): never trust X-Forwarded-For / X-Real-IP
    monkeypatch.delenv("HORIZON_TRUSTED_PROXIES", raising=False)
    assert get_trusted_proxies() == []
    assert (
        resolve_client_ip(
            _fake_req(
                "127.0.0.1",
                {"X-Forwarded-For": "203.0.113.10", "X-Real-IP": "203.0.113.11"},
            )
        )
        == "127.0.0.1"
    )

    # 2. Wildcard (*) or malformed entries fail fast with RuntimeError
    monkeypatch.setenv("HORIZON_TRUSTED_PROXIES", "*")
    with pytest.raises(RuntimeError, match="Wildcard"):
        get_trusted_proxies()

    monkeypatch.setenv("HORIZON_TRUSTED_PROXIES", "not-an-ip")
    with pytest.raises(RuntimeError, match="Invalid IP or CIDR"):
        get_trusted_proxies()

    # 3. Trusted proxy configured (127.0.0.1,::1)
    monkeypatch.setenv("HORIZON_TRUSTED_PROXIES", "127.0.0.1,::1")

    # Direct connection from untrusted peer: ignore spoofed headers completely
    assert (
        resolve_client_ip(
            _fake_req("198.51.100.7", {"X-Forwarded-For": "1.2.3.4"})
        )
        == "198.51.100.7"
    )

    # Spoofed leftmost X-Forwarded-For through trusted proxy: pick rightmost untrusted IP
    assert (
        resolve_client_ip(
            _fake_req("127.0.0.1", {"X-Forwarded-For": "1.2.3.4, 203.0.113.42"})
        )
        == "203.0.113.42"
    )

    # Multi-hop trusted proxy chain: skip trailing trusted hops and pick rightmost untrusted IP
    assert (
        resolve_client_ip(
            _fake_req(
                "::1",
                {"X-Forwarded-For": "1.2.3.4, 203.0.113.42, 127.0.0.1"},
            )
        )
        == "203.0.113.42"
    )

    # Malformed X-Forwarded-For falls back safely to peer IP
    assert (
        resolve_client_ip(
            _fake_req("127.0.0.1", {"X-Forwarded-For": "spoofed-garbage"})
        )
        == "127.0.0.1"
    )

    # Valid X-Real-IP used when X-Forwarded-For is absent from trusted proxy
    assert (
        resolve_client_ip(_fake_req("127.0.0.1", {"X-Real-IP": "203.0.113.55"}))
        == "203.0.113.55"
    )

    # 4. Production startup fails fast on wildcard HORIZON_TRUSTED_PROXIES
    monkeypatch.setenv("HORIZON_ENV", "production")
    monkeypatch.setenv(
        "HORIZON_ALLOWED_ORIGINS",
        "https://chat.friends.example,https://localhost,capacitor://localhost",
    )
    monkeypatch.setenv("HORIZON_TRUSTED_PROXIES", "*")
    with pytest.raises(RuntimeError, match="HORIZON_TRUSTED_PROXIES"):
        create_app(db_path=":memory:")


def test_message_delete_for_me_delete_for_everyone_authorization_and_offline_sync(
    db_and_client,
):
    db_path, client = db_and_client
    db = Database(db_path)
    alice, alice_tok = create_session(client, "Alice-Del", "nebula")
    bob, bob_tok = create_session(client, "Bob-Del", "pulsar")
    charlie, charlie_tok = create_session(client, "Charlie-Outsider", "aurora")

    alice_headers = {"Authorization": f"Bearer {alice_tok}"}
    bob_headers = {"Authorization": f"Bearer {bob_tok}"}
    charlie_headers = {"Authorization": f"Bearer {charlie_tok}"}

    # Create room & join Bob
    room = client.post(
        "/api/rooms", json={"name": "Deletion Room"}, headers=alice_headers
    ).json()["room"]
    room_id = room["id"]
    client.post(
        "/api/rooms/join",
        json={"invite_code": room["invite_code"]},
        headers=bob_headers,
    )

    # Send encrypted messages from Alice and Bob over WS
    with client.websocket_connect(
        f"/ws/{room_id}", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
    ) as ws_alice, client.websocket_connect(
        f"/ws/{room_id}", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
    ) as ws_bob:
        # Drain initial presence frames
        ws_alice.receive_json()
        ws_alice.receive_json()
        ws_bob.receive_json()

        ws_alice.send_json(
            {
                "type": "message",
                "content": "e2ee:v1:AAAAAAAAAAAAAAAA:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
                "client_msg_id": "del-msg-1",
            }
        )
        msg_alice_1 = ws_alice.receive_json()["message"]
        ws_bob.receive_json()

        ws_bob.send_json(
            {
                "type": "message",
                "content": "e2ee:v1:BBBBBBBBBBBBBBBB:MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY=",
                "client_msg_id": "del-msg-2",
            }
        )
        msg_bob_1 = ws_bob.receive_json()["message"]
        ws_alice.receive_json()

        ws_alice.send_json(
            {
                "type": "message",
                "content": "e2ee:v1:CCCCCCCCCCCCCCCC:WVlZWVlZWVlZWVlZWVlZWVlZWVlZWVlZWVk=",
                "client_msg_id": "del-msg-3",
            }
        )
        msg_alice_2 = ws_alice.receive_json()["message"]
        ws_bob.receive_json()

        # 1. Outsider Charlie cannot delete for me or everyone (403)
        assert (
            client.delete(
                f"/api/rooms/{room_id}/messages/{msg_alice_1['id']}?scope=me",
                headers=charlie_headers,
            ).status_code
            == 403
        )
        assert (
            client.delete(
                f"/api/rooms/{room_id}/messages/{msg_alice_1['id']}?scope=everyone",
                headers=charlie_headers,
            ).status_code
            == 403
        )

        # 2. Bob CANNOT delete Alice's message for everyone (REST 403 & WS error)
        res_bob_everyone = client.delete(
            f"/api/rooms/{room_id}/messages/{msg_alice_1['id']}?scope=everyone",
            headers=bob_headers,
        )
        assert res_bob_everyone.status_code == 403

        ws_bob.send_json(
            {
                "type": "delete_message",
                "message_id": msg_alice_1["id"],
                "scope": "everyone",
            }
        )
        err_evt = ws_bob.receive_json()
        assert err_evt["type"] == "error"

        # 3. Bob CAN delete Alice's message for himself (scope=me)
        res_bob_me = client.delete(
            f"/api/rooms/{room_id}/messages/{msg_alice_2['id']}?scope=me",
            headers=bob_headers,
        )
        assert res_bob_me.status_code == 200
        assert res_bob_me.json()["scope"] == "me"

        # Bob's WS receives scope='me', Alice receives NOTHING for Bob's Delete-for-me
        bob_del_me_evt = ws_bob.receive_json()
        assert bob_del_me_evt["type"] == "message_deleted"
        assert bob_del_me_evt["scope"] == "me"
        assert bob_del_me_evt["message_id"] == msg_alice_2["id"]

        # Verify Bob's view hides msg_alice_2 and updates last_message, while Alice still sees it intact
        bob_hist = client.get(
            f"/api/rooms/{room_id}/messages", headers=bob_headers
        ).json()
        assert [m["id"] for m in bob_hist["messages"]] == [
            msg_alice_1["id"],
            msg_bob_1["id"],
        ]
        assert msg_alice_2["id"] in bob_hist["deleted_for_me_ids"]

        bob_room = client.get(f"/api/rooms/{room_id}", headers=bob_headers).json()["room"]
        assert bob_room["last_message"]["id"] == msg_bob_1["id"]

        alice_hist = client.get(
            f"/api/rooms/{room_id}/messages", headers=alice_headers
        ).json()
        assert [m["id"] for m in alice_hist["messages"]] == [
            msg_alice_1["id"],
            msg_bob_1["id"],
            msg_alice_2["id"],
        ]
        assert alice_hist["deleted_for_me_ids"] == []

        # 4. Alice deletes her own message (msg_alice_1) for everyone
        # First add a reaction to confirm reactions are cleared too
        client.post(
            f"/api/rooms/{room_id}/messages/{msg_alice_1['id']}/reactions",
            json={"emoji": "👍"},
            headers=bob_headers,
        )
        ws_alice.receive_json()
        ws_bob.receive_json()

        res_alice_all = client.delete(
            f"/api/rooms/{room_id}/messages/{msg_alice_1['id']}?scope=everyone",
            headers=alice_headers,
        )
        assert res_alice_all.status_code == 200
        assert res_alice_all.json()["scope"] == "everyone"
        assert res_alice_all.json()["deleted_at"]

        ev_a = ws_alice.receive_json()
        ev_b = ws_bob.receive_json()
        assert ev_a["type"] == "message_deleted"
        assert ev_a["scope"] == "everyone"
        assert ev_a["message_id"] == msg_alice_1["id"]
        assert ev_b["type"] == "message_deleted"
        assert ev_b["scope"] == "everyone"
        assert ev_b["message_id"] == msg_alice_1["id"]

    # 5. Verify DB scrubbed ciphertext & both views see tombstone placeholder after reconnect/restart
    with db.connect() as conn:
        row = conn.execute(
            "SELECT content, deleted_for_everyone_at FROM messages WHERE id = ?",
            (msg_alice_1["id"],),
        ).fetchone()
        assert row["content"] == ""
        assert row["deleted_for_everyone_at"] is not None

    for hdrs in (alice_headers, bob_headers):
        hist = client.get(f"/api/rooms/{room_id}/messages", headers=hdrs).json()
        tomb = next(m for m in hist["messages"] if m["id"] == msg_alice_1["id"])
        assert tomb["deleted_for_everyone"] is True
        assert tomb["content"] == ""
        assert tomb["reactions"] == []
        assert msg_alice_1["id"] in hist["deleted_for_everyone_ids"]

    # Offline catch-up via after_seq still returns deleted_for_me_ids and deleted_for_everyone_ids
    catchup_bob = client.get(
        f"/api/rooms/{room_id}/messages?after_seq={msg_alice_2['seq_id']}",
        headers=bob_headers,
    ).json()
    assert catchup_bob["messages"] == []
    assert msg_alice_2["id"] in catchup_bob["deleted_for_me_ids"]
    assert msg_alice_1["id"] in catchup_bob["deleted_for_everyone_ids"]

    # Reacting to a deleted-for-everyone message is rejected
    react_res = client.post(
        f"/api/rooms/{room_id}/messages/{msg_alice_1['id']}/reactions",
        json={"emoji": "❤️"},
        headers=bob_headers,
    )
    assert react_res.status_code == 404


def test_conversation_deletion_isolation_and_multi_device_sync(db_and_client):
    db_path, client = db_and_client
    db = Database(db_path)
    alice, alice_d1_tok = create_session(client, "Alice-ConvDel", "nebula")
    bob, bob_tok = create_session(client, "Bob-ConvDel", "pulsar")
    outsider, outsider_tok = create_session(client, "Outsider-ConvDel", "cosmos")

    # Provision a second active device for Alice in user_devices to verify multi-device sync
    alice_d2_tok = "alice-device-2-sync-token-1234567890"
    with db.connect(immediate=True) as conn:
        from backend.database import hash_session_token, utc_now_iso

        conn.execute(
            """
            INSERT INTO user_devices (
                user_id, device_id, device_name, session_token, registration_id, created_at, last_active_at
            ) VALUES (?, 2, 'Alice Phone', ?, 2, ?, ?)
            """,
            (alice["id"], hash_session_token(alice_d2_tok), utc_now_iso(), utc_now_iso()),
        )

    a1_headers = {"Authorization": f"Bearer {alice_d1_tok}"}
    a2_headers = {"Authorization": f"Bearer {alice_d2_tok}"}
    bob_headers = {"Authorization": f"Bearer {bob_tok}"}
    out_headers = {"Authorization": f"Bearer {outsider_tok}"}

    # Create Room 1 (Alice + Bob) and unrelated Room 2 (Alice only)
    room1 = client.post(
        "/api/rooms", json={"name": "Chat With Bob"}, headers=a1_headers
    ).json()["room"]
    room2 = client.post(
        "/api/rooms", json={"name": "Unrelated Room"}, headers=a1_headers
    ).json()["room"]
    r1_id = room1["id"]
    r2_id = room2["id"]

    client.post(
        "/api/rooms/join",
        json={"invite_code": room1["invite_code"]},
        headers=bob_headers,
    )

    # Send 2 messages in Room 1 and 1 message in Room 2
    with client.websocket_connect(
        f"/ws/{r1_id}", subprotocols=["horizonchat", f"bearer.{alice_d1_tok}"]
    ) as ws_a1, client.websocket_connect(
        f"/ws/{r1_id}", subprotocols=["horizonchat", f"bearer.{alice_d2_tok}"]
    ) as ws_a2, client.websocket_connect(
        f"/ws/{r1_id}", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
    ) as ws_bob:
        # Drain initial presence frames
        for _ in range(3):
            ws_a1.receive_json()
        for _ in range(2):
            ws_a2.receive_json()
        ws_bob.receive_json()

        ws_a1.send_json(
            {
                "type": "message",
                "content": "e2ee:v1:AAAAAAAAAAAAAAAA:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
                "client_msg_id": "conv-msg-1",
            }
        )
        m1 = ws_a1.receive_json()["message"]
        ws_a2.receive_json()
        ws_bob.receive_json()

        # Verify multi-device Delete for me sync: Alice D1 deletes m1 for me -> Alice D2 receives WS event!
        res_me = client.delete(
            f"/api/rooms/{r1_id}/messages/{m1['id']}?scope=me", headers=a1_headers
        )
        assert res_me.status_code == 200
        a1_me_evt = ws_a1.receive_json()
        a2_me_evt = ws_a2.receive_json()
        assert a1_me_evt["type"] == "message_deleted" and a1_me_evt["scope"] == "me"
        assert a2_me_evt["type"] == "message_deleted" and a2_me_evt["scope"] == "me"

        # Outsider cannot delete Room 1 (403)
        assert client.delete(f"/api/rooms/{r1_id}", headers=out_headers).status_code == 403

        # Alice D1 deletes conversation Room 1 -> Alice D2 receives conversation_deleted WS event!
        res_del_conv = client.delete(f"/api/rooms/{r1_id}", headers=a1_headers)
        assert res_del_conv.status_code == 200
        assert res_del_conv.json()["deleted"] is True
        assert res_del_conv.json()["cleared_before_seq"] >= m1["seq_id"]

        a1_conv_evt = ws_a1.receive_json()
        a2_conv_evt = ws_a2.receive_json()
        assert a1_conv_evt["type"] == "conversation_deleted"
        assert a1_conv_evt["room_id"] == r1_id
        assert a2_conv_evt["type"] == "conversation_deleted"
        assert a2_conv_evt["room_id"] == r1_id

    # Both of Alice's devices no longer see Room 1, while unrelated Room 2 is untouched
    a1_rooms = [r["id"] for r in client.get("/api/rooms", headers=a1_headers).json()["rooms"]]
    a2_rooms = [r["id"] for r in client.get("/api/rooms", headers=a2_headers).json()["rooms"]]
    assert r1_id not in a1_rooms and r2_id in a1_rooms
    assert r1_id not in a2_rooms and r2_id in a2_rooms
    assert client.get(f"/api/rooms/{r1_id}", headers=a1_headers).status_code == 404

    # Bob's conversation & history remain 100% untouched!
    bob_rooms = [r["id"] for r in client.get("/api/rooms", headers=bob_headers).json()["rooms"]]
    assert r1_id in bob_rooms
    bob_msgs = client.get(f"/api/rooms/{r1_id}/messages", headers=bob_headers).json()["messages"]
    assert [m["id"] for m in bob_msgs] == [m1["id"]]

    # If Bob sends a brand-new message later, Alice sees ONLY the new message (old history never reappears!)
    with client.websocket_connect(
        f"/ws/{r1_id}", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
    ) as ws_bob2:
        ws_bob2.receive_json()
        ws_bob2.send_json(
            {
                "type": "message",
                "content": "e2ee:v1:DDDDDDDDDDDDDDDD:TkVXX01FU1NBR0VfQUZURVJfREVMRVRF",
                "client_msg_id": "conv-msg-after-del",
            }
        )
        m_new = ws_bob2.receive_json()["message"]

    alice_msgs_after = client.get(
        f"/api/rooms/{r1_id}/messages", headers=a1_headers
    ).json()["messages"]
    assert [m["id"] for m in alice_msgs_after] == [m_new["id"]]
    # Bob still has both old and new messages
    bob_msgs_after = client.get(
        f"/api/rooms/{r1_id}/messages", headers=bob_headers
    ).json()["messages"]
    assert [m["id"] for m in bob_msgs_after] == [m1["id"], m_new["id"]]


def test_chat_history_persistence_across_server_restart_session_restore_and_pagination(
    tmp_path,
):
    db_file = str(tmp_path / "restart_persist.db")

    # --- Server Instance 1: Create sessions, rooms, messages, and deletions ---
    app1 = create_app(db_path=db_file)
    with TestClient(app1) as client1:
        alice, alice_tok = create_session(client1, "Alice-Persist", "nebula")
        bob, bob_tok = create_session(client1, "Bob-Persist", "pulsar")
        a_hdrs = {"Authorization": f"Bearer {alice_tok}"}
        b_hdrs = {"Authorization": f"Bearer {bob_tok}"}

        room1 = client1.post(
            "/api/rooms", json={"name": "Persistent Chat"}, headers=a_hdrs
        ).json()["room"]
        room2 = client1.post(
            "/api/rooms", json={"name": "Deleted For Alice"}, headers=a_hdrs
        ).json()["room"]
        r1_id, r2_id = room1["id"], room2["id"]

        client1.post(
            "/api/rooms/join",
            json={"invite_code": room1["invite_code"]},
            headers=b_hdrs,
        )
        client1.post(
            "/api/rooms/join",
            json={"invite_code": room2["invite_code"]},
            headers=b_hdrs,
        )

        sent_r1 = []
        with client1.websocket_connect(
            f"/ws/{r1_id}", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
        ) as ws_a, client1.websocket_connect(
            f"/ws/{r1_id}", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_b:
            ws_a.receive_json()
            ws_a.receive_json()
            ws_b.receive_json()

            import base64

            for idx in range(5):
                sender_ws = ws_a if idx % 2 == 0 else ws_b
                peer_ws = ws_b if idx % 2 == 0 else ws_a
                ct_b64 = base64.b64encode(
                    f"PERSIST_CIPHERTEXT_PAYLOAD_{idx:02d}".encode("utf-8")
                ).decode("ascii")
                sender_ws.send_json(
                    {
                        "type": "message",
                        "content": f"e2ee:v1:AAAAAAAAAAAAAAAA:{ct_b64}",
                        "client_msg_id": f"persist-uid-{idx}",
                    }
                )
                msg_obj = sender_ws.receive_json()["message"]
                peer_ws.receive_json()
                sent_r1.append(msg_obj)

        # Alice deletes msg[1] (Bob's) for me, msg[2] (Alice's) for everyone, and deletes room2
        assert (
            client1.delete(
                f"/api/rooms/{r1_id}/messages/{sent_r1[1]['id']}?scope=me",
                headers=a_hdrs,
            ).status_code
            == 200
        )
        assert (
            client1.delete(
                f"/api/rooms/{r1_id}/messages/{sent_r1[2]['id']}?scope=everyone",
                headers=a_hdrs,
            ).status_code
            == 200
        )
        assert client1.delete(f"/api/rooms/{r2_id}", headers=a_hdrs).status_code == 200

    # --- Server Instance 2 (full app/DB restart against same SQLite file) ---
    app2 = create_app(db_path=db_file)
    with TestClient(app2) as client2:
        # Session restoration returns the exact same users without creating duplicates
        res_a = client2.post("/api/session", json={}, headers=a_hdrs)
        res_b = client2.post("/api/session", json={}, headers=b_hdrs)
        assert res_a.status_code == 200
        assert res_b.status_code == 200
        assert res_a.json()["user"]["id"] == alice["id"]
        assert res_b.json()["user"]["id"] == bob["id"]
        assert res_a.json()["session_token"] == alice_tok

        # Existing rooms restored; deleted room stays deleted for Alice only
        a_rooms = client2.get("/api/rooms", headers=a_hdrs).json()["rooms"]
        b_rooms = client2.get("/api/rooms", headers=b_hdrs).json()["rooms"]
        assert [r["id"] for r in a_rooms] == [r1_id]
        assert set(r["id"] for r in b_rooms) == {r1_id, r2_id}

        # Pagination via before_seq + full history returns exact expected messages & tombstones
        page_latest = client2.get(
            f"/api/rooms/{r1_id}/messages?limit=2", headers=a_hdrs
        ).json()
        assert page_latest["has_more"] is True
        assert [m["id"] for m in page_latest["messages"]] == [
            sent_r1[3]["id"],
            sent_r1[4]["id"],
        ]

        oldest_seq = page_latest["messages"][0]["seq_id"]
        page_older = client2.get(
            f"/api/rooms/{r1_id}/messages?before_seq={oldest_seq}&limit=10",
            headers=a_hdrs,
        ).json()
        assert page_older["has_more"] is False
        assert [m["id"] for m in page_older["messages"]] == [
            sent_r1[0]["id"],
            sent_r1[2]["id"],
        ]
        # msg[1] (Delete for me) stays hidden; msg[2] (Delete for everyone) remains tombstone
        assert sent_r1[1]["id"] in page_older["deleted_for_me_ids"]
        assert sent_r1[2]["id"] in page_older["deleted_for_everyone_ids"]
        tomb = page_older["messages"][1]
        assert tomb["deleted_for_everyone"] is True
        assert tomb["content"] == ""

        # Bob still sees msg[1] (which Alice deleted only for herself)
        b_msgs = client2.get(
            f"/api/rooms/{r1_id}/messages", headers=b_hdrs
        ).json()["messages"]
        assert sent_r1[1]["id"] in [m["id"] for m in b_msgs]


def test_expanded_avatar_presets_and_wikimedia_csp_headers(client: TestClient):
    user, token = create_session(client, display_name="NovaDesign", avatar="bot-atlas")
    assert user["avatar"] == "bot-atlas"
    headers = {"Authorization": f"Bearer {token}"}

    for preset_id in (
        "fox-kitsune",
        "adv-astra",
        "pix-glitch",
        "geo-prism",
        "fun-starlight",
    ):
        res = client.patch(
            "/api/session/profile",
            json={"display_name": "NovaDesign", "avatar": preset_id},
            headers=headers,
        )
        assert res.status_code == 200
        assert res.json()["user"]["avatar"] == preset_id

    # Verify CSP removes discontinued tenor.googleapis.com and allows Wikimedia Commons
    csp = res.headers.get("Content-Security-Policy", "")
    assert "tenor.googleapis.com" not in csp
    assert "https://commons.wikimedia.org" in csp
    assert "https://upload.wikimedia.org" in csp


def test_middleware_error_responses_preserve_cors_and_ws_send_times_out_stale_socket(
    tmp_path, monkeypatch
):
    import asyncio
    import backend.main as main_mod

    db_file = str(tmp_path / "cors_ws_timeout.db")
    app = create_app(db_path=db_file)
    with TestClient(app) as tc:
        # 413 from security_headers_middleware must retain Access-Control-Allow-Origin
        # for allowed Capacitor origin https://localhost so WebView surfaces HTTP 413
        # instead of masking it as 'Failed to fetch'.
        res_413 = tc.post(
            "/api/rooms",
            headers={
                "Origin": "https://localhost",
                "Content-Length": str(main_mod.MAX_HTTP_BODY_BYTES + 1024),
            },
            content=b"{}",
        )
        assert res_413.status_code == 413
        assert res_413.headers.get("access-control-allow-origin") == "https://localhost"

        # Disallowed origin must NOT receive Access-Control-Allow-Origin on 413
        res_413_bad = tc.post(
            "/api/rooms",
            headers={
                "Origin": "https://evil.example.test",
                "Content-Length": str(main_mod.MAX_HTTP_BODY_BYTES + 1024),
            },
            content=b"{}",
        )
        assert res_413_bad.status_code == 403
        assert "access-control-allow-origin" not in res_413_bad.headers

    # Stale/hung WebSocket must be timed out and evicted without stalling broadcast_to_room / send_to_user
    monkeypatch.setattr(main_mod, "WS_SEND_TIMEOUT_SECONDS", 0.05)

    class HungWebSocket:
        async def send_json(self, payload):
            await asyncio.sleep(5.0)

    class HealthyWebSocket:
        def __init__(self):
            self.sent = []

        async def send_json(self, payload):
            self.sent.append(payload)

    async def _run_ws_timeout_check():
        mgr = main_mod.ConnectionManager()
        hung = HungWebSocket()
        healthy = HealthyWebSocket()
        mgr.room_connections["room-1"].append((hung, "u1"))
        mgr.room_connections["room-1"].append((healthy, "u2"))
        mgr.ws_devices[hung] = ("u1", 1)
        mgr.ws_devices[healthy] = ("u2", 1)

        await mgr.broadcast_to_room("room-1", {"type": "peer_joined"})
        assert healthy.sent == [{"type": "peer_joined"}]
        assert all(ws is not hung for ws, _ in mgr.room_connections.get("room-1", []))

        hung2 = HungWebSocket()
        mgr.room_connections["room-2"].append((hung2, "u1"))
        mgr.ws_devices[hung2] = ("u1", 1)
        await mgr.send_to_user("u1", {"type": "conversation_deleted"})
        assert "room-2" not in mgr.room_connections

    asyncio.run(_run_ws_timeout_check())










