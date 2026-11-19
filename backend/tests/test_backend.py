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
    assert "camera=()" in res.headers.get("Permissions-Policy", "")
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
    """Pure-Python RFC 8032 Ed25519 keygen + sign helper for backend tests."""
    import hashlib
    from backend.main import _ED_B, _ED_L, _ed_encode_point, _ed_point_add, _ed_scalar_mult

    h = hashlib.sha512(seed32).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    A_pt = _ed_scalar_mult(a, _ED_B)
    pub32 = _ed_encode_point(A_pt)
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    R_bytes = _ed_encode_point(_ed_scalar_mult(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(R_bytes + pub32 + msg).digest(), "little") % _ED_L
    S = (r + k * a) % _ED_L
    sig64 = R_bytes + S.to_bytes(32, "little")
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






