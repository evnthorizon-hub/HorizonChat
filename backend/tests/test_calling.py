import base64
import hashlib
import hmac
import os

from fastapi.testclient import TestClient

from backend.calling import (
    CallManager,
    build_ice_servers_for_user,
    validate_sdp_payload,
)
from backend.database import Database, hash_session_token, utc_now_iso
from backend.main import FcmPushNotifier, create_app


VALID_AUDIO_OFFER_SDP = (
    "v=0\r\n"
    "o=- 123456 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
    "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n"
    "a=rtpmap:111 opus/48000/2\r\n"
)

VALID_AUDIO_ANSWER_SDP = (
    "v=0\r\n"
    "o=- 654321 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
    "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
    "a=rtpmap:111 opus/48000/2\r\n"
)

VALID_SCREEN_SHARE_SDP = (
    VALID_AUDIO_OFFER_SDP
    + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
    + "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n"
    + "a=sendonly\r\n"
    + "a=rtpmap:96 VP8/90000\r\n"
)

VALID_SCREEN_SHARE_RECVONLY_ANSWER_SDP = (
    VALID_AUDIO_ANSWER_SDP
    + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
    + "a=fingerprint:sha-256 11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00\r\n"
    + "a=recvonly\r\n"
    + "a=rtpmap:96 VP8/90000\r\n"
)

VALID_SCREEN_SHARE_INACTIVE_SDP = (
    VALID_AUDIO_OFFER_SDP
    + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
    + "a=fingerprint:sha-256 AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99\r\n"
    + "a=inactive\r\n"
    + "a=rtpmap:96 VP8/90000\r\n"
)

UNENCRYPTED_SDP = (
    "v=0\r\n"
    "o=- 111 2 IN IP4 127.0.0.1\r\n"
    "s=-\r\n"
    "t=0 0\r\n"
    "m=audio 9 RTP/AVP 0\r\n"
)


def _create_user(client: TestClient, name: str, avatar: str = "nebula") -> tuple[dict, str]:
    res = client.post("/api/session", json={"display_name": name, "avatar": avatar})
    assert res.status_code == 200
    body = res.json()
    return body["user"], body["session_token"]


def test_ice_servers_ephemeral_turn_hmac_and_health_capabilities(tmp_path):
    # Pure unit test for coturn HMAC-SHA1 ephemeral credentials
    cfg = build_ice_servers_for_user(
        "user-secret-id-123",
        env={
            "HORIZON_STUN_URLS": "stun:stun.example.test:3478",
            "HORIZON_TURN_URLS": "turn:turn.example.test:3478?transport=udp,turns:turn.example.test:5349?transport=tcp",
            "HORIZON_TURN_SECRET": "super-secret-coturn-key",
            "HORIZON_TURN_TTL_SECONDS": "1800",
        },
        now_epoch=1_700_000_000,
    )
    assert cfg["turn_configured"] is True
    assert cfg["ttl_seconds"] == 1800
    assert len(cfg["ice_servers"]) == 2
    turn_entry = cfg["ice_servers"][1]
    assert "user-secret-id-123" not in turn_entry["username"]
    assert turn_entry["username"].startswith("1700001800:")
    expected_cred = base64.b64encode(
        hmac.new(
            b"super-secret-coturn-key",
            turn_entry["username"].encode("utf-8"),
            hashlib.sha1,
        ).digest()
    ).decode("ascii")
    assert turn_entry["credential"] == expected_cred
    assert "super-secret-coturn-key" not in str(cfg)

    # REST endpoint requires authentication and advertises calling_enabled in /api/health
    db_file = str(tmp_path / "calls_ice.db")
    app = create_app(db_path=db_file)
    with TestClient(app) as client:
        assert client.get("/api/calls/ice-servers").status_code == 401
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["calling_enabled"] is True
        assert "camera=()" in health.headers.get("Permissions-Policy", "")
        assert "display-capture=(self)" in health.headers.get("Permissions-Policy", "")

        _, tok = _create_user(client, "Alice-ICE")
        ice_res = client.get(
            "/api/calls/ice-servers", headers={"Authorization": f"Bearer {tok}"}
        )
        assert ice_res.status_code == 200
        assert len(ice_res.json()["ice_servers"]) >= 1

    # Incoming-call FCM push payload is strictly content-free
    push_payload = FcmPushNotifier.build_incoming_call_payload("fcm-token-abc")
    assert push_payload["message"]["notification"]["body"] == "Incoming voice call"
    assert push_payload["message"]["android"]["notification"]["channel_id"] == "horizonchat_calls"
    assert push_payload["message"]["data"] == {"event": "incoming_call"}


def test_voice_call_lifecycle_screen_share_security_and_disconnect_cleanup(tmp_path):
    db_file = str(tmp_path / "calls_lifecycle.db")
    app = create_app(db_path=db_file)
    db = Database(db_file)

    with TestClient(app) as client:
        alice, alice_tok = _create_user(client, "Alice-Call", "nebula")
        bob, bob_tok = _create_user(client, "Bob-Call", "pulsar")
        charlie, charlie_tok = _create_user(client, "Charlie-Intruder", "cosmos")

        # Add a second device for Bob to verify multi-device ring + anti-takeover
        bob_d2_tok = "bob-second-device-token-abcdef123456"
        with db.connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO user_devices (
                    user_id, device_id, device_name, session_token, registration_id, created_at, last_active_at
                ) VALUES (?, 2, 'Bob Tablet', ?, 2, ?, ?)
                """,
                (bob["id"], hash_session_token(bob_d2_tok), utc_now_iso(), utc_now_iso()),
            )

        a_hdrs = {"Authorization": f"Bearer {alice_tok}"}
        b_hdrs = {"Authorization": f"Bearer {bob_tok}"}

        room = client.post(
            "/api/rooms", json={"name": "Call Room"}, headers=a_hdrs
        ).json()["room"]
        room_id = room["id"]
        client.post(
            "/api/rooms/join",
            json={"invite_code": room["invite_code"]},
            headers=b_hdrs,
        )

        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
        ) as ws_alice, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_bob_d1, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_d2_tok}"]
        ) as ws_bob_d2, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{charlie_tok}"]
        ) as ws_charlie:
            # 1. Outsider Charlie cannot start a call in Alice & Bob's room
            ws_charlie.send_json({"type": "call_invite", "room_id": room_id})
            err_evt = ws_charlie.receive_json()
            assert err_evt["type"] == "error"
            assert "not authorized" in err_evt["message"].lower()

            # 2. Alice invites Bob -> Alice gets call_ringing, BOTH of Bob's devices get call_incoming
            ws_alice.send_json({"type": "call_invite", "room_id": room_id})
            ring_evt = ws_alice.receive_json()
            assert ring_evt["type"] == "call_ringing"
            call_id = ring_evt["call"]["call_id"]
            assert ring_evt["call"]["room_id"] == room_id

            inc_d1 = ws_bob_d1.receive_json()
            inc_d2 = ws_bob_d2.receive_json()
            assert inc_d1["type"] == "call_incoming" and inc_d1["call"]["call_id"] == call_id
            assert inc_d2["type"] == "call_incoming" and inc_d2["call"]["call_id"] == call_id

            # REST /api/calls/active returns pending ringing call for Bob, None for outsider Charlie
            assert (
                client.get("/api/calls/active", headers=b_hdrs).json()["call"]["call_id"]
                == call_id
            )
            assert (
                client.get(
                    "/api/calls/active",
                    headers={"Authorization": f"Bearer {charlie_tok}"},
                ).json()["call"]
                is None
            )

            # 3. Outsider Charlie cannot accept or reject the call (anti-takeover)
            ws_charlie.send_json({"type": "call_accept", "call_id": call_id})
            assert ws_charlie.receive_json()["type"] == "error"
            ws_charlie.send_json({"type": "call_reject", "call_id": call_id})
            assert ws_charlie.receive_json()["type"] == "error"

            # 4. Bob Device 1 accepts -> Alice & Bob D1 receive call_accepted, Bob D2 gets call_answered_elsewhere
            ws_bob_d1.send_json({"type": "call_accept", "call_id": call_id})
            acc_b1 = ws_bob_d1.receive_json()
            acc_a = ws_alice.receive_json()
            elsewhere_b2 = ws_bob_d2.receive_json()
            assert acc_b1["type"] == "call_accepted" and acc_b1["call_id"] == call_id
            assert acc_a["type"] == "call_accepted" and acc_a["call_id"] == call_id
            assert elsewhere_b2["type"] == "call_answered_elsewhere"

            # 5. Unencrypted SDP (missing DTLS-SRTP a=fingerprint) is rejected
            ws_alice.send_json(
                {
                    "type": "call_offer",
                    "call_id": call_id,
                    "sdp": {"type": "offer", "sdp": UNENCRYPTED_SDP},
                }
            )
            unenc_err = ws_alice.receive_json()
            assert unenc_err["type"] == "error"
            assert "dtls-srtp" in unenc_err["message"].lower()

            # 6. Initial voice offer containing m=video is rejected EVEN if client spoofs renegotiate=True/screen_share=True
            ws_alice.send_json(
                {
                    "type": "call_offer",
                    "call_id": call_id,
                    "sdp": {"type": "offer", "sdp": VALID_SCREEN_SHARE_SDP},
                    "screen_share": True,
                    "renegotiate": True,
                }
            )
            vid_err = ws_alice.receive_json()
            assert vid_err["type"] == "error"
            assert "screen sharing" in vid_err["message"].lower()

            # 7. Valid DTLS-SRTP audio-only offer/answer + ICE exchange succeeds strictly between bound devices
            ws_alice.send_json(
                {
                    "type": "call_offer",
                    "call_id": call_id,
                    "sdp": {"type": "offer", "sdp": VALID_AUDIO_OFFER_SDP},
                }
            )
            offer_recv = ws_bob_d1.receive_json()
            assert offer_recv["type"] == "call_offer"
            assert offer_recv["sdp"]["type"] == "offer"

            # Non-bound Bob D2 cannot inject call_answer or call_ice or call_end
            ws_bob_d2.send_json(
                {
                    "type": "call_answer",
                    "call_id": call_id,
                    "sdp": {"type": "answer", "sdp": VALID_AUDIO_ANSWER_SDP},
                }
            )
            assert ws_bob_d2.receive_json()["type"] == "error"

            ws_bob_d1.send_json(
                {
                    "type": "call_answer",
                    "call_id": call_id,
                    "sdp": {"type": "answer", "sdp": VALID_AUDIO_ANSWER_SDP},
                }
            )
            ans_recv = ws_alice.receive_json()
            assert ans_recv["type"] == "call_answer"

            ws_alice.send_json(
                {
                    "type": "call_ice",
                    "call_id": call_id,
                    "candidate": {
                        "candidate": "candidate:1 1 UDP 2122252543 192.0.2.1 54321 typ host",
                        "sdpMid": "0",
                        "sdpMLineIndex": 0,
                    },
                }
            )
            ice_recv = ws_bob_d1.receive_json()
            assert ice_recv["type"] == "call_ice"
            assert ice_recv["candidate"]["sdpMid"] == "0"

            # 8. In-call Screen Sharing start -> renegotiation offer with m=video succeeds -> stop returns to voice-only
            ws_alice.send_json(
                {"type": "call_screen_state", "call_id": call_id, "sharing": True}
            )
            scr_on = ws_bob_d1.receive_json()
            assert scr_on["type"] == "call_screen_state" and scr_on["sharing"] is True

            ws_alice.send_json(
                {
                    "type": "call_offer",
                    "call_id": call_id,
                    "sdp": {"type": "offer", "sdp": VALID_SCREEN_SHARE_SDP},
                    "screen_share": True,
                    "renegotiate": True,
                }
            )
            scr_offer = ws_bob_d1.receive_json()
            assert scr_offer["type"] == "call_offer" and scr_offer["screen_share"] is True

            ws_alice.send_json(
                {"type": "call_screen_state", "call_id": call_id, "sharing": False}
            )
            scr_off = ws_bob_d1.receive_json()
            assert scr_off["type"] == "call_screen_state" and scr_off["sharing"] is False

            # RFC 8829: after screen share stops, active sendonly m=video MUST be rejected;
            # only inactive m=video (or port 0) is permitted!
            ws_alice.send_json(
                {
                    "type": "call_offer",
                    "call_id": call_id,
                    "sdp": {"type": "offer", "sdp": VALID_SCREEN_SHARE_SDP},
                    "screen_share": True,
                    "renegotiate": True,
                }
            )
            post_stop_err = ws_alice.receive_json()
            assert post_stop_err["type"] == "error"
            assert "outbound video" in post_stop_err["message"].lower()

            ws_alice.send_json(
                {
                    "type": "call_offer",
                    "call_id": call_id,
                    "sdp": {"type": "offer", "sdp": VALID_SCREEN_SHARE_INACTIVE_SDP},
                    "screen_share": True,  # Even if spoofed True, server derives False!
                    "renegotiate": True,
                }
            )
            stop_offer = ws_bob_d1.receive_json()
            assert stop_offer["type"] == "call_offer" and stop_offer["screen_share"] is False

            # 9. End call notifies both participants cleanly
            ws_bob_d1.send_json({"type": "call_end", "call_id": call_id, "reason": "hangup"})
            end_a = ws_alice.receive_json()
            end_b = ws_bob_d1.receive_json()
            assert end_a["type"] == "call_ended" and end_a["reason"] == "hangup"
            assert end_b["type"] == "call_ended" and end_b["reason"] == "hangup"

        # 10. Disconnect cleanup: if caller drops socket during active/ringing call, peer gets peer_disconnected
        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_bob_only:
            with client.websocket_connect(
                "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
            ) as ws_alice_drop:
                ws_alice_drop.send_json({"type": "call_invite", "room_id": room_id})
                ring2 = ws_alice_drop.receive_json()
                c2_id = ring2["call"]["call_id"]
                inc2 = ws_bob_only.receive_json()
                assert inc2["type"] == "call_incoming" and inc2["call"]["call_id"] == c2_id
                # Alice closes websocket abruptly without sending call_cancel
            drop_evt = ws_bob_only.receive_json()
            assert drop_evt["type"] == "call_ended"
            assert drop_evt["call_id"] == c2_id
            assert drop_evt["reason"] == "peer_disconnected"


def test_call_reject_and_cancel_flows(tmp_path):
    db_file = str(tmp_path / "calls_reject_cancel.db")
    app = create_app(db_path=db_file)
    with TestClient(app) as client:
        _, alice_tok = _create_user(client, "Alice-RC")
        _, bob_tok = _create_user(client, "Bob-RC")
        room = client.post(
            "/api/rooms",
            json={"name": "RC Room"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        ).json()["room"]
        client.post(
            "/api/rooms/join",
            json={"invite_code": room["invite_code"]},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )

        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
        ) as ws_a, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_b:
            # Reject flow
            ws_a.send_json({"type": "call_invite", "room_id": room["id"]})
            c1 = ws_a.receive_json()["call"]["call_id"]
            assert ws_b.receive_json()["type"] == "call_incoming"
            ws_b.send_json({"type": "call_reject", "call_id": c1, "reason": "declined"})
            assert ws_a.receive_json()["reason"] == "declined"
            assert ws_b.receive_json()["reason"] == "declined"

            # Cancel flow
            ws_a.send_json({"type": "call_invite", "room_id": room["id"]})
            c2 = ws_a.receive_json()["call"]["call_id"]
            assert ws_b.receive_json()["type"] == "call_incoming"
            ws_a.send_json({"type": "call_cancel", "call_id": c2})
            assert ws_a.receive_json()["reason"] == "cancelled"
            assert ws_b.receive_json()["reason"] == "cancelled"


def test_active_call_survives_brief_ws_reconnect_and_cleans_up_after_grace(tmp_path):
    db_file = str(tmp_path / "calls_grace.db")
    app = create_app(db_path=db_file, call_disconnect_grace_seconds=0.25)
    with TestClient(app) as client:
        _, alice_tok = _create_user(client, "Alice-Grace")
        _, bob_tok = _create_user(client, "Bob-Grace")
        room = client.post(
            "/api/rooms",
            json={"name": "Grace Room"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        ).json()["room"]
        client.post(
            "/api/rooms/join",
            json={"invite_code": room["invite_code"]},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )

        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_b:
            # Start and accept call
            with client.websocket_connect(
                "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
            ) as ws_a1:
                ws_a1.send_json({"type": "call_invite", "room_id": room["id"]})
                c_id = ws_a1.receive_json()["call"]["call_id"]
                assert ws_b.receive_json()["type"] == "call_incoming"
                ws_b.send_json({"type": "call_accept", "call_id": c_id})
                assert ws_b.receive_json()["type"] == "call_accepted"
                assert ws_a1.receive_json()["type"] == "call_accepted"
                # Alice drops briefly (simulating Wi-Fi -> 5G switch)

            # Reconnect within grace window: active call is still alive and ICE restart offer succeeds!
            with client.websocket_connect(
                "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
            ) as ws_a2:
                ws_a2.send_json(
                    {
                        "type": "call_offer",
                        "call_id": c_id,
                        "sdp": {"type": "offer", "sdp": VALID_AUDIO_OFFER_SDP},
                        "renegotiate": True,
                    }
                )
                reconn_offer = ws_b.receive_json()
                assert reconn_offer["type"] == "call_offer" and reconn_offer["call_id"] == c_id
                # Now Alice disconnects permanently and does not reconnect within grace period

            ended_evt = ws_b.receive_json()
            assert ended_evt["type"] == "call_ended"
            assert ended_evt["call_id"] == c_id
            assert ended_evt["reason"] == "peer_disconnected"

            # When Alice reconnects AFTER grace expired, server immediately notifies her
            # with the missed call_ended event so she never remains stuck in reconnecting!
            with client.websocket_connect(
                "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
            ) as ws_a3:
                missed = ws_a3.receive_json()
                assert missed["type"] == "call_ended"
                assert missed["call_id"] == c_id
                assert missed["reason"] == "peer_disconnected"


def test_strict_sdp_validator_enforces_media_sections_dtls_and_directions():
    # 1. Multiple m=video sections rejected even when sharing is active
    multi_video = VALID_SCREEN_SHARE_SDP + (
        "m=video 9 UDP/TLS/RTP/SAVPF 97\r\n"
        "a=fingerprint:sha-256 AA:BB\r\n"
        "a=sendonly\r\n"
    )
    res, err = validate_sdp_payload(
        {"type": "offer", "sdp": multi_video},
        expected_type="offer",
        allow_video_mline=True,
        allow_video_send=True,
        allow_video_recv=False,
    )
    assert res is None and err and "multiple video" in err.lower()

    # 2. Unexpected m=application (data channel) section rejected
    with_datachannel = VALID_AUDIO_OFFER_SDP + (
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        "a=fingerprint:sha-256 AA:BB\r\n"
    )
    res, err = validate_sdp_payload(
        {"type": "offer", "sdp": with_datachannel},
        expected_type="offer",
        allow_video_mline=False,
        allow_video_send=False,
        allow_video_recv=False,
    )
    assert res is None and err and "m=application" in err.lower()

    # 3. Video m-line missing per-section a=fingerprint when no session-level fingerprint exists -> rejected
    video_no_fp = VALID_AUDIO_OFFER_SDP + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=sendonly\r\n"
    res, err = validate_sdp_payload(
        {"type": "offer", "sdp": video_no_fp},
        expected_type="offer",
        allow_video_mline=True,
        allow_video_send=True,
        allow_video_recv=False,
    )
    assert res is None and err and "a=fingerprint" in err.lower()

    # 4. Non-sharing receiver answering with a=recvonly succeeds while peer shares,
    #    but attempting a=sendonly / a=sendrecv / omitted direction (default sendrecv) is rejected!
    ok_ans, err = validate_sdp_payload(
        {"type": "answer", "sdp": VALID_SCREEN_SHARE_RECVONLY_ANSWER_SDP},
        expected_type="answer",
        allow_video_mline=True,
        allow_video_send=False,
        allow_video_recv=True,
    )
    assert ok_ans is not None and err is None

    omitted_dir_video = (
        VALID_AUDIO_OFFER_SDP
        + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"
        + "a=fingerprint:sha-256 AA:BB\r\n"
    )
    res, err = validate_sdp_payload(
        {"type": "answer", "sdp": omitted_dir_video},
        expected_type="answer",
        allow_video_mline=True,
        allow_video_send=False,
        allow_video_recv=True,
    )
    assert res is None and err and "outbound video" in err.lower()

    # 5. After both peers stopped sharing, a=recvonly is also rejected; only a=inactive or port 0 allowed
    res, err = validate_sdp_payload(
        {"type": "offer", "sdp": VALID_SCREEN_SHARE_RECVONLY_ANSWER_SDP},
        expected_type="offer",
        allow_video_mline=True,
        allow_video_send=False,
        allow_video_recv=False,
    )
    assert res is None and err and "receive direction" in err.lower()

    port_zero_video = (
        VALID_AUDIO_OFFER_SDP
        + "m=video 0 UDP/TLS/RTP/SAVPF 96\r\n"
        + "a=rtpmap:96 VP8/90000\r\n"
    )
    ok_p0, err = validate_sdp_payload(
        {"type": "offer", "sdp": port_zero_video},
        expected_type="offer",
        allow_video_mline=True,
        allow_video_send=False,
        allow_video_recv=False,
    )
    assert ok_p0 is not None and err is None


def test_call_manager_expected_call_id_guards_against_stale_disconnect_timers():
    cm = CallManager()
    alice = {"id": "u-alice", "display_name": "Alice", "avatar": "nebula"}
    bob = {"id": "u-bob", "display_name": "Bob", "avatar": "pulsar"}

    s1, err = cm.create_invite(
        room_id="r1", caller=alice, caller_device_id=1, callee=bob, created_at_iso="2026-01-01T00:00:00Z"
    )
    assert s1 and err is None
    cm.accept_call(s1.call_id, "u-bob", 1, answered_at_iso="2026-01-01T00:00:01Z")
    cm.end_call(s1.call_id, "u-alice", 1)

    s2, err = cm.create_invite(
        room_id="r1", caller=alice, caller_device_id=1, callee=bob, created_at_iso="2026-01-01T00:00:02Z"
    )
    assert s2 and err is None
    cm.accept_call(s2.call_id, "u-bob", 1, answered_at_iso="2026-01-01T00:00:03Z")

    # Stale timer for s1.call_id MUST NOT terminate s2!
    assert cm.handle_device_disconnect("u-alice", 1, expected_call_id=s1.call_id) is None
    assert cm.get_call(s2.call_id) is not None

    # Matching timer for s2.call_id terminates s2 cleanly
    ended = cm.handle_device_disconnect("u-alice", 1, expected_call_id=s2.call_id)
    assert ended is not None and ended.call_id == s2.call_id


def test_mutual_simultaneous_call_invite_glare_resolves_deterministically(tmp_path):
    db_file = str(tmp_path / "calls_glare.db")
    app = create_app(db_path=db_file)
    db = Database(db_file)

    with TestClient(app) as client:
        alice, alice_tok = _create_user(client, "Alice-Glare")
        bob, bob_tok = _create_user(client, "Bob-Glare")
        charlie, charlie_tok = _create_user(client, "Charlie-Other")

        bob_d2_tok = "bob-glare-second-device-token-123456"
        with db.connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO user_devices (
                    user_id, device_id, device_name, session_token, registration_id, created_at, last_active_at
                ) VALUES (?, 2, 'Bob Laptop', ?, 2, ?, ?)
                """,
                (bob["id"], hash_session_token(bob_d2_tok), utc_now_iso(), utc_now_iso()),
            )

        r_ab = client.post(
            "/api/rooms",
            json={"name": "Alice & Bob"},
            headers={"Authorization": f"Bearer {alice_tok}"},
        ).json()["room"]
        client.post(
            "/api/rooms/join",
            json={"invite_code": r_ab["invite_code"]},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )

        r_bc = client.post(
            "/api/rooms",
            json={"name": "Bob & Charlie"},
            headers={"Authorization": f"Bearer {charlie_tok}"},
        ).json()["room"]
        client.post(
            "/api/rooms/join",
            json={"invite_code": r_bc["invite_code"]},
            headers={"Authorization": f"Bearer {bob_tok}"},
        )

        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
        ) as ws_a, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_b1, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_d2_tok}"]
        ) as ws_b2, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{charlie_tok}"]
        ) as ws_c:
            # Alice invites Bob first
            ws_a.send_json({"type": "call_invite", "room_id": r_ab["id"]})
            ring_a = ws_a.receive_json()
            assert ring_a["type"] == "call_ringing"
            c_id = ring_a["call"]["call_id"]
            assert ws_b1.receive_json()["type"] == "call_incoming"
            assert ws_b2.receive_json()["type"] == "call_incoming"

            # Bob simultaneously invites Alice in the SAME room -> promoted to active!
            ws_b1.send_json({"type": "call_invite", "room_id": r_ab["id"]})
            acc_b1 = ws_b1.receive_json()
            acc_a = ws_a.receive_json()
            elsewhere_b2 = ws_b2.receive_json()
            assert acc_b1["type"] == "call_accepted" and acc_b1["call_id"] == c_id
            assert acc_a["type"] == "call_accepted" and acc_a["call_id"] == c_id
            assert acc_b1["call"]["caller"]["id"] == alice["id"]
            assert acc_b1["call"]["callee"]["id"] == bob["id"]
            assert elsewhere_b2["type"] == "call_answered_elsewhere"

            # Third party Charlie calling Bob in a DIFFERENT room still gets call_busy!
            ws_c.send_json({"type": "call_invite", "room_id": r_bc["id"]})
            busy_c = ws_c.receive_json()
            assert busy_c["type"] == "call_busy" and busy_c["reason"] == "callee_busy"


def test_single_screen_share_atomic_acquisition_ownership_and_cleanup(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    import threading

    # 1. Atomic concurrency check on CallManager.set_screen_share_state
    cm = CallManager()
    alice_u = {"id": "u-alice", "display_name": "Alice", "avatar": "nebula"}
    bob_u = {"id": "u-bob", "display_name": "Bob", "avatar": "pulsar"}
    sess, err = cm.create_invite(
        room_id="r-atomic",
        caller=alice_u,
        caller_device_id=1,
        callee=bob_u,
        created_at_iso="2026-01-01T00:00:00Z",
    )
    assert sess and err is None
    cm.accept_call(sess.call_id, "u-bob", 1, answered_at_iso="2026-01-01T00:00:01Z")

    barrier = threading.Barrier(2)

    def race_claim(uid: str):
        barrier.wait()
        return cm.set_screen_share_state(sess.call_id, uid, 1, True)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(race_claim, "u-alice")
        f2 = pool.submit(race_claim, "u-bob")
        r1 = f1.result()
        r2 = f2.result()

    errs = [r1[1], r2[1]]
    assert errs.count(None) == 1
    assert errs.count("screen_share_busy") == 1
    assert sess.screen_share_owner_id in ("u-alice", "u-bob")

    # 2. Full WebSocket lifecycle: single active share, unauthorized stop rejection,
    #    owner stop + handoff, non-owner call_end cleanup, and owner disconnect cleanup
    db_file = str(tmp_path / "calls_screen_owner.db")
    app = create_app(db_path=db_file, call_disconnect_grace_seconds=0.15)
    with TestClient(app) as client:
        alice, alice_tok = _create_user(client, "Alice-Owner")
        bob, bob_tok = _create_user(client, "Bob-Viewer")
        a_hdrs = {"Authorization": f"Bearer {alice_tok}"}
        b_hdrs = {"Authorization": f"Bearer {bob_tok}"}
        room = client.post("/api/rooms", json={"name": "Owner Room"}, headers=a_hdrs).json()["room"]
        client.post("/api/rooms/join", json={"invite_code": room["invite_code"]}, headers=b_hdrs)

        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
        ) as ws_a, client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_b:
            ws_a.send_json({"type": "call_invite", "room_id": room["id"]})
            c1 = ws_a.receive_json()["call"]["call_id"]
            assert ws_b.receive_json()["type"] == "call_incoming"
            ws_b.send_json({"type": "call_accept", "call_id": c1})
            assert ws_b.receive_json()["type"] == "call_accepted"
            assert ws_a.receive_json()["type"] == "call_accepted"

            # Alice claims the single active screen share
            ws_a.send_json({"type": "call_screen_state", "call_id": c1, "sharing": True})
            ev_b = ws_b.receive_json()
            assert ev_b["type"] == "call_screen_state"
            assert ev_b["sharing"] is True
            assert ev_b["owner_user_id"] == alice["id"]

            # Bob attempts simultaneous second share -> authoritatively rejected; Alice remains owner
            ws_b.send_json({"type": "call_screen_state", "call_id": c1, "sharing": True})
            rej_start = ws_b.receive_json()
            assert rej_start["type"] == "call_screen_state_rejected"
            assert rej_start["action"] == "start"
            assert rej_start["reason"] == "already_active"
            assert rej_start["owner_user_id"] == alice["id"]

            # Bob's unauthorized outbound video SDP is rejected while Alice owns share
            ws_b.send_json(
                {
                    "type": "call_offer",
                    "call_id": c1,
                    "sdp": {"type": "offer", "sdp": VALID_SCREEN_SHARE_SDP},
                    "screen_share": True,
                    "renegotiate": True,
                }
            )
            assert ws_b.receive_json()["type"] == "error"

            # Bob attempts unauthorized stop -> rejected WITHOUT mutating Alice's share
            ws_b.send_json({"type": "call_screen_state", "call_id": c1, "sharing": False})
            rej_stop = ws_b.receive_json()
            assert rej_stop["type"] == "call_screen_state_rejected"
            assert rej_stop["action"] == "stop"
            assert rej_stop["reason"] == "not_owner"
            assert rej_stop["owner_user_id"] == alice["id"]

            active_state = client.get("/api/calls/active", headers=a_hdrs).json()["call"]
            assert active_state["screen_sharing_user_id"] == alice["id"]

            # Owner Alice stops -> Bob notified, ownership released, Bob can now claim share!
            ws_a.send_json({"type": "call_screen_state", "call_id": c1, "sharing": False})
            stop_b = ws_b.receive_json()
            assert stop_b["type"] == "call_screen_state"
            assert stop_b["sharing"] is False
            assert stop_b["owner_user_id"] is None

            ws_b.send_json({"type": "call_screen_state", "call_id": c1, "sharing": True})
            start_a = ws_a.receive_json()
            assert start_a["type"] == "call_screen_state"
            assert start_a["sharing"] is True
            assert start_a["owner_user_id"] == bob["id"]

            # Non-owner Alice CAN still end the entire call -> cleans up share & ends call for both
            ws_a.send_json({"type": "call_end", "call_id": c1, "reason": "hangup"})
            end_a = ws_a.receive_json()
            end_b = ws_b.receive_json()
            assert end_a["type"] == "call_ended" and end_b["type"] == "call_ended"
            assert client.get("/api/calls/active", headers=a_hdrs).json()["call"] is None
            assert client.get("/api/calls/active", headers=b_hdrs).json()["call"] is None

        # 3. Owner disconnect releases share ownership and terminates call after grace
        with client.websocket_connect(
            "/ws/user", subprotocols=["horizonchat", f"bearer.{bob_tok}"]
        ) as ws_b:
            with client.websocket_connect(
                "/ws/user", subprotocols=["horizonchat", f"bearer.{alice_tok}"]
            ) as ws_a:
                ws_a.send_json({"type": "call_invite", "room_id": room["id"]})
                c2 = ws_a.receive_json()["call"]["call_id"]
                assert ws_b.receive_json()["type"] == "call_incoming"
                ws_b.send_json({"type": "call_accept", "call_id": c2})
                assert ws_b.receive_json()["type"] == "call_accepted"
                assert ws_a.receive_json()["type"] == "call_accepted"
                ws_a.send_json({"type": "call_screen_state", "call_id": c2, "sharing": True})
                assert ws_b.receive_json()["type"] == "call_screen_state"
                # Owner Alice disconnects while sharing
            ended_b = ws_b.receive_json()
            assert ended_b["type"] == "call_ended"
            assert ended_b["call_id"] == c2
            assert ended_b["reason"] == "peer_disconnected"
            assert client.get("/api/calls/active", headers=b_hdrs).json()["call"] is None



