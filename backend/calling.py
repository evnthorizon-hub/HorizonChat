"""
HorizonChat 1-to-1 Voice Calling & In-Call Screen Sharing signaling engine.

- Strictly authenticated & room-membership-checked via backend/main.py.
- Ephemeral in-memory call state (zero database schema changes, zero E2EE key access).
- Enforces DTLS-SRTP media encryption (requires a=fingerprint in SDP).
- Enforces voice-only initial offers (rejects m=video unless mid-call screen_share=True).
- Generates ephemeral HMAC-SHA1 TURN REST credentials (coturn use-auth-secret) when configured.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import os
import threading
import time
from typing import Any, Literal
import uuid

CALL_RING_TIMEOUT_SECONDS = 45.0
MAX_SDP_CHARS = 65_536
MAX_ICE_CANDIDATE_CHARS = 2_048
DEFAULT_STUN_URLS = (
    "stun:stun.l.google.com:19302",
    "stun:stun1.l.google.com:19302",
)
DEFAULT_TURN_TTL_SECONDS = 3600


def _split_csv_env(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _read_dotenv_fallback(var_name: str) -> str:
    """Read an environment variable from local project .env if not present in os.environ."""
    env_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"
    )
    if not os.path.isfile(env_path):
        return ""
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                k, v = stripped.split("=", 1)
                if k.strip() == var_name:
                    val = v.strip()
                    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                        val = val[1:-1]
                    return val.strip()
    except OSError:
        return ""
    return ""


def _get_config_var(var_name: str, env: dict[str, str] | None) -> str:
    if env is not None:
        return (env.get(var_name) or "").strip()
    val = (os.environ.get(var_name) or "").strip()
    return val if val else _read_dotenv_fallback(var_name)


def build_ice_servers_for_user(
    user_id: str,
    *,
    env: dict[str, str] | None = None,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """
    Build WebRTC RTCIceServer configuration for an authenticated user.

    Supports:
    - HORIZON_STUN_URLS: comma-separated stun:/stuns: URLs (defaults to public STUN).
    - HORIZON_TURN_URLS: comma-separated turn:/turns: URLs.
    - HORIZON_TURN_SECRET: shared HMAC-SHA1 secret for coturn `use-auth-secret` ephemeral credentials.
    - HORIZON_TURN_TTL_SECONDS: credential lifetime in seconds (clamped 300..86400, default 3600).
    - HORIZON_TURN_USERNAME / HORIZON_TURN_CREDENTIAL: static TURN credentials fallback when no secret is set.
    """
    raw_stun = _split_csv_env(_get_config_var("HORIZON_STUN_URLS", env))
    stun_urls = [
        u for u in (raw_stun or list(DEFAULT_STUN_URLS))
        if u.lower().startswith(("stun:", "stuns:"))
    ]
    if not stun_urls:
        stun_urls = list(DEFAULT_STUN_URLS)

    ice_servers: list[dict[str, Any]] = [{"urls": stun_urls}]

    raw_turn = _split_csv_env(_get_config_var("HORIZON_TURN_URLS", env))
    turn_urls = [u for u in raw_turn if u.lower().startswith(("turn:", "turns:"))]
    turn_secret = _get_config_var("HORIZON_TURN_SECRET", env)
    static_user = _get_config_var("HORIZON_TURN_USERNAME", env)
    static_cred = _get_config_var("HORIZON_TURN_CREDENTIAL", env)

    try:
        raw_ttl = _get_config_var("HORIZON_TURN_TTL_SECONDS", env)
        ttl = int(raw_ttl or str(DEFAULT_TURN_TTL_SECONDS))
    except ValueError:
        ttl = DEFAULT_TURN_TTL_SECONDS
    ttl = max(300, min(ttl, 86_400))

    turn_configured = False
    if turn_urls:
        if turn_secret:
            now_ts = int(now_epoch if now_epoch is not None else time.time())
            expiry = now_ts + ttl
            # Hash user_id so TURN logs never receive raw HorizonChat user IDs.
            anon_tag = hashlib.sha256(user_id.encode("utf-8")).hexdigest()[:16]
            username = f"{expiry}:{anon_tag}"
            digest = hmac.new(
                turn_secret.encode("utf-8"),
                username.encode("utf-8"),
                hashlib.sha1,
            ).digest()
            credential = base64.b64encode(digest).decode("ascii")
            ice_servers.append(
                {
                    "urls": turn_urls,
                    "username": username,
                    "credential": credential,
                    "credentialType": "password",
                }
            )
            turn_configured = True
        elif static_user and static_cred:
            ice_servers.append(
                {
                    "urls": turn_urls,
                    "username": static_user,
                    "credential": static_cred,
                    "credentialType": "password",
                }
            )
            turn_configured = True

    return {
        "ice_servers": ice_servers,
        "turn_configured": turn_configured,
        "ttl_seconds": ttl,
    }


def validate_sdp_payload(
    sdp_obj: Any,
    *,
    expected_type: Literal["offer", "answer"],
    allow_video_mline: bool = False,
    allow_video_send: bool = False,
    allow_video_recv: bool = False,
) -> tuple[dict[str, str] | None, str | None]:
    """
    Validate a WebRTC SDP offer/answer payload.
    Enforces:
    - Size limit (<= 64 KB)
    - Valid SDP session header (`v=0`)
    - Strict media section set: exactly one `m=audio`, at most one `m=video`, and zero unexpected media types (e.g. `m=application`)
    - DTLS-SRTP media encryption (`a=fingerprint:` at session level or inside every active media section)
    - Strict server-authorized video media direction:
      * Rejects `m=video` completely unless `allow_video_mline=True`
      * Allows `a=sendonly` / `a=sendrecv` ONLY when `allow_video_send=True` (sender is actively screen sharing)
      * Allows `a=recvonly` ONLY when `allow_video_recv=True` (peer is actively screen sharing)
      * Permits `a=inactive` (or port 0) for RFC 8829 stop-share renegotiation
    """
    if not isinstance(sdp_obj, dict):
        return None, "SDP payload must be an object."
    sdp_type = sdp_obj.get("type")
    sdp_text = sdp_obj.get("sdp")
    if sdp_type != expected_type:
        return None, f"SDP type must be '{expected_type}'."
    if not isinstance(sdp_text, str) or not sdp_text.strip():
        return None, "SDP content cannot be empty."
    if len(sdp_text) > MAX_SDP_CHARS:
        return None, "SDP payload exceeds maximum allowed size."

    lines = [ln.strip() for ln in sdp_text.replace("\r\n", "\n").split("\n") if ln.strip()]
    session_lines: list[str] = []
    media_sections: list[tuple[str, int, list[str]]] = []

    for ln in lines:
        if ln.startswith("m="):
            parts = ln[2:].split()
            if len(parts) < 3:
                return None, "Malformed SDP media description line."
            media_type = parts[0].lower()
            try:
                port = int(parts[1])
            except ValueError:
                return None, "Invalid SDP media port."
            if port < 0 or port > 65535:
                return None, "Invalid SDP media port."
            media_sections.append((media_type, port, []))
        elif media_sections:
            media_sections[-1][2].append(ln)
        else:
            session_lines.append(ln)

    if not any(ln == "v=0" for ln in session_lines):
        return None, "SDP must contain a valid v=0 session header."

    audio_sections: list[tuple[int, list[str]]] = []
    video_sections: list[tuple[int, list[str]]] = []
    for media_type, port, sec_lines in media_sections:
        if media_type == "audio":
            audio_sections.append((port, sec_lines))
        elif media_type == "video":
            video_sections.append((port, sec_lines))
        else:
            return (
                None,
                f"Unsupported SDP media section 'm={media_type}'; only voice audio and authorized screen sharing are allowed.",
            )

    if len(audio_sections) != 1:
        return None, "SDP must contain exactly one audio media section."
    if len(video_sections) > 1:
        return None, "SDP cannot contain multiple video media sections."

    direction_attrs = {"a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"}
    session_direction: str | None = None
    for ln in session_lines:
        if ln in direction_attrs:
            session_direction = ln[2:]

    session_has_fp = any(ln.startswith("a=fingerprint:") for ln in session_lines)
    any_fingerprint = session_has_fp

    for media_type, port, sec_lines in media_sections:
        sec_has_fp = any(ln.startswith("a=fingerprint:") for ln in sec_lines)
        if sec_has_fp:
            any_fingerprint = True
        if port > 0 and not (session_has_fp or sec_has_fp):
            return (
                None,
                f"SDP {media_type} section must require DTLS-SRTP encryption (missing a=fingerprint).",
            )

    if not any_fingerprint:
        return None, "SDP must require DTLS-SRTP encryption (missing a=fingerprint)."

    if video_sections:
        if not allow_video_mline:
            return None, "Video media is only permitted during active in-call screen sharing."
        v_port, v_lines = video_sections[0]
        if v_port == 0:
            effective_dir = "inactive"
        else:
            sec_direction: str | None = None
            for ln in v_lines:
                if ln in direction_attrs:
                    sec_direction = ln[2:]
            # Per RFC 4566 §6, omitted direction defaults to sendrecv.
            effective_dir = sec_direction or session_direction or "sendrecv"

        if effective_dir in ("sendonly", "sendrecv") and not allow_video_send:
            return (
                None,
                "Outbound video is only permitted while you are actively screen sharing.",
            )
        if effective_dir == "recvonly" and not allow_video_recv:
            return (
                None,
                "Active video receive direction is only permitted while the peer is screen sharing.",
            )

    return {"type": expected_type, "sdp": sdp_text}, None


def validate_ice_candidate_payload(
    cand_obj: Any,
) -> tuple[dict[str, Any] | None, str | None]:
    """Validate an incoming WebRTC ICE candidate payload."""
    if not isinstance(cand_obj, dict):
        return None, "ICE candidate must be an object."
    candidate_str = cand_obj.get("candidate")
    if not isinstance(candidate_str, str) or len(candidate_str) > MAX_ICE_CANDIDATE_CHARS:
        return None, "Invalid ICE candidate string."

    cleaned: dict[str, Any] = {"candidate": candidate_str}
    sdp_mid = cand_obj.get("sdpMid")
    if sdp_mid is not None:
        if not isinstance(sdp_mid, str) or len(sdp_mid) > 64:
            return None, "Invalid ICE sdpMid."
        cleaned["sdpMid"] = sdp_mid

    sdp_mline = cand_obj.get("sdpMLineIndex")
    if sdp_mline is not None:
        if not isinstance(sdp_mline, int) or isinstance(sdp_mline, bool) or not (0 <= sdp_mline <= 16):
            return None, "Invalid ICE sdpMLineIndex."
        cleaned["sdpMLineIndex"] = sdp_mline

    ufrag = cand_obj.get("usernameFragment")
    if ufrag is not None:
        if not isinstance(ufrag, str) or len(ufrag) > 128:
            return None, "Invalid ICE usernameFragment."
        cleaned["usernameFragment"] = ufrag

    return cleaned, None


@dataclass
class CallSession:
    call_id: str
    room_id: str
    caller_id: str
    caller_device_id: int
    caller_name: str
    caller_avatar: str
    callee_id: str
    callee_name: str
    callee_avatar: str
    callee_device_id: int | None = None
    state: Literal["ringing", "active", "ended"] = "ringing"
    screen_share_owner_id: str | None = None
    screen_share_owner_device_id: int | None = None
    screen_share_viewer_paused: bool = False
    has_video_mline: bool = False
    created_at_iso: str = ""
    answered_at_iso: str | None = None
    created_at_mono: float = field(default_factory=time.monotonic)
    answered_at_mono: float | None = None

    @property
    def screen_sharing_user_ids(self) -> set[str]:
        """Compatibility view returning the single active screen-share owner (0 or 1 user)."""
        return {self.screen_share_owner_id} if self.screen_share_owner_id else set()

    def clear_screen_share(self) -> None:
        self.screen_share_owner_id = None
        self.screen_share_owner_device_id = None
        self.screen_share_viewer_paused = False

    def build_call_history_payload(
        self, reason: str, ended_at_iso: str, *, now_mono: float | None = None
    ) -> dict[str, Any]:
        """Build non-media call-history metadata for chat timeline persistence."""
        now_m = time.monotonic() if now_mono is None else now_mono
        if self.answered_at_mono is not None:
            outcome = "completed"
            duration_seconds = max(0, int(round(now_m - self.answered_at_mono)))
        else:
            duration_seconds = 0
            if reason in ("declined", "busy"):
                outcome = "rejected"
            elif reason == "no_answer":
                outcome = "missed"
            elif reason in ("cancelled", "peer_disconnected"):
                outcome = "cancelled"
            else:
                outcome = "missed"
        return {
            "version": 1,
            "call_id": self.call_id,
            "caller_id": self.caller_id,
            "callee_id": self.callee_id,
            "outcome": outcome,
            "reason": reason,
            "duration_seconds": duration_seconds,
            "started_at": self.created_at_iso,
            "answered_at": self.answered_at_iso,
            "ended_at": ended_at_iso,
        }

    def involves_user(self, user_id: str) -> bool:
        return user_id == self.caller_id or user_id == self.callee_id

    def is_bound_endpoint(self, user_id: str, device_id: int) -> bool:
        did = int(device_id)
        if user_id == self.caller_id:
            return did == int(self.caller_device_id)
        if user_id == self.callee_id:
            return self.callee_device_id is not None and did == int(self.callee_device_id)
        return False

    def peer_endpoint_for(self, user_id: str) -> tuple[str, int | None]:
        if user_id == self.caller_id:
            return self.callee_id, self.callee_device_id
        return self.caller_id, self.caller_device_id

    def to_public_dict(self) -> dict[str, Any]:
        owner = self.screen_share_owner_id
        return {
            "call_id": self.call_id,
            "room_id": self.room_id,
            "state": self.state,
            "caller": {
                "id": self.caller_id,
                "display_name": self.caller_name,
                "avatar": self.caller_avatar,
            },
            "callee": {
                "id": self.callee_id,
                "display_name": self.callee_name,
                "avatar": self.callee_avatar,
            },
            "screen_sharing_user_id": owner,
            "screen_sharing_user_ids": [owner] if owner else [],
            "screen_share_viewer_paused": bool(owner and self.screen_share_viewer_paused),
            "created_at": self.created_at_iso,
            "answered_at": self.answered_at_iso,
        }


class CallManager:
    """In-memory ephemeral 1-to-1 call state manager with strict authorization & anti-takeover."""

    def __init__(self, ring_timeout_seconds: float = CALL_RING_TIMEOUT_SECONDS) -> None:
        self._lock = threading.RLock()
        self._ring_timeout = float(ring_timeout_seconds)
        self._calls: dict[str, CallSession] = {}
        self._user_active_call: dict[str, str] = {}
        self._recent_ended_for_device: dict[
            tuple[str, int], list[tuple[float, dict[str, Any]]]
        ] = {}

    def record_ended_for_device(
        self,
        user_id: str,
        device_id: int,
        payload: dict[str, Any],
        *,
        ttl_seconds: float = 120.0,
    ) -> None:
        """Queue a call_ended notification for an offline bound device until it reconnects."""
        now = time.monotonic()
        self._prune_recent_ended(now)
        key = (user_id, int(device_id))
        bucket = self._recent_ended_for_device.setdefault(key, [])
        call_id = payload.get("call_id")
        if not any(entry[1].get("call_id") == call_id for entry in bucket):
            bucket.append((now + ttl_seconds, dict(payload)))
        if len(bucket) > 8:
            del bucket[:-8]

    def consume_ended_for_device(
        self, user_id: str, device_id: int
    ) -> list[dict[str, Any]]:
        """Pop and return any pending call_ended payloads for a reconnecting device."""
        now = time.monotonic()
        self._prune_recent_ended(now)
        entries = self._recent_ended_for_device.pop((user_id, int(device_id)), [])
        return [payload for expires_at, payload in entries if expires_at > now]

    def _prune_recent_ended(self, now: float) -> None:
        for key in list(self._recent_ended_for_device.keys()):
            alive = [item for item in self._recent_ended_for_device[key] if item[0] > now]
            if alive:
                self._recent_ended_for_device[key] = alive
            else:
                self._recent_ended_for_device.pop(key, None)

    def prune_expired_ringing(self, now_mono: float | None = None) -> list[CallSession]:
        """Remove ringing calls that exceeded the ring timeout and return them for notification."""
        now = time.monotonic() if now_mono is None else now_mono
        expired: list[CallSession] = []
        for call_id, session in list(self._calls.items()):
            if session.state == "ringing" and (now - session.created_at_mono) >= self._ring_timeout:
                session.state = "ended"
                self._remove_session_indexes(session)
                expired.append(session)
        return expired

    def _remove_session_indexes(self, session: CallSession) -> None:
        self._calls.pop(session.call_id, None)
        if self._user_active_call.get(session.caller_id) == session.call_id:
            self._user_active_call.pop(session.caller_id, None)
        if self._user_active_call.get(session.callee_id) == session.call_id:
            self._user_active_call.pop(session.callee_id, None)

    def get_call(self, call_id: str) -> CallSession | None:
        self.prune_expired_ringing()
        return self._calls.get(call_id)

    def get_active_call_for_user(self, user_id: str) -> CallSession | None:
        self.prune_expired_ringing()
        call_id = self._user_active_call.get(user_id)
        if not call_id:
            return None
        return self._calls.get(call_id)

    def create_invite(
        self,
        *,
        room_id: str,
        caller: dict[str, Any],
        caller_device_id: int,
        callee: dict[str, Any],
        created_at_iso: str,
    ) -> tuple[CallSession | None, str | None]:
        self.prune_expired_ringing()
        caller_id = str(caller["id"])
        callee_id = str(callee["id"])
        if caller_id == callee_id:
            return None, "invalid_peer"

        # Deterministic mutual-invite glare resolution:
        # If the peer already has a ringing invite to us in the SAME room, auto-accept/promote
        # that session rather than rejecting both callers with call_busy.
        existing_id = self._user_active_call.get(caller_id)
        if existing_id:
            existing = self._calls.get(existing_id)
            if (
                existing
                and existing.state == "ringing"
                and existing.room_id == room_id
                and existing.callee_id == caller_id
                and existing.caller_id == callee_id
            ):
                existing.callee_device_id = int(caller_device_id)
                existing.state = "active"
                existing.answered_at_iso = created_at_iso
                existing.answered_at_mono = time.monotonic()
                return existing, "glare_accepted"
            return None, "caller_busy"

        if callee_id in self._user_active_call:
            return None, "callee_busy"

        call_id = uuid.uuid4().hex
        session = CallSession(
            call_id=call_id,
            room_id=room_id,
            caller_id=caller_id,
            caller_device_id=int(caller_device_id),
            caller_name=str(caller.get("display_name") or "Peer"),
            caller_avatar=str(caller.get("avatar") or "nebula"),
            callee_id=callee_id,
            callee_name=str(callee.get("display_name") or "Peer"),
            callee_avatar=str(callee.get("avatar") or "pulsar"),
            state="ringing",
            created_at_iso=created_at_iso,
        )
        self._calls[call_id] = session
        self._user_active_call[caller_id] = call_id
        self._user_active_call[callee_id] = call_id
        return session, None

    def accept_call(
        self,
        call_id: str,
        user_id: str,
        device_id: int,
        *,
        answered_at_iso: str,
    ) -> tuple[CallSession | None, str | None]:
        self.prune_expired_ringing()
        session = self._calls.get(call_id)
        if not session:
            return None, "not_found"
        if session.callee_id != user_id:
            return None, "forbidden"
        if session.state != "ringing":
            return None, "invalid_state"

        session.callee_device_id = int(device_id)
        session.state = "active"
        session.answered_at_iso = answered_at_iso
        session.answered_at_mono = time.monotonic()
        return session, None

    def reject_call(
        self, call_id: str, user_id: str
    ) -> tuple[CallSession | None, str | None]:
        self.prune_expired_ringing()
        session = self._calls.get(call_id)
        if not session:
            return None, "not_found"
        if session.callee_id != user_id:
            return None, "forbidden"
        if session.state != "ringing":
            return None, "invalid_state"
        session.state = "ended"
        self._remove_session_indexes(session)
        return session, None

    def cancel_call(
        self, call_id: str, user_id: str, device_id: int
    ) -> tuple[CallSession | None, str | None]:
        self.prune_expired_ringing()
        session = self._calls.get(call_id)
        if not session:
            return None, "not_found"
        if session.caller_id != user_id or int(device_id) != int(session.caller_device_id):
            return None, "forbidden"
        if session.state != "ringing":
            return None, "invalid_state"
        session.state = "ended"
        self._remove_session_indexes(session)
        return session, None

    def authorize_media_signal(
        self, call_id: str, user_id: str, device_id: int
    ) -> tuple[CallSession | None, str | None]:
        self.prune_expired_ringing()
        session = self._calls.get(call_id)
        if not session:
            return None, "not_found"
        if session.state != "active":
            return None, "invalid_state"
        if not session.is_bound_endpoint(user_id, device_id):
            return None, "forbidden"
        return session, None

    def set_screen_share_state(
        self, call_id: str, user_id: str, device_id: int, sharing: bool
    ) -> tuple[CallSession | None, str | None]:
        """
        Atomically acquire or release the single active screen-share slot for a call.

        Invariants:
        - At most ONE participant may own the screen share at any time.
        - Simultaneous start requests are serialized under self._lock; the second
          participant is rejected with 'screen_share_busy' without mutating ownership.
        - Only the current screen_share_owner_id (on their bound device) may stop it;
          stop requests from the non-owner are rejected with 'not_screen_share_owner'
          without altering the active share state.
        """
        with self._lock:
            session, err = self.authorize_media_signal(call_id, user_id, device_id)
            if err or not session:
                return None, err
            did = int(device_id)
            if sharing:
                if (
                    session.screen_share_owner_id is not None
                    and session.screen_share_owner_id != user_id
                ):
                    return session, "screen_share_busy"
                session.screen_share_owner_id = user_id
                session.screen_share_owner_device_id = did
                session.screen_share_viewer_paused = False
                session.has_video_mline = True
                return session, None

            # Stop request: strictly enforce ownership
            if session.screen_share_owner_id is None:
                return session, "no_active_screen_share"
            if (
                session.screen_share_owner_id != user_id
                or (
                    session.screen_share_owner_device_id is not None
                    and session.screen_share_owner_device_id != did
                )
            ):
                return session, "not_screen_share_owner"
            session.clear_screen_share()
            return session, None

    def set_screen_share_viewer_paused(
        self, call_id: str, user_id: str, device_id: int, paused: bool
    ) -> tuple[CallSession | None, str | None]:
        """
        Update the viewer's own local screen-share pause/resume state without altering
        screen-share ownership. Only the non-owner participant may toggle viewing pause.
        """
        with self._lock:
            session, err = self.authorize_media_signal(call_id, user_id, device_id)
            if err or not session:
                return None, err
            if session.screen_share_owner_id is None:
                return session, "no_active_screen_share"
            if session.screen_share_owner_id == user_id:
                return session, "owner_cannot_pause_viewer"
            session.screen_share_viewer_paused = bool(paused)
            return session, None

    def end_call(
        self, call_id: str, user_id: str, device_id: int
    ) -> tuple[CallSession | None, str | None]:
        with self._lock:
            self.prune_expired_ringing()
            session = self._calls.get(call_id)
            if not session:
                return None, "not_found"
            if not session.involves_user(user_id):
                return None, "forbidden"
            if session.state == "active" and not session.is_bound_endpoint(user_id, device_id):
                return None, "forbidden"
            if session.state == "ringing" and user_id == session.caller_id and int(device_id) != int(session.caller_device_id):
                return None, "forbidden"
            session.state = "ended"
            session.clear_screen_share()
            self._remove_session_indexes(session)
            return session, None

    def handle_device_disconnect(
        self,
        user_id: str,
        device_id: int,
        *,
        expected_call_id: str | None = None,
    ) -> CallSession | None:
        """
        Clean up a call if the disconnected (user_id, device_id) is a bound participant
        (caller during ringing/active, or bound callee during active).
        When expected_call_id is provided, refuses to terminate a newer call.
        """
        with self._lock:
            self.prune_expired_ringing()
            call_id = self._user_active_call.get(user_id)
            if not call_id:
                return None
            if expected_call_id is not None and call_id != expected_call_id:
                return None
            session = self._calls.get(call_id)
            if not session:
                self._user_active_call.pop(user_id, None)
                return None

            did = int(device_id)
            should_end = False
            if session.state == "ringing" and session.caller_id == user_id and session.caller_device_id == did:
                should_end = True
            elif session.state == "active" and session.is_bound_endpoint(user_id, did):
                should_end = True

            if not should_end:
                return None

            session.state = "ended"
            session.clear_screen_share()
            self._remove_session_indexes(session)
            return session
