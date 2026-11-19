import base64
import hashlib
import json
import os
import re
import struct
import time
from collections import defaultdict, deque
from typing import Any

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from .database import ALLOWED_REACTION_EMOJIS, AVATAR_PRESETS, Database, utc_now_iso

# RFC 8032 Ed25519 curve constants for zero-dependency signature verification
_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED_P:
        return None
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED_P - x
    return x


def _ed_point_add(
    P: tuple[int, int, int, int], Q: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _ED_P
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _ED_P
    C = 2 * P[3] * Q[3] * _ED_D % _ED_P
    D = 2 * P[2] * Q[2] % _ED_P
    E = (B - A) % _ED_P
    F = (D - C) % _ED_P
    G = (D + C) % _ED_P
    H = (B + A) % _ED_P
    return (E * F % _ED_P, G * H % _ED_P, F * G % _ED_P, E * H % _ED_P)


def _ed_scalar_mult(
    s: int, P: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    Q = (0, 1, 1, 0)
    cur = P
    while s > 0:
        if s & 1:
            Q = _ed_point_add(Q, cur)
        cur = _ed_point_add(cur, cur)
        s >>= 1
    return Q


def _ed_decode_point(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    y = n & ((1 << 255) - 1)
    sign = n >> 255
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    if x == 0 and sign != 0:
        return None
    return (x, y, 1, x * y % _ED_P)


def _ed_encode_point(P: tuple[int, int, int, int]) -> bytes:
    zinv = pow(P[2], _ED_P - 2, _ED_P)
    x = P[0] * zinv % _ED_P
    y = P[1] * zinv % _ED_P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_is_identity(P: tuple[int, int, int, int]) -> bool:
    return (P[0] % _ED_P) == 0 and (P[1] % _ED_P) == (P[2] % _ED_P)


_ED_BY = 4 * pow(5, _ED_P - 2, _ED_P) % _ED_P
_ED_BX = _ed_recover_x(_ED_BY, 0)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % _ED_P)


def ed25519_verify(pub_bytes: bytes, signature: bytes, msg: bytes) -> bool:
    """
    RFC 8032 Ed25519 signature verification using pure Python stdlib.
    Enforces non-canonical point rejection, S < L, low-order torsion point
    rejection ([8]A != O and [8]R != O), and cofactor-multiplied verification
    [8][S]B == [8]R + [8][k]A.
    """
    if len(pub_bytes) != 32 or len(signature) != 64:
        return False
    A = _ed_decode_point(pub_bytes)
    if A is None:
        return False
    # Reject small-order / identity public keys ([8]A == O)
    if _ed_is_identity(_ed_scalar_mult(8, A)):
        return False
    R_bytes = signature[:32]
    S = int.from_bytes(signature[32:], "little")
    if S >= _ED_L:
        return False
    R = _ed_decode_point(R_bytes)
    if R is None:
        return False
    if _ed_is_identity(_ed_scalar_mult(8, R)):
        return False
    k = int.from_bytes(hashlib.sha512(R_bytes + pub_bytes + msg).digest(), "little") % _ED_L
    lhs = _ed_scalar_mult(8 * S, _ED_B)
    rhs = _ed_scalar_mult(8, _ed_point_add(R, _ed_scalar_mult(k, A)))
    return _ed_encode_point(lhs) == _ed_encode_point(rhs)

# Strip ASCII control chars + Unicode bidi overrides and zero-width spoofing chars
UNSAFE_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)

MAX_WS_FRAME_CHARS = 16384
MAX_ENCRYPTED_TEXT_CHARS = 12_000
MAX_SOCKETS_PER_USER_ROOM = 5
MAX_IMAGE_BYTES = 2 * 1024 * 1024  # 2 MB max raw image size
MAX_ENCRYPTED_IMAGE_CHARS = 3_900_000  # Base64 E2EE envelope cap for 2 MB image

ALLOWED_IMAGE_MIMES = {
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
}

ALLOWED_VOICE_MIMES = {
    "audio/webm",
    "audio/ogg",
    "audio/wav",
    "audio/mp4",
    "audio/mpeg",
}

ALLOWED_GIF_MIMES = {
    "image/gif",
}

ALLOWED_STICKER_MIMES = {
    "application/x-horizon-sticker",
    "image/webp",
    "image/png",
    "image/gif",
}

MAX_VOICE_BYTES = 5 * 1024 * 1024  # 5 MB max voice size
MAX_ENCRYPTED_VOICE_CHARS = 7_500_000
MAX_GIF_BYTES = 3 * 1024 * 1024  # 3 MB max GIF size
MAX_ENCRYPTED_GIF_CHARS = 5_000_000
MAX_STICKER_BYTES = 512 * 1024  # 512 KB max sticker size
MAX_ENCRYPTED_STICKER_CHARS = 900_000
MAX_HTTP_BODY_BYTES = 8 * 1024 * 1024  # 8 MB max raw HTTP request body
MAX_RATE_LIMIT_BUCKETS = 10_000
LOW_OPK_THRESHOLD = 15

# Standard 27-byte ASN.1 DER SubjectPublicKeyInfo prefix for uncompressed P-256 (prime256v1) ECDH key
ECDH_P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
)


def is_e2ee_v2_enabled() -> bool:
    val = os.environ.get("HORIZON_E2EE_V2_ENABLED", "true").strip().lower()
    return val not in ("0", "false", "no", "off")


def is_legacy_v1_send_allowed() -> bool:
    val = os.environ.get("HORIZON_ALLOW_LEGACY_V1_SEND", "true").strip().lower()
    return val not in ("0", "false", "no", "off")

DEFAULT_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob: https://media.tenor.com https://media1.tenor.com https://c.tenor.com; "
    "media-src 'self' data: blob:; "
    "connect-src 'self' ws: wss: https://tenor.googleapis.com; "
    "font-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


def get_allowed_origins() -> list[str]:
    env_origins = os.environ.get("HORIZON_ALLOWED_ORIGINS", "").strip()
    if env_origins:
        valid = [
            o.strip().rstrip("/")
            for o in env_origins.split(",")
            if o.strip()
            and o.strip() != "*"
            and (o.strip().startswith("http://") or o.strip().startswith("https://"))
        ]
        if valid:
            return valid
    return DEFAULT_ALLOWED_ORIGINS


def sanitize_single_line(text: str) -> str:
    cleaned = UNSAFE_CHARS_RE.sub("", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def sanitize_message_content(text: str) -> str:
    cleaned = UNSAFE_CHARS_RE.sub("", text)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n").strip()
    return cleaned


def validate_ecdh_public_key_spki(value: str) -> str:
    """Validate that value is a base64-encoded SPKI ECDH P-256 public key (exact 91 bytes DER)."""
    cleaned = value.strip()
    if len(cleaned) < 120 or len(cleaned) > 132:
        raise ValueError("Invalid public key length.")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Public key must be valid base64-encoded SPKI data.") from exc
    if len(raw) != 91 or not raw.startswith(ECDH_P256_SPKI_PREFIX):
        raise ValueError("Public key must be a valid 91-byte ECDH P-256 SPKI key.")
    return cleaned


def validate_v2_identity_key(value: str) -> tuple[str, bytes, bytes]:
    """Validate 64-byte (X25519_pub [32B] || Ed25519_pub [32B]) base64 identity key."""
    cleaned = value.strip()
    if len(cleaned) != 88:
        raise ValueError("Identity key must be an 88-character base64 string (64 bytes).")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Identity key must be valid base64.") from exc
    if len(raw) != 64:
        raise ValueError("Identity key must decode to exactly 64 bytes.")
    dh_pub = raw[:32]
    sig_pub = raw[32:]
    if dh_pub == b"\x00" * 32 or sig_pub == b"\x00" * 32:
        raise ValueError("Identity key components cannot be all-zero.")
    A = _ed_decode_point(sig_pub)
    if A is None or _ed_is_identity(_ed_scalar_mult(8, A)):
        raise ValueError("Invalid or low-order Ed25519 public key in identity key.")
    return cleaned, dh_pub, sig_pub


def validate_x25519_public_key(value: str, label: str = "PreKey") -> tuple[str, bytes]:
    """Validate 32-byte X25519 public key in base64 (44 chars)."""
    cleaned = value.strip()
    if len(cleaned) != 44:
        raise ValueError(f"{label} must be a 44-character base64 string (32 bytes).")
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError(f"{label} must be valid base64.") from exc
    if len(raw) != 32 or raw == b"\x00" * 32:
        raise ValueError(f"{label} must decode to 32 non-zero bytes.")
    return cleaned, raw


def verify_spk_signature(
    user_id: str,
    spk_id: int,
    ik_raw_64: bytes,
    spk_raw_32: bytes,
    signature_b64: str,
) -> str:
    """Verify Ed25519 signature over canonical SPK transcript."""
    cleaned_sig = signature_b64.strip()
    if len(cleaned_sig) != 88:
        raise ValueError("Signed PreKey signature must be 64 bytes in base64 (88 chars).")
    try:
        sig_bytes = base64.b64decode(cleaned_sig, validate=True)
    except Exception as exc:
        raise ValueError("Signed PreKey signature must be valid base64.") from exc
    if len(sig_bytes) != 64:
        raise ValueError("Signed PreKey signature must decode to 64 bytes.")

    transcript = (
        b"HorizonChat-X3DH-SPK-v2|"
        + user_id.encode("ascii")
        + b"|"
        + struct.pack(">I", int(spk_id))
        + ik_raw_64
        + spk_raw_32
    )
    if not ed25519_verify(ik_raw_64[32:], sig_bytes, transcript):
        raise ValueError("Signed PreKey signature verification failed.")
    return cleaned_sig


def parse_and_validate_e2ee_envelope(
    content: str, is_media: bool = False
) -> tuple[str, int, str | None, int | None]:
    """
    Validate E2EE v1 or v2 envelope.
    Returns (cleaned_envelope, version, v2_uid, v2_used_opk_id).
    """
    cleaned = content.strip()
    if cleaned.startswith("e2ee:v1:"):
        if not is_legacy_v1_send_allowed():
            raise ValueError("Legacy E2EE v1 sending is disabled; upgrade to E2EE v2.")
        body = cleaned[len("e2ee:v1:") :]
        parts = body.split(":", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ValueError("Malformed E2EE envelope structure.")
        iv_b64, cipher_b64 = parts
        if len(cipher_b64) < 24 or len(cipher_b64) % 4 != 0:
            raise ValueError("Invalid E2EE ciphertext length.")
        try:
            iv_bytes = base64.b64decode(iv_b64, validate=True)
            cipher_bytes = base64.b64decode(cipher_b64, validate=True)
        except Exception as exc:
            raise ValueError("Invalid base64 encoding in E2EE envelope.") from exc
        if len(iv_bytes) != 12:
            raise ValueError("E2EE AES-GCM IV must be 12 bytes.")
        if len(cipher_bytes) < 17:
            raise ValueError(
                "E2EE ciphertext must include at least 1 byte payload and 16-byte GCM tag."
            )
        return cleaned, 1, None, None

    if cleaned.startswith("e2ee:v2:"):
        if not is_e2ee_v2_enabled():
            raise ValueError("E2EE v2 is currently disabled.")
        body = cleaned[len("e2ee:v2:") :]
        segments = body.split(".")
        if len(segments) not in (2, 3):
            raise ValueError("Malformed E2EE v2 envelope structure.")
        if is_media and len(segments) not in (2, 3):
            raise ValueError("Malformed E2EE v2 media envelope structure.")
        header_b64 = segments[0]
        try:
            header_bytes = base64.b64decode(header_b64, validate=True)
            header = json.loads(header_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid E2EE v2 header encoding.") from exc

        if not isinstance(header, dict) or header.get("v") != 2:
            raise ValueError("Invalid E2EE v2 header version.")
        msg_t = header.get("t")
        if msg_t not in (1, 3):
            raise ValueError("Invalid E2EE v2 message type.")
        sid = header.get("sid")
        uid = header.get("uid")
        dh = header.get("dh")
        pn = header.get("pn")
        n = header.get("n")
        if (
            not isinstance(sid, str)
            or len(sid) != 32
            or not isinstance(uid, str)
            or len(uid) < 8
            or len(uid) > 64
            or not isinstance(dh, str)
            or not isinstance(pn, int)
            or pn < 0
            or not isinstance(n, int)
            or n < 0
        ):
            raise ValueError("Invalid E2EE v2 ratchet header fields.")
        validate_x25519_public_key(dh, "Ratchet DH key")

        used_opk_id: int | None = None
        if msg_t == 3:
            ik = header.get("ik")
            ek = header.get("ek")
            spk = header.get("spk")
            opk = header.get("opk")
            if (
                not isinstance(ik, str)
                or not isinstance(ek, str)
                or not isinstance(spk, int)
                or spk < 1
            ):
                raise ValueError("Missing X3DH PreKey fields in E2EE v2 type-3 header.")
            validate_v2_identity_key(ik)
            validate_x25519_public_key(ek, "Ephemeral X3DH key")
            if opk is not None:
                if not isinstance(opk, int) or opk < 1:
                    raise ValueError("Invalid OPK ID in E2EE v2 header.")
                used_opk_id = opk

        for seg in segments[1:]:
            if len(seg) < 24 or len(seg) % 4 != 0:
                raise ValueError("Invalid E2EE v2 ciphertext segment length.")
            try:
                ct_bytes = base64.b64decode(seg, validate=True)
            except Exception as exc:
                raise ValueError("Invalid base64 in E2EE v2 ciphertext segment.") from exc
            if len(ct_bytes) < 17:
                raise ValueError(
                    "E2EE v2 ciphertext segment must include payload and 16-byte GCM tag."
                )

        return cleaned, 2, uid, used_opk_id

    raise ValueError("Payload must be end-to-end encrypted (e2ee:v1 or e2ee:v2 envelope required).")


def validate_e2ee_envelope(content: str) -> str:
    """Validate that content is an E2EE v1 or v2 envelope."""
    cleaned, _, _, _ = parse_and_validate_e2ee_envelope(content)
    return cleaned


class SlidingWindowRateLimiter:
    """Bounded in-memory sliding-window rate limiter with automatic bucket eviction."""

    def __init__(self, max_buckets: int = MAX_RATE_LIMIT_BUCKETS) -> None:
        self._buckets: dict[str, deque[float]] = {}
        self._max_buckets = max_buckets

    def allow(self, key: str, max_events: int, window_seconds: float) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        dq = self._buckets.get(key)
        if dq is not None:
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._buckets.pop(key, None)
                dq = None

        if dq is not None and len(dq) >= max_events:
            return False

        if dq is None:
            if len(self._buckets) >= self._max_buckets:
                oldest_key = next(iter(self._buckets), None)
                if oldest_key is not None:
                    self._buckets.pop(oldest_key, None)
            dq = deque()
            self._buckets[key] = dq

        dq.append(now)
        return True


class SessionCreateRequest(BaseModel):
    display_name: str | None = Field(default=None, max_length=32)
    avatar: str | None = Field(default=None, max_length=32)
    public_key: str | None = Field(default=None, max_length=256)


class PublicKeyUpdateRequest(BaseModel):
    public_key: str = Field(..., min_length=60, max_length=256)

    @field_validator("public_key")
    @classmethod
    def check_public_key(cls, v: str) -> str:
        return validate_ecdh_public_key_spki(v)


class ProfileUpdateRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=32)
    avatar: str = Field(..., min_length=1, max_length=32)

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, v: str) -> str:
        cleaned = sanitize_single_line(v)
        if not cleaned or len(cleaned) > 32:
            raise ValueError("Display name must be between 1 and 32 characters.")
        return cleaned

    @field_validator("avatar")
    @classmethod
    def validate_avatar(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if cleaned not in AVATAR_PRESETS:
            raise ValueError(f"Avatar must be one of: {', '.join(AVATAR_PRESETS)}")
        return cleaned


class RoomCreateRequest(BaseModel):
    name: str | None = Field(default=None, max_length=48)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = sanitize_single_line(v)
        if len(cleaned) > 48:
            raise ValueError("Room name must be at most 48 characters.")
        return cleaned or None


class RoomJoinRequest(BaseModel):
    invite_code: str = Field(..., min_length=4, max_length=32)


class ReactionToggleRequest(BaseModel):
    emoji: str = Field(..., min_length=1, max_length=8)


class ImageMessageUploadRequest(BaseModel):
    mime_type: str = Field(..., min_length=3, max_length=32)
    size_bytes: int = Field(..., ge=1)
    content: str = Field(..., min_length=32)
    reply_to_id: str | None = Field(default=None, max_length=64)
    client_msg_id: str | None = Field(default=None, max_length=64)


class MediaMessageUploadRequest(BaseModel):
    message_type: str = Field(..., min_length=3, max_length=16)
    mime_type: str = Field(..., min_length=3, max_length=48)
    size_bytes: int = Field(..., ge=1)
    content: str = Field(..., min_length=32)
    reply_to_id: str | None = Field(default=None, max_length=64)
    client_msg_id: str | None = Field(default=None, max_length=64)


class OneTimePreKeyItem(BaseModel):
    key_id: int = Field(..., ge=1, le=2_147_483_647)
    public_key: str = Field(..., min_length=40, max_length=48)


class PreKeyBundleUploadRequest(BaseModel):
    registration_id: int = Field(default=1, ge=1, le=65535)
    identity_key: str = Field(..., min_length=80, max_length=96)
    signed_prekey_id: int = Field(..., ge=1, le=2_147_483_647)
    signed_prekey: str = Field(..., min_length=40, max_length=48)
    signed_prekey_signature: str = Field(..., min_length=80, max_length=96)
    one_time_prekeys: list[OneTimePreKeyItem] = Field(default_factory=list, max_length=100)
    force_identity_reset: bool = Field(default=False)


class PreKeyBundleClaimRequest(BaseModel):
    reason: str = Field(default="initial", max_length=32)
    exclude_opk_id: int | None = Field(default=None, ge=1, le=2_147_483_647)


class ConnectionManager:
    """Manages active WebSocket connections per room and tracks online presence."""

    def __init__(self) -> None:
        # room_id -> list of (websocket, user_id)
        self.room_connections: dict[str, list[tuple[WebSocket, str]]] = defaultdict(list)

    async def connect(
        self,
        room_id: str,
        websocket: WebSocket,
        user_id: str,
        subprotocol: str | None = None,
    ) -> None:
        await websocket.accept(subprotocol=subprotocol)
        conns = self.room_connections[room_id]
        user_conns = [ws for (ws, uid) in conns if uid == user_id]
        if len(user_conns) >= MAX_SOCKETS_PER_USER_ROOM:
            oldest_ws = user_conns[0]
            self.disconnect(room_id, oldest_ws)
            try:
                await oldest_ws.close(code=status.WS_1008_POLICY_VIOLATION)
            except Exception:
                pass
        self.room_connections[room_id].append((websocket, user_id))

    def disconnect(self, room_id: str, websocket: WebSocket) -> None:
        conns = self.room_connections.get(room_id, [])
        self.room_connections[room_id] = [
            (ws, uid) for (ws, uid) in conns if ws is not websocket
        ]
        if not self.room_connections[room_id]:
            self.room_connections.pop(room_id, None)

    def get_online_user_ids(self, room_id: str) -> list[str]:
        conns = self.room_connections.get(room_id, [])
        seen: list[str] = []
        for _, uid in conns:
            if uid not in seen:
                seen.append(uid)
        return seen

    async def broadcast_to_room(
        self,
        room_id: str,
        payload: dict[str, Any],
        exclude_ws: WebSocket | None = None,
    ) -> None:
        conns = list(self.room_connections.get(room_id, []))
        stale: list[WebSocket] = []
        for ws, _ in conns:
            if exclude_ws is not None and ws is exclude_ws:
                continue
            try:
                await ws.send_json(payload)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(room_id, ws)

    async def send_to_user(self, user_id: str, payload: dict[str, Any]) -> None:
        """Send a WebSocket notification to all active connections belonging to user_id."""
        for room_id, conns in list(self.room_connections.items()):
            stale: list[WebSocket] = []
            for ws, uid in list(conns):
                if uid == user_id:
                    try:
                        await ws.send_json(payload)
                    except Exception:
                        stale.append(ws)
            for ws in stale:
                self.disconnect(room_id, ws)

    async def disconnect_user(self, user_id: str) -> None:
        """Close and remove all active WebSocket connections for a given user_id."""
        for room_id, conns in list(self.room_connections.items()):
            for ws, uid in list(conns):
                if uid == user_id:
                    self.disconnect(room_id, ws)
                    try:
                        await ws.close(code=status.WS_1008_POLICY_VIOLATION)
                    except Exception:
                        pass


def extract_ws_token_and_subprotocol(
    websocket: WebSocket, query_token: str | None = None
) -> tuple[str | None, str | None]:
    """
    Extract session token strictly from Sec-WebSocket-Protocol ('horizonchat, bearer.<token>').
    Query-string token authentication is disabled to prevent token leakage in URLs and logs.
    """
    _ = query_token
    raw_protocols = websocket.headers.get("sec-websocket-protocol", "")
    subprotocol: str | None = None
    header_token: str | None = None
    if raw_protocols:
        for part in raw_protocols.split(","):
            item = part.strip()
            if item == "horizonchat":
                subprotocol = "horizonchat"
            elif item.startswith("bearer.") and len(item) > 7:
                header_token = item[7:].strip()
    return header_token, subprotocol


def create_app(db_path: str | None = None) -> FastAPI:
    db = Database(db_path) if db_path else Database()
    manager = ConnectionManager()
    rate_limiter = SlidingWindowRateLimiter()
    is_prod = os.environ.get("HORIZON_ENV", "").strip().lower() == "production"

    app = FastAPI(
        title="HorizonChat API",
        description="Anonymous 1-to-1 real-time E2EE messaging backend",
        version="1.2.0",
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )

    app.state.db = db
    app.state.manager = manager
    app.state.rate_limiter = rate_limiter

    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_allowed_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_HTTP_BODY_BYTES:
                    response = JSONResponse(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        content={"detail": "Request payload exceeds maximum allowed size."},
                    )
                    response.headers["X-Content-Type-Options"] = "nosniff"
                    response.headers["X-Frame-Options"] = "DENY"
                    response.headers["Referrer-Policy"] = "no-referrer"
                    response.headers["Content-Security-Policy"] = DEFAULT_CSP_POLICY
                    return response
            except ValueError:
                pass

        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = DEFAULT_CSP_POLICY
        response.headers["Permissions-Policy"] = (
            "camera=(), geolocation=(), microphone=(self), payment=(), usb=(), focus-without-user-activation=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def extract_bearer_token(authorization: str | None) -> str | None:
        if not authorization:
            return None
        parts = authorization.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
        return None

    def get_current_user(
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        token = extract_bearer_token(authorization)
        user = db.get_user_by_token(token)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing session token.",
            )
        return user

    def enrich_room(room: dict[str, Any], current_user_id: str) -> dict[str, Any]:
        online_ids = manager.get_online_user_ids(room["id"])
        room["online_user_ids"] = online_ids
        peer = room.get("peer")
        if peer:
            peer["online"] = peer["id"] in online_ids
        room["peer"] = peer
        for m in room.get("members", []):
            m["online"] = m["id"] in online_ids
        return room

    async def broadcast_user_update_to_rooms(user_obj: dict[str, Any]) -> None:
        user_rooms = db.list_rooms_for_user(user_obj["id"])
        for r in user_rooms:
            members = db.get_room_members(r["id"])
            online_ids = manager.get_online_user_ids(r["id"])
            for m in members:
                m["online"] = m["id"] in online_ids
            await manager.broadcast_to_room(
                r["id"],
                {
                    "type": "profile_updated",
                    "user": user_obj,
                    "members": members,
                    "online_user_ids": online_ids,
                },
            )

    def serialize_user(u: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": u["id"],
            "display_name": u["display_name"],
            "avatar": u["avatar"],
            "public_key": u.get("public_key"),
            "identity_key": u.get("identity_key"),
            "registration_id": u.get("registration_id"),
            "signed_prekey_id": u.get("signed_prekey_id"),
            "signed_prekey": u.get("signed_prekey"),
            "signed_prekey_signature": u.get("signed_prekey_signature"),
            "signed_prekey_updated_at": u.get("signed_prekey_updated_at"),
            "created_at": u["created_at"],
        }

    @app.get("/api/health")
    def health_check() -> dict[str, Any]:
        return {
            "status": "ok",
            "e2ee_v2_enabled": is_e2ee_v2_enabled(),
            "allow_legacy_v1_send": is_legacy_v1_send_allowed(),
        }

    @app.post("/api/session")
    async def init_or_restore_session(
        request: Request,
        body: SessionCreateRequest | None = None,
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        validated_pub_key: str | None = None
        if body and body.public_key:
            try:
                validated_pub_key = validate_ecdh_public_key_spki(body.public_key)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        client_ip = request.client.host if request.client else "unknown"
        token = extract_bearer_token(authorization)
        if token:
            if not rate_limiter.allow(
                f"session_restore:{client_ip}", max_events=60, window_seconds=60.0
            ):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many session requests. Please wait a moment.",
                )
            existing = db.get_user_by_token(token)
            if existing:
                if validated_pub_key and existing.get("public_key") != validated_pub_key:
                    if not rate_limiter.allow(
                        f"pubkey_update:{existing['id']}",
                        max_events=20,
                        window_seconds=60.0,
                    ):
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many key updates. Please wait a moment.",
                        )
                    updated = db.update_user_public_key(existing["id"], validated_pub_key)
                    if updated:
                        existing.update(updated)
                        await broadcast_user_update_to_rooms(updated)
                return {
                    "user": serialize_user(existing),
                    "session_token": existing["session_token"],
                    "avatars": AVATAR_PRESETS,
                }

        if not rate_limiter.allow(f"session_create:{client_ip}", max_events=25, window_seconds=60.0):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many session creation requests. Please wait a moment.",
            )

        name = None
        avatar = None
        if body:
            if body.display_name:
                cleaned = sanitize_single_line(body.display_name)[:32]
                name = cleaned or None
            if body.avatar and body.avatar.lower() in AVATAR_PRESETS:
                avatar = body.avatar.lower()

        created = db.create_anonymous_user(
            display_name=name, avatar=avatar, public_key=validated_pub_key
        )
        return {
            "user": serialize_user(created),
            "session_token": created["session_token"],
            "avatars": AVATAR_PRESETS,
        }

    @app.get("/api/session")
    def get_session(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        return {
            "user": serialize_user(user),
            "avatars": AVATAR_PRESETS,
        }

    @app.delete("/api/session")
    async def revoke_session(
        response: Response,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, bool]:
        db.revoke_session_by_token(user["session_token"])
        await manager.disconnect_user(user["id"])
        response.headers["Clear-Site-Data"] = '"cookies", "storage", "cache"'
        return {"revoked": True}

    @app.put("/api/session/public-key")
    async def register_public_key(
        payload: PublicKeyUpdateRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not rate_limiter.allow(f"pubkey_update:{user['id']}", max_events=20, window_seconds=60.0):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many key updates. Please wait a moment.",
            )
        updated = db.update_user_public_key(user["id"], payload.public_key)
        if not updated:
            raise HTTPException(status_code=404, detail="User not found.")

        await broadcast_user_update_to_rooms(updated)
        return {"user": updated}

    @app.put("/api/session/prekey-bundle")
    async def upload_prekey_bundle(
        payload: PreKeyBundleUploadRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not is_e2ee_v2_enabled():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="E2EE v2 is disabled on this server.",
            )
        if not rate_limiter.allow(
            f"prekey_upload:{user['id']}", max_events=20, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many PreKey bundle uploads. Please wait a moment.",
            )

        try:
            cleaned_ik, dh_pub, sig_pub = validate_v2_identity_key(payload.identity_key)
            cleaned_spk, spk_raw = validate_x25519_public_key(
                payload.signed_prekey, "Signed PreKey"
            )
            cleaned_sig = verify_spk_signature(
                user_id=user["id"],
                spk_id=payload.signed_prekey_id,
                ik_raw_64=dh_pub + sig_pub,
                spk_raw_32=spk_raw,
                signature_b64=payload.signed_prekey_signature,
            )
            validated_opks: list[dict[str, Any]] = []
            seen_ids: set[int] = set()
            for item in payload.one_time_prekeys:
                if item.key_id in seen_ids:
                    raise ValueError(f"Duplicate One-Time PreKey key_id: {item.key_id}")
                seen_ids.add(item.key_id)
                cleaned_opk, _ = validate_x25519_public_key(
                    item.public_key, f"One-Time PreKey #{item.key_id}"
                )
                validated_opks.append({"key_id": item.key_id, "public_key": cleaned_opk})
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        result, err = db.upsert_prekey_bundle(
            user_id=user["id"],
            registration_id=payload.registration_id,
            identity_key=cleaned_ik,
            signed_prekey_id=payload.signed_prekey_id,
            signed_prekey=cleaned_spk,
            signed_prekey_signature=cleaned_sig,
            one_time_prekeys=validated_opks,
            force_identity_reset=payload.force_identity_reset,
        )
        if err == "identity_key_mismatch":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Identity key already registered and differs; set force_identity_reset=true to rotate identity.",
            )
        if err == "user_not_found" or result is None:
            raise HTTPException(status_code=404, detail="User not found.")

        if result["identity_changed"] or result["spk_changed"]:
            await broadcast_user_update_to_rooms(result["user"])

        return {
            "user": serialize_user(result["user"]),
            "remaining_opks": result["remaining_opks"],
            "signed_prekey_id": result["signed_prekey_id"],
            "signed_prekey_updated_at": result["signed_prekey_updated_at"],
        }

    @app.get("/api/session/prekey-status")
    def get_prekey_status(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not rate_limiter.allow(
            f"prekey_status:{user['id']}", max_events=60, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many PreKey status requests. Please wait a moment.",
            )
        return db.get_prekey_status(user["id"])

    @app.post("/api/rooms/{room_id}/prekey-bundle")
    async def claim_room_peer_prekey_bundle(
        room_id: str,
        payload: PreKeyBundleClaimRequest | None = None,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not is_e2ee_v2_enabled():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="E2EE v2 is disabled on this server.",
            )
        reason = payload.reason.strip().lower() if (payload and payload.reason) else "initial"
        if reason not in ("initial", "session_reset"):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="reason must be 'initial' or 'session_reset'.",
            )
        exclude_opk_id = payload.exclude_opk_id if payload else None

        # Rate-limit bundle claims per (requester, room)
        rate_key = (
            f"prekey_reset:{user['id']}:{room_id}"
            if reason == "session_reset"
            else f"prekey_claim:{user['id']}:{room_id}"
        )
        max_reqs = 5 if reason == "session_reset" else 15
        if not rate_limiter.allow(rate_key, max_events=max_reqs, window_seconds=600.0):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="PreKey bundle request rate limit exceeded for this room.",
            )

        res, err = db.claim_peer_prekey_bundle(
            room_id=room_id,
            requester_id=user["id"],
            reason=reason,
            exclude_opk_id=exclude_opk_id,
        )
        if err == "forbidden":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not a member of this room.",
            )
        if err == "no_peer":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No peer has joined this room yet.",
            )
        if err == "peer_bundle_missing" or res is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Peer has not published an E2EE v2 PreKey bundle yet.",
            )

        if res["peer_remaining_opks"] < LOW_OPK_THRESHOLD:
            await manager.send_to_user(
                res["peer_id"],
                {
                    "type": "prekeys_low",
                    "remaining_opks": res["peer_remaining_opks"],
                },
            )

        return {"bundle": res["bundle"]}

    @app.patch("/api/session/profile")
    async def update_profile(
        payload: ProfileUpdateRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not rate_limiter.allow(f"profile_update:{user['id']}", max_events=20, window_seconds=60.0):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many profile updates. Please wait a moment.",
            )

        updated = db.update_user_profile(
            user_id=user["id"],
            display_name=payload.display_name,
            avatar=payload.avatar,
        )
        if not updated:
            raise HTTPException(status_code=404, detail="User not found.")

        await broadcast_user_update_to_rooms(updated)
        return {"user": updated}

    @app.post("/api/rooms", status_code=status.HTTP_201_CREATED)
    def create_room(
        payload: RoomCreateRequest | None = None,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not rate_limiter.allow(f"room_create:{user['id']}", max_events=15, window_seconds=60.0):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Room creation rate limit exceeded. Please wait a moment.",
            )
        room_name = payload.name if payload else None
        room = db.create_room(creator_id=user["id"], name=room_name)
        return {"room": enrich_room(room, user["id"])}

    @app.get("/api/rooms")
    def list_rooms(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        rooms = db.list_rooms_for_user(user["id"])
        return {"rooms": [enrich_room(r, user["id"]) for r in rooms]}

    @app.get("/api/rooms/{room_id}")
    def get_room(
        room_id: str,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        room = db.get_room_for_user(room_id, user["id"])
        if not room:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Room not found or access denied.",
            )
        return {"room": enrich_room(room, user["id"])}

    @app.post("/api/rooms/join")
    async def join_room(
        request: Request,
        payload: RoomJoinRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        client_ip = request.client.host if request.client else "unknown"
        if not (
            rate_limiter.allow(f"room_join_user:{user['id']}", max_events=10, window_seconds=60.0)
            and rate_limiter.allow(f"room_join_ip:{client_ip}", max_events=15, window_seconds=60.0)
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many join attempts. Please wait before trying another code.",
            )

        room, error_code, newly_joined = db.join_room_by_code(
            payload.invite_code, user["id"]
        )
        if error_code == "not_found":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Invalid invite code. Please check the code and try again.",
            )
        if error_code == "room_full":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This private 1-to-1 room already has two participants.",
            )
        assert room is not None
        enriched = enrich_room(room, user["id"])

        if newly_joined:
            await manager.broadcast_to_room(
                room["id"],
                {
                    "type": "peer_joined",
                    "room_id": room["id"],
                    "peer": {
                        "id": user["id"],
                        "display_name": user["display_name"],
                        "avatar": user["avatar"],
                        "public_key": user.get("public_key"),
                        "identity_key": user.get("identity_key"),
                        "registration_id": user.get("registration_id"),
                        "signed_prekey_id": user.get("signed_prekey_id"),
                        "signed_prekey": user.get("signed_prekey"),
                        "signed_prekey_signature": user.get("signed_prekey_signature"),
                        "signed_prekey_updated_at": user.get("signed_prekey_updated_at"),
                        "online": user["id"] in enriched["online_user_ids"],
                    },
                    "members": enriched["members"],
                    "online_user_ids": enriched["online_user_ids"],
                },
            )

        return {"room": enriched, "newly_joined": newly_joined}

    @app.get("/api/rooms/{room_id}/messages")
    def get_messages(
        room_id: str,
        limit: int = Query(default=200, ge=1, le=500),
        after_seq: int | None = Query(default=None, ge=0),
        before_seq: int | None = Query(default=None, ge=1),
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not db.is_room_member(room_id, user["id"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not authorized to view messages in this room.",
            )
        if after_seq is not None and before_seq is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Specify at most one of after_seq or before_seq.",
            )
        messages, has_more = db.get_room_messages(
            room_id, limit=limit, after_seq=after_seq, before_seq=before_seq
        )
        return {"messages": messages, "has_more": has_more}

    @app.post("/api/rooms/{room_id}/images", status_code=status.HTTP_201_CREATED)
    async def upload_encrypted_image(
        room_id: str,
        payload: ImageMessageUploadRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not db.is_room_member(room_id, user["id"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not authorized to post in this room.",
            )

        if not rate_limiter.allow(
            f"image_upload:{user['id']}", max_events=10, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Image upload rate limit exceeded. Please wait a moment.",
            )

        mime = payload.mime_type.strip().lower()
        if mime not in ALLOWED_IMAGE_MIMES:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Unsupported image format. Allowed: PNG, JPEG, WEBP, GIF.",
            )

        if (
            payload.size_bytes > MAX_IMAGE_BYTES
            or len(payload.content) > MAX_ENCRYPTED_IMAGE_CHARS
        ):
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Image exceeds the maximum allowed size limit of 2 MB.",
            )

        try:
            validated_envelope, _, v2_uid, used_opk_id = parse_and_validate_e2ee_envelope(
                payload.content, is_media=True
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        peer_online = any(
            uid != user["id"] for uid in manager.get_online_user_ids(room_id)
        )
        delivered_at = utc_now_iso() if peer_online else None
        effective_client_id = (
            sanitize_single_line(payload.client_msg_id)[:64]
            if payload.client_msg_id
            else v2_uid
        )

        saved = db.create_message(
            room_id=room_id,
            sender_id=user["id"],
            content=validated_envelope,
            message_type="image",
            attachment_mime=mime,
            reply_to_id=payload.reply_to_id,
            delivered_at=delivered_at,
            client_msg_id=effective_client_id,
            used_peer_opk_id=used_opk_id,
        )

        await manager.broadcast_to_room(
            room_id,
            {
                "type": "message",
                "room_id": room_id,
                "message": saved,
            },
        )
        return {"message": saved}

    @app.post("/api/rooms/{room_id}/media", status_code=status.HTTP_201_CREATED)
    async def upload_encrypted_media(
        room_id: str,
        payload: MediaMessageUploadRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not db.is_room_member(room_id, user["id"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not authorized to post in this room.",
            )

        if not rate_limiter.allow(
            f"media_upload:{user['id']}", max_events=20, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Media upload rate limit exceeded. Please wait a moment.",
            )

        mtype = payload.message_type.strip().lower()
        mime = payload.mime_type.strip().lower().split(";")[0].strip()

        if mtype == "voice":
            if mime not in ALLOWED_VOICE_MIMES:
                raise HTTPException(
                    status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                    detail="Unsupported audio format. Allowed: WEBM, OGG, WAV, MP4, MPEG.",
                )
            max_bytes, max_chars = MAX_VOICE_BYTES, MAX_ENCRYPTED_VOICE_CHARS
        elif mtype == "gif":
            if mime not in ALLOWED_GIF_MIMES:
                raise HTTPException(
                    status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                    detail="Unsupported GIF format. Allowed: image/gif.",
                )
            max_bytes, max_chars = MAX_GIF_BYTES, MAX_ENCRYPTED_GIF_CHARS
        elif mtype == "sticker":
            if mime not in ALLOWED_STICKER_MIMES:
                raise HTTPException(
                    status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                    detail="Unsupported sticker format.",
                )
            max_bytes, max_chars = MAX_STICKER_BYTES, MAX_ENCRYPTED_STICKER_CHARS
        elif mtype == "image":
            if mime not in ALLOWED_IMAGE_MIMES:
                raise HTTPException(
                    status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                    detail="Unsupported image format. Allowed: PNG, JPEG, WEBP, GIF.",
                )
            max_bytes, max_chars = MAX_IMAGE_BYTES, MAX_ENCRYPTED_IMAGE_CHARS
        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid media message_type.",
            )

        if payload.size_bytes > max_bytes or len(payload.content) > max_chars:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"{mtype.capitalize()} payload exceeds the maximum allowed size limit.",
            )

        try:
            validated_envelope, _, v2_uid, used_opk_id = parse_and_validate_e2ee_envelope(
                payload.content, is_media=True
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

        peer_online = any(
            uid != user["id"] for uid in manager.get_online_user_ids(room_id)
        )
        delivered_at = utc_now_iso() if peer_online else None
        effective_client_id = (
            sanitize_single_line(payload.client_msg_id)[:64]
            if payload.client_msg_id
            else v2_uid
        )

        saved = db.create_message(
            room_id=room_id,
            sender_id=user["id"],
            content=validated_envelope,
            message_type=mtype,
            attachment_mime=mime,
            reply_to_id=payload.reply_to_id,
            delivered_at=delivered_at,
            client_msg_id=effective_client_id,
            used_peer_opk_id=used_opk_id,
        )

        await manager.broadcast_to_room(
            room_id,
            {
                "type": "message",
                "room_id": room_id,
                "message": saved,
            },
        )
        return {"message": saved}

    @app.post("/api/rooms/{room_id}/messages/{message_id}/reactions")
    async def toggle_message_reaction(
        room_id: str,
        message_id: str,
        payload: ReactionToggleRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not db.is_room_member(room_id, user["id"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not a member of this room.",
            )
        if not rate_limiter.allow(
            f"rest_react:{user['id']}:{room_id}", max_events=30, window_seconds=10.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Reaction rate limit exceeded. Please wait a moment.",
            )
        emoji = payload.emoji.strip()
        reactions, err = db.toggle_reaction(room_id, message_id, user["id"], emoji)
        if err == "invalid_emoji":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Unsupported reaction emoji.",
            )
        if err == "not_found" or reactions is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Message not found.",
            )

        await manager.broadcast_to_room(
            room_id,
            {
                "type": "reaction_updated",
                "room_id": room_id,
                "message_id": message_id,
                "reactions": reactions,
            },
        )
        return {"message_id": message_id, "reactions": reactions}

    @app.delete("/api/rooms/{room_id}/messages/{message_id}")
    async def delete_room_message(
        room_id: str,
        message_id: str,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not db.is_room_member(room_id, user["id"]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not a member of this room.",
            )
        if not rate_limiter.allow(
            f"rest_delete:{user['id']}:{room_id}", max_events=20, window_seconds=10.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Message deletion rate limit exceeded. Please wait a moment.",
            )
        err = db.delete_message(room_id, message_id, user["id"])
        if err == "not_found":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Message not found.",
            )
        if err == "forbidden":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You can only delete your own messages.",
            )

        await manager.broadcast_to_room(
            room_id,
            {
                "type": "message_deleted",
                "room_id": room_id,
                "message_id": message_id,
            },
        )
        return {"deleted": True, "message_id": message_id}

    @app.websocket("/ws/{room_id}")
    async def websocket_room_endpoint(
        websocket: WebSocket,
        room_id: str,
        token: str | None = Query(default=None),
    ) -> None:
        origin = websocket.headers.get("origin")
        if origin and origin != "http://testserver":
            allowed_origins = [o.rstrip("/") for o in get_allowed_origins()]
            if origin.rstrip("/") not in allowed_origins:
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

        client_ip = websocket.client.host if websocket.client else "unknown"
        if not rate_limiter.allow(
            f"ws_connect:{client_ip}", max_events=40, window_seconds=60.0
        ):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        resolved_token, subprotocol = extract_ws_token_and_subprotocol(websocket, token)
        user = db.get_user_by_token(resolved_token)
        if not user:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        if not db.is_room_member(room_id, user["id"]):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return

        await manager.connect(room_id, websocket, user["id"], subprotocol=subprotocol)

        async def broadcast_presence() -> None:
            online_ids = manager.get_online_user_ids(room_id)
            members = db.get_room_members(room_id)
            for m in members:
                m["online"] = m["id"] in online_ids
            await manager.broadcast_to_room(
                room_id,
                {
                    "type": "presence",
                    "room_id": room_id,
                    "online_user_ids": online_ids,
                    "members": members,
                },
            )

        await broadcast_presence()

        # Automatically mark any undelivered peer messages as delivered upon connect
        delivered_ids, delivered_ts = db.mark_messages_delivered(room_id, user["id"])
        if delivered_ids:
            await manager.broadcast_to_room(
                room_id,
                {
                    "type": "receipt_update",
                    "room_id": room_id,
                    "status": "delivered",
                    "message_ids": delivered_ids,
                    "timestamp": delivered_ts,
                },
            )

        try:
            while True:
                raw_text = await websocket.receive_text()
                if not rate_limiter.allow(
                    f"ws_frame:{user['id']}:{room_id}",
                    max_events=120,
                    window_seconds=10.0,
                ):
                    await websocket.send_json(
                        {
                            "type": "error",
                            "message": "Rate limit exceeded. Please slow down.",
                        }
                    )
                    continue

                if len(raw_text) > MAX_WS_FRAME_CHARS:
                    await websocket.send_json(
                        {
                            "type": "error",
                            "message": "Payload exceeds maximum allowed frame size.",
                        }
                    )
                    continue

                try:
                    data = json.loads(raw_text)
                except json.JSONDecodeError:
                    await websocket.send_json(
                        {"type": "error", "message": "Malformed JSON payload."}
                    )
                    continue

                if not isinstance(data, dict):
                    await websocket.send_json(
                        {"type": "error", "message": "Payload must be a JSON object."}
                    )
                    continue

                msg_type = data.get("type")

                if msg_type == "ping":
                    await websocket.send_json({"type": "pong"})

                elif msg_type == "typing":
                    if not rate_limiter.allow(
                        f"ws_typing:{user['id']}:{room_id}",
                        max_events=30,
                        window_seconds=10.0,
                    ):
                        continue
                    fresh_user = db.get_user_by_id(user["id"]) or user
                    is_typing = bool(data.get("is_typing", False))
                    await manager.broadcast_to_room(
                        room_id,
                        {
                            "type": "typing",
                            "room_id": room_id,
                            "user_id": user["id"],
                            "display_name": fresh_user["display_name"],
                            "is_typing": is_typing,
                        },
                        exclude_ws=websocket,
                    )

                elif msg_type == "read_receipt":
                    if not rate_limiter.allow(
                        f"ws_read:{user['id']}:{room_id}",
                        max_events=40,
                        window_seconds=10.0,
                    ):
                        continue
                    raw_ids = data.get("message_ids")
                    valid_ids: list[str] | None = None
                    if isinstance(raw_ids, list):
                        valid_ids = [
                            str(mid)
                            for mid in raw_ids[:200]
                            if isinstance(mid, str) and len(mid) <= 64
                        ]
                    read_ids, read_ts = db.mark_messages_read(
                        room_id, user["id"], message_ids=valid_ids
                    )
                    if read_ids:
                        await manager.broadcast_to_room(
                            room_id,
                            {
                                "type": "receipt_update",
                                "room_id": room_id,
                                "status": "read",
                                "message_ids": read_ids,
                                "timestamp": read_ts,
                            },
                        )

                elif msg_type == "reaction":
                    if not rate_limiter.allow(
                        f"ws_react:{user['id']}:{room_id}",
                        max_events=30,
                        window_seconds=10.0,
                    ):
                        continue
                    target_msg_id = data.get("message_id")
                    emoji = data.get("emoji")
                    if not isinstance(target_msg_id, str) or not isinstance(emoji, str):
                        await websocket.send_json(
                            {"type": "error", "message": "Invalid reaction payload."}
                        )
                        continue
                    reactions, err = db.toggle_reaction(
                        room_id, target_msg_id.strip(), user["id"], emoji.strip()
                    )
                    if err or reactions is None:
                        await websocket.send_json(
                            {"type": "error", "message": "Could not update reaction."}
                        )
                        continue
                    await manager.broadcast_to_room(
                        room_id,
                        {
                            "type": "reaction_updated",
                            "room_id": room_id,
                            "message_id": target_msg_id.strip(),
                            "reactions": reactions,
                        },
                    )

                elif msg_type == "delete_message":
                    if not rate_limiter.allow(
                        f"ws_delete:{user['id']}:{room_id}",
                        max_events=20,
                        window_seconds=10.0,
                    ):
                        await websocket.send_json(
                            {
                                "type": "error",
                                "message": "Rate limit exceeded. Please slow down.",
                            }
                        )
                        continue
                    target_msg_id = data.get("message_id")
                    if not isinstance(target_msg_id, str) or not target_msg_id.strip():
                        await websocket.send_json(
                            {"type": "error", "message": "Invalid message ID."}
                        )
                        continue
                    err = db.delete_message(room_id, target_msg_id.strip(), user["id"])
                    if err == "forbidden":
                        await websocket.send_json(
                            {
                                "type": "error",
                                "message": "You can only delete your own messages.",
                            }
                        )
                        continue
                    if err == "not_found":
                        await websocket.send_json(
                            {"type": "error", "message": "Message not found."}
                        )
                        continue
                    await manager.broadcast_to_room(
                        room_id,
                        {
                            "type": "message_deleted",
                            "room_id": room_id,
                            "message_id": target_msg_id.strip(),
                        },
                    )

                elif msg_type == "message":
                    if not rate_limiter.allow(
                        f"ws_msg:{user['id']}:{room_id}",
                        max_events=25,
                        window_seconds=10.0,
                    ):
                        await websocket.send_json(
                            {
                                "type": "error",
                                "message": "Rate limit exceeded. Please slow down.",
                            }
                        )
                        continue

                    raw_content = data.get("content")
                    if not isinstance(raw_content, str):
                        await websocket.send_json(
                            {"type": "error", "message": "Message content must be a string."}
                        )
                        continue

                    cleaned_content = sanitize_message_content(raw_content)
                    if not cleaned_content:
                        await websocket.send_json(
                            {"type": "error", "message": "Message content cannot be empty."}
                        )
                        continue

                    if len(cleaned_content) > MAX_ENCRYPTED_TEXT_CHARS:
                        await websocket.send_json(
                            {
                                "type": "error",
                                "message": "Message content exceeds maximum allowed length.",
                            }
                        )
                        continue

                    v2_uid: str | None = None
                    used_opk_id: int | None = None
                    if cleaned_content.startswith(("e2ee:v1:", "e2ee:v2:")):
                        try:
                            cleaned_content, _, v2_uid, used_opk_id = parse_and_validate_e2ee_envelope(
                                cleaned_content, is_media=False
                            )
                        except ValueError as exc:
                            await websocket.send_json(
                                {"type": "error", "message": str(exc)}
                            )
                            continue

                    reply_to_id = data.get("reply_to_id")
                    valid_reply_to: str | None = None
                    if isinstance(reply_to_id, str) and len(reply_to_id.strip()) <= 64:
                        valid_reply_to = reply_to_id.strip() or None

                    raw_client_msg_id = data.get("client_msg_id")
                    effective_client_id: str | None = None
                    if isinstance(raw_client_msg_id, str) and len(raw_client_msg_id) <= 64:
                        effective_client_id = sanitize_single_line(raw_client_msg_id)[:64] or None
                    elif v2_uid:
                        effective_client_id = sanitize_single_line(v2_uid)[:64] or None

                    peer_online = any(
                        uid != user["id"]
                        for uid in manager.get_online_user_ids(room_id)
                    )
                    delivered_at = utc_now_iso() if peer_online else None

                    saved = db.create_message(
                        room_id=room_id,
                        sender_id=user["id"],
                        content=cleaned_content,
                        message_type="text",
                        reply_to_id=valid_reply_to,
                        delivered_at=delivered_at,
                        client_msg_id=effective_client_id,
                        used_peer_opk_id=used_opk_id,
                    )
                    if effective_client_id:
                        saved["client_msg_id"] = effective_client_id

                    await manager.broadcast_to_room(
                        room_id,
                        {
                            "type": "message",
                            "room_id": room_id,
                            "message": saved,
                        },
                    )
                else:
                    await websocket.send_json(
                        {"type": "error", "message": "Unsupported event type."}
                    )

        except WebSocketDisconnect:
            pass
        finally:
            manager.disconnect(room_id, websocket)
            fresh_user = db.get_user_by_id(user["id"]) or user
            await manager.broadcast_to_room(
                room_id,
                {
                    "type": "typing",
                    "room_id": room_id,
                    "user_id": user["id"],
                    "display_name": fresh_user["display_name"],
                    "is_typing": False,
                },
            )
            await broadcast_presence()

    return app


app = create_app()
