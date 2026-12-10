import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import struct
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from typing import Any, Literal
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import httpx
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

from .calling import (
    CallManager,
    build_ice_servers_for_user,
    validate_ice_candidate_payload,
    validate_sdp_payload,
)
from .database import (
    ALLOWED_REACTION_EMOJIS,
    AVATAR_PRESETS,
    MAX_DEVICES_PER_USER,
    Database,
    utc_now_iso,
)

# RFC 8032 Ed25519 field prime, subgroup order, curve constant, and canonical 8-torsion points
_ED_P = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED25519_LOW_ORDER_POINTS: frozenset[bytes] = frozenset(
    bytes.fromhex(h)
    for h in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


def _is_valid_ed25519_point(b: bytes) -> bool:
    """
    Validate that 32-byte compressed point `b` is a canonical, on-curve,
    non-torsion Ed25519 point (y < P, not negative zero, not in 8-torsion subgroup).
    """
    if len(b) != 32 or b in _ED25519_LOW_ORDER_POINTS:
        return False
    n = int.from_bytes(b, "little")
    y = n & ((1 << 255) - 1)
    sign = n >> 255
    if y >= _ED_P:
        return False
    x2 = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    if x2 == 0:
        return sign == 0
    return pow(x2, (_ED_P - 1) // 2, _ED_P) == 1


def ed25519_verify(pub_bytes: bytes, signature: bytes, msg: bytes) -> bool:
    """
    Verify an RFC 8032 Ed25519 signature using the maintained `cryptography` library
    (OpenSSL Ed25519PublicKey), enforcing canonical encoding, S < L, and small-order
    torsion point rejection on both the public key and signature R point.
    """
    if len(pub_bytes) != 32 or len(signature) != 64:
        return False
    if not _is_valid_ed25519_point(pub_bytes):
        return False
    r_bytes = signature[:32]
    s_int = int.from_bytes(signature[32:], "little")
    if s_int >= _ED_L or not _is_valid_ed25519_point(r_bytes):
        return False
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(signature, msg)
        return True
    except (InvalidSignature, ValueError):
        return False

# Strip ASCII control chars + Unicode bidi overrides and zero-width spoofing chars
UNSAFE_CHARS_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)

MAX_WS_FRAME_CHARS = 16384
MAX_MULTI_DEVICE_WS_FRAME_CHARS = 48_000
MAX_ENCRYPTED_TEXT_CHARS = 12_000
MAX_MULTI_DEVICE_ENCRYPTED_TEXT_CHARS = 40_000
MAX_SOCKETS_PER_USER_ROOM = 10
WS_SEND_TIMEOUT_SECONDS = 3.0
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


def is_production_env() -> bool:
    return os.environ.get("HORIZON_ENV", "").strip().lower() == "production"


def is_e2ee_v2_enabled() -> bool:
    val = os.environ.get("HORIZON_E2EE_V2_ENABLED", "true").strip().lower()
    return val not in ("0", "false", "no", "off")


def is_legacy_v1_send_allowed() -> bool:
    raw = os.environ.get("HORIZON_ALLOW_LEGACY_V1_SEND")
    if raw is None or not raw.strip():
        # Disabled by default in production; enabled in development/test unless overridden
        return not is_production_env()
    val = raw.strip().lower()
    return val not in ("0", "false", "no", "off")


logger = logging.getLogger("horizonchat")

DEFAULT_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob: https://upload.wikimedia.org https://thumb.wikimedia.org https://media.tenor.com https://media1.tenor.com https://c.tenor.com; "
    "media-src 'self' data: blob:; "
    "connect-src 'self' ws: wss: https://commons.wikimedia.org; "
    "font-src 'self' data:; "
    "worker-src 'self'; "
    "manifest-src 'self'; "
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
    "https://localhost",
    "capacitor://localhost",
]

PLACEHOLDER_ORIGIN = "https://chat.example.test"


def get_allowed_origins() -> list[str]:
    env_origins = os.environ.get("HORIZON_ALLOWED_ORIGINS", "").strip()
    is_prod = is_production_env()
    if is_prod:
        if not env_origins:
            raise RuntimeError(
                "HORIZON_ALLOWED_ORIGINS must be explicitly set when HORIZON_ENV=production."
            )
        raw_items = [o.strip().rstrip("/") for o in env_origins.split(",") if o.strip()]
        if "*" in raw_items:
            raise RuntimeError(
                "Wildcard (*) is not permitted in HORIZON_ALLOWED_ORIGINS when HORIZON_ENV=production."
            )
        if PLACEHOLDER_ORIGIN in raw_items:
            raise RuntimeError(
                "Replace placeholder https://chat.example.test in HORIZON_ALLOWED_ORIGINS before running in production."
            )
        valid_prod = [
            o
            for o in raw_items
            if (
                o.startswith("http://")
                or o.startswith("https://")
                or o.startswith("capacitor://")
            )
        ]
        if not valid_prod or len(valid_prod) != len(raw_items):
            raise RuntimeError(
                "HORIZON_ALLOWED_ORIGINS in production must contain valid http://, https://, or capacitor:// origins."
            )
        return valid_prod

    if env_origins:
        valid = [
            o.strip().rstrip("/")
            for o in env_origins.split(",")
            if o.strip()
            and o.strip() != "*"
            and (
                o.strip().startswith("http://")
                or o.strip().startswith("https://")
                or o.strip().startswith("capacitor://")
            )
        ]
        if valid:
            return valid
    return DEFAULT_ALLOWED_ORIGINS


def get_server_access_key() -> str | None:
    """Return optional private server access key from HORIZON_SERVER_ACCESS_KEY."""
    raw = os.environ.get("HORIZON_SERVER_ACCESS_KEY", "").strip()
    return raw or None


def is_server_access_key_valid(provided_key: str | None) -> bool:
    """Constant-time verification of the optional private server access key."""
    expected = get_server_access_key()
    if not expected:
        return True
    if not provided_key or not isinstance(provided_key, str):
        return False
    cleaned = provided_key.strip()
    if not cleaned or len(cleaned) > 256:
        return False
    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    provided_digest = hashlib.sha256(cleaned.encode("utf-8")).digest()
    return secrets.compare_digest(provided_digest, expected_digest)


def get_trusted_hosts() -> list[str]:
    """Return optional list of allowed Host headers (without port) when HORIZON_TRUSTED_HOSTS is set."""
    env_hosts = os.environ.get("HORIZON_TRUSTED_HOSTS", "").strip()
    if not env_hosts:
        return []
    return [
        h.strip().lower().split(":", 1)[0]
        for h in env_hosts.split(",")
        if h.strip() and h.strip() != "*"
    ]


def get_trusted_proxies() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """
    Parse HORIZON_TRUSTED_PROXIES (comma-separated IPs or CIDRs) for reverse-proxy client IP resolution.
    Returns [] when unset so X-Forwarded-For / X-Real-IP headers are NEVER trusted by default.
    Rejects wildcard (*) and malformed IP/CIDR entries with RuntimeError to fail fast.
    """
    raw = os.environ.get("HORIZON_TRUSTED_PROXIES", "").strip()
    if not raw:
        return []
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw.split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        if cleaned == "*":
            raise RuntimeError(
                "Wildcard (*) is not permitted in HORIZON_TRUSTED_PROXIES."
            )
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise RuntimeError(
                f"Invalid IP or CIDR entry in HORIZON_TRUSTED_PROXIES: {cleaned!r}"
            ) from exc
        networks.append(net)
    return networks


def _parse_ip_address(
    raw: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = (raw or "").strip()
    if not cleaned:
        return None
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_trusted_proxy_ip(
    ip_str: str,
    trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    addr = _parse_ip_address(ip_str)
    if addr is None:
        return False
    return any(addr in net for net in trusted_networks)


def resolve_client_ip(conn: Request | WebSocket) -> str:
    """
    Safely resolve the client IP for rate limiting.
    - When HORIZON_TRUSTED_PROXIES is unset or the direct TCP peer IP is NOT a trusted proxy,
      client-supplied X-Forwarded-For / X-Real-IP headers are ignored completely.
    - When the direct TCP peer IS a trusted reverse proxy, walks X-Forwarded-For from right
      to left (skipping trusted proxy hops) and returns the rightmost untrusted valid IP so
      client-prepended spoofed IPs cannot bypass rate limits.
    """
    peer_ip = conn.client.host if conn.client and conn.client.host else "unknown"
    trusted_nets = get_trusted_proxies()
    if not trusted_nets or not _is_trusted_proxy_ip(peer_ip, trusted_nets):
        return peer_ip

    raw_xff = conn.headers.get("x-forwarded-for", "").strip()
    if raw_xff:
        for candidate in reversed(raw_xff.split(",")):
            parsed = _parse_ip_address(candidate)
            if parsed is None:
                return peer_ip
            if any(parsed in net for net in trusted_nets):
                continue
            return str(parsed)
        return peer_ip

    raw_real_ip = conn.headers.get("x-real-ip", "").strip()
    if raw_real_ip:
        parsed_real = _parse_ip_address(raw_real_ip)
        if parsed_real is not None:
            return str(parsed_real)

    return peer_ip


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
    if not _is_valid_ed25519_point(sig_pub):
        raise ValueError("Invalid or low-order Ed25519 public key in identity key.")
    try:
        Ed25519PublicKey.from_public_bytes(sig_pub)
    except ValueError as exc:
        raise ValueError("Invalid Ed25519 public key in identity key.") from exc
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

    for candidate_uid in (user_id, "device-link"):
        transcript = (
            b"HorizonChat-X3DH-SPK-v2|"
            + candidate_uid.encode("ascii")
            + b"|"
            + struct.pack(">I", int(spk_id))
            + ik_raw_64
            + spk_raw_32
        )
        if ed25519_verify(ik_raw_64[32:], sig_bytes, transcript):
            return cleaned_sig
    raise ValueError("Signed PreKey signature verification failed.")


def verify_device_certificate_chain(
    user_id: str,
    account_identity_key_b64: str,
    target_device_id: int,
    target_device_ik_b64: str,
    certificate: Any,
    revoked_devices: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """
    Verify a delegated device certificate chain anchored at account_identity_key_b64.
    Each link certifies (issuer_device_id, issuer_dik_64) -> (subject_device_id, subject_dik_64)
    at issued_at using Ed25519 signature over:
      b"HorizonChat-DeviceCert-v2|" + user_id + b"|" + uint32_be(issuer_device_id) + issuer_dik_64
      + uint32_be(subject_device_id) + subject_dik_64 + issued_at.encode("utf-8")
    """
    if isinstance(certificate, dict) and isinstance(certificate.get("links"), list):
        links = certificate["links"]
    elif isinstance(certificate, list):
        links = certificate
    else:
        raise ValueError("Device certificate must be a list of delegation links.")

    if not links or len(links) > MAX_DEVICES_PER_USER:
        raise ValueError(
            f"Device certificate chain must contain between 1 and {MAX_DEVICES_PER_USER} links."
        )

    cleaned_root_ik, root_dh, root_sig = validate_v2_identity_key(account_identity_key_b64)
    cleaned_target_ik, _, _ = validate_v2_identity_key(target_device_ik_b64)

    revoked_map: dict[int, str] = {}
    for rev in revoked_devices or []:
        if rev.get("device_id") is not None and rev.get("revoked_at"):
            revoked_map[int(rev["device_id"])] = str(rev["revoked_at"])

    if int(target_device_id) in revoked_map:
        raise ValueError(f"Target device #{target_device_id} has been revoked.")

    expected_issuer_id = 1
    expected_issuer_ik = cleaned_root_ik
    prev_issued_at = ""
    validated_links: list[dict[str, Any]] = []
    seen_subjects: set[int] = {1}

    for idx, link in enumerate(links):
        if not isinstance(link, dict):
            raise ValueError("Each device certificate link must be an object.")
        issuer_id = link.get("issuer_device_id")
        subject_id = link.get("subject_device_id")
        issuer_ik = link.get("issuer_identity_key")
        subject_ik = link.get("subject_identity_key")
        issued_at = link.get("issued_at")
        sig_b64 = link.get("signature")

        if (
            not isinstance(issuer_id, int)
            or issuer_id < 1
            or not isinstance(subject_id, int)
            or subject_id < 2
            or not isinstance(issuer_ik, str)
            or not isinstance(subject_ik, str)
            or not isinstance(issued_at, str)
            or len(issued_at) < 10
            or len(issued_at) > 64
            or not isinstance(sig_b64, str)
        ):
            raise ValueError(f"Malformed fields in device certificate link #{idx + 1}.")

        if issuer_id != expected_issuer_id or issuer_ik.strip() != expected_issuer_ik:
            raise ValueError(
                f"Broken delegation chain at link #{idx + 1}: expected issuer device #{expected_issuer_id}."
            )
        if subject_id in seen_subjects:
            raise ValueError("Cycle detected in device certificate chain.")
        seen_subjects.add(subject_id)

        # If an intermediate issuer was later revoked, verify it signed this delegation link BEFORE its revocation timestamp
        if issuer_id in revoked_map and issued_at >= revoked_map[issuer_id]:
            raise ValueError(
                f"Certificate link #{idx + 1} was issued by device #{issuer_id} after it was revoked."
            )
        if prev_issued_at and issued_at < prev_issued_at:
            raise ValueError("Device certificate chain timestamps must be non-decreasing.")

        cleaned_iss_ik, iss_dh, iss_sig = validate_v2_identity_key(issuer_ik)
        cleaned_sub_ik, sub_dh, sub_sig = validate_v2_identity_key(subject_ik)

        cleaned_sig = sig_b64.strip()
        if len(cleaned_sig) != 88:
            raise ValueError("Device certificate signature must be 88 base64 chars (64 bytes).")
        try:
            sig_bytes = base64.b64decode(cleaned_sig, validate=True)
        except Exception as exc:
            raise ValueError("Device certificate signature must be valid base64.") from exc
        if len(sig_bytes) != 64:
            raise ValueError("Device certificate signature must decode to 64 bytes.")

        transcript = (
            b"HorizonChat-DeviceCert-v2|"
            + user_id.encode("ascii")
            + b"|"
            + struct.pack(">I", int(issuer_id))
            + (iss_dh + iss_sig)
            + struct.pack(">I", int(subject_id))
            + (sub_dh + sub_sig)
            + issued_at.encode("utf-8")
        )
        if not ed25519_verify(iss_sig, sig_bytes, transcript):
            raise ValueError(f"Ed25519 signature verification failed on certificate link #{idx + 1}.")

        validated_links.append(
            {
                "issuer_device_id": int(issuer_id),
                "issuer_identity_key": cleaned_iss_ik,
                "subject_device_id": int(subject_id),
                "subject_identity_key": cleaned_sub_ik,
                "issued_at": issued_at,
                "signature": cleaned_sig,
            }
        )
        expected_issuer_id = int(subject_id)
        expected_issuer_ik = cleaned_sub_ik
        prev_issued_at = issued_at

    final_link = validated_links[-1]
    if (
        final_link["subject_device_id"] != int(target_device_id)
        or final_link["subject_identity_key"] != cleaned_target_ik
    ):
        raise ValueError("Device certificate chain does not terminate at the target device.")

    return validated_links


def verify_device_revocation_signature(
    user_id: str,
    revoker_device_id: int,
    revoker_device_ik_b64: str,
    target_device_id: int,
    target_device_ik_b64: str,
    revoked_at_iso: str,
    signature_b64: str,
) -> str:
    """
    Verify Ed25519 signature by revoker_device_ik_b64 over canonical revocation transcript:
      b"HorizonChat-DeviceRevoke-v2|" + user_id + b"|" + uint32_be(revoker_device_id)
      + uint32_be(target_device_id) + target_dik_64 + revoked_at_iso.encode("utf-8")
    """
    _, _, rev_sig_pub = validate_v2_identity_key(revoker_device_ik_b64)
    _, tgt_dh, tgt_sig = validate_v2_identity_key(target_device_ik_b64)
    cleaned_sig = signature_b64.strip()
    if len(cleaned_sig) != 88:
        raise ValueError("Revocation signature must be 64 bytes in base64 (88 chars).")
    try:
        sig_bytes = base64.b64decode(cleaned_sig, validate=True)
    except Exception as exc:
        raise ValueError("Revocation signature must be valid base64.") from exc
    if len(sig_bytes) != 64:
        raise ValueError("Revocation signature must decode to 64 bytes.")

    transcript = (
        b"HorizonChat-DeviceRevoke-v2|"
        + user_id.encode("ascii")
        + b"|"
        + struct.pack(">I", int(revoker_device_id))
        + struct.pack(">I", int(target_device_id))
        + (tgt_dh + tgt_sig)
        + revoked_at_iso.encode("utf-8")
    )
    if not ed25519_verify(rev_sig_pub, sig_bytes, transcript):
        raise ValueError("Device revocation signature verification failed.")
    return cleaned_sig


def _validate_single_v2_ratchet_header(header: Any) -> tuple[str, int | None]:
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
    return uid, used_opk_id


def _validate_v2_ciphertext_segment(seg: str) -> None:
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


def parse_and_validate_e2ee_envelope_ex(
    content: str, is_media: bool = False
) -> tuple[str, int, str | None, int | None, list[tuple[str, int, int]]]:
    """
    Validate E2EE v1, single-target v2 (`e2ee:v2:`), or multi-device v2 (`e2ee:v2:m:`) envelope.
    Returns (cleaned_envelope, version, v2_uid, legacy_v2_used_opk_id, used_device_opks).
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
        return cleaned, 1, None, None, []

    if cleaned.startswith("e2ee:v2:m:"):
        if not is_e2ee_v2_enabled():
            raise ValueError("E2EE v2 is currently disabled.")
        body = cleaned[len("e2ee:v2:m:") :]
        segments = body.split(".")
        if len(segments) not in (1, 2):
            raise ValueError("Malformed E2EE v2 multi-device envelope structure.")
        try:
            multi_bytes = base64.b64decode(segments[0], validate=True)
            multi_obj = json.loads(multi_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError("Invalid E2EE v2 multi-device header encoding.") from exc

        if not isinstance(multi_obj, dict) or multi_obj.get("v") != 2:
            raise ValueError("Invalid E2EE v2 multi-device envelope header.")

        uid = multi_obj.get("uid")
        sd = multi_obj.get("sd", 1)
        targets = multi_obj.get("targets")
        if (
            not isinstance(uid, str)
            or len(uid) < 8
            or len(uid) > 64
            or not isinstance(sd, int)
            or sd < 1
            or not isinstance(targets, dict)
            or len(targets) < 1
            or len(targets) > MAX_DEVICES_PER_USER * 2
        ):
            raise ValueError("Invalid E2EE v2 multi-device targets map.")

        used_device_opks: list[tuple[str, int, int]] = []
        first_opk_id: int | None = None
        for target_key, entry in targets.items():
            if not isinstance(target_key, str) or ":" not in target_key:
                raise ValueError("Invalid target device key in E2EE v2 multi-device envelope.")
            t_uid, t_did_str = target_key.rsplit(":", 1)
            try:
                t_did = int(t_did_str)
            except ValueError as exc:
                raise ValueError("Invalid target device ID in E2EE v2 multi-device envelope.") from exc
            if not t_uid or t_did < 1 or not isinstance(entry, dict):
                raise ValueError("Invalid target entry in E2EE v2 multi-device envelope.")

            h_b64 = entry.get("h")
            c_b64 = entry.get("c")
            if not isinstance(h_b64, str) or not isinstance(c_b64, str):
                raise ValueError("Missing header or ciphertext in E2EE v2 multi-device target.")
            try:
                h_bytes = base64.b64decode(h_b64, validate=True)
                h_obj = json.loads(h_bytes.decode("utf-8"))
            except Exception as exc:
                raise ValueError("Invalid target header encoding in E2EE v2 multi-device envelope.") from exc

            hdr_uid, used_opk = _validate_single_v2_ratchet_header(h_obj)
            if hdr_uid != uid:
                raise ValueError("Mismatched message UID across multi-device target headers.")
            _validate_v2_ciphertext_segment(c_b64)
            if used_opk is not None:
                if first_opk_id is None:
                    first_opk_id = used_opk
                used_device_opks.append((t_uid, t_did, used_opk))

        if len(segments) == 2 and segments[1]:
            _validate_v2_ciphertext_segment(segments[1])

        return cleaned, 2, uid, first_opk_id, used_device_opks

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

        uid, used_opk_id = _validate_single_v2_ratchet_header(header)
        for seg in segments[1:]:
            _validate_v2_ciphertext_segment(seg)

        used_device_opks_single: list[tuple[str, int, int]] = []
        td = header.get("td")
        tu = header.get("tu")
        if used_opk_id is not None and isinstance(tu, str) and isinstance(td, int) and td >= 1:
            used_device_opks_single.append((tu, td, used_opk_id))

        return cleaned, 2, uid, used_opk_id, used_device_opks_single

    raise ValueError("Payload must be end-to-end encrypted (e2ee:v1 or e2ee:v2 envelope required).")


def parse_and_validate_e2ee_envelope(
    content: str, is_media: bool = False
) -> tuple[str, int, str | None, int | None]:
    """
    Validate E2EE v1 or v2 envelope.
    Returns (cleaned_envelope, version, v2_uid, v2_used_opk_id).
    """
    cleaned, ver, uid, opk_id, _ = parse_and_validate_e2ee_envelope_ex(content, is_media=is_media)
    return cleaned, ver, uid, opk_id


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
    access_key: str | None = Field(default=None, max_length=256)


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
    device_identity_key: str | None = Field(default=None, min_length=80, max_length=96)
    device_certificate: Any = Field(default=None)
    signed_prekey_id: int = Field(..., ge=1, le=2_147_483_647)
    signed_prekey: str = Field(..., min_length=40, max_length=48)
    signed_prekey_signature: str = Field(..., min_length=80, max_length=96)
    one_time_prekeys: list[OneTimePreKeyItem] = Field(default_factory=list, max_length=100)
    force_identity_reset: bool = Field(default=False)


class PreKeyBundleClaimRequest(BaseModel):
    reason: str = Field(default="initial", max_length=32)
    exclude_opk_id: int | None = Field(default=None, ge=1, le=2_147_483_647)
    target_user_id: str | None = Field(default=None, max_length=64)
    target_device_id: int | None = Field(default=None, ge=1, le=2_147_483_647)


class DeviceRevokeRequest(BaseModel):
    revocation_signature: str | None = Field(default=None, min_length=80, max_length=128)
    revoked_at: str | None = Field(default=None, max_length=64)


class DeviceLinkInitRequest(BaseModel):
    device_name: str = Field(default="Companion Device", min_length=1, max_length=48)
    link_ephemeral_pub: str = Field(..., min_length=40, max_length=48)
    device_identity_key: str = Field(..., min_length=80, max_length=96)
    registration_id: int = Field(default=1, ge=1, le=65535)
    signed_prekey_id: int = Field(..., ge=1, le=2_147_483_647)
    signed_prekey: str = Field(..., min_length=40, max_length=48)
    signed_prekey_signature: str = Field(..., min_length=80, max_length=96)
    one_time_prekeys: list[OneTimePreKeyItem] = Field(default_factory=list, max_length=100)
    access_key: str | None = Field(default=None, max_length=256)


class DeviceLinkApproveRequest(BaseModel):
    link_id: str | None = Field(default=None, min_length=8, max_length=64)
    assigned_device_id: int = Field(..., ge=2, le=2_147_483_647)
    device_certificate: Any = Field(...)
    approver_ephemeral_pub: str | None = Field(default=None, min_length=40, max_length=48)
    encrypted_sync_payload: str | None = Field(default=None, max_length=5_000_000)


class DeviceLinkCompleteRequest(BaseModel):
    link_id: str | None = Field(default=None, min_length=8, max_length=64)
    link_token: str = Field(..., min_length=16, max_length=128)


FCM_TOKEN_RE = re.compile(r"^[A-Za-z0-9_:\-\.]+$")
DEFAULT_FCM_TOKEN_URI = "https://oauth2.googleapis.com/token"
FCM_MESSAGING_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"


def validate_fcm_push_token(value: str) -> str:
    """Validate an Android FCM registration token format and length."""
    cleaned = UNSAFE_CHARS_RE.sub("", (value or "")).strip()
    if len(cleaned) < 20 or len(cleaned) > 4096:
        raise ValueError("FCM token must be between 20 and 4096 characters.")
    if not FCM_TOKEN_RE.match(cleaned):
        raise ValueError("FCM token contains invalid characters.")
    return cleaned


class PushTokenRegisterRequest(BaseModel):
    fcm_token: str = Field(..., min_length=20, max_length=4096)
    platform: str = Field(default="android", min_length=3, max_length=16)

    @field_validator("fcm_token")
    @classmethod
    def check_fcm_token(cls, v: str) -> str:
        return validate_fcm_push_token(v)

    @field_validator("platform")
    @classmethod
    def check_platform(cls, v: str) -> str:
        cleaned = (v or "").strip().lower()
        if cleaned != "android":
            raise ValueError("Only 'android' push platform is supported.")
        return cleaned


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValueError("Empty base64 value.")
    normalized = cleaned.replace("-", "+").replace("_", "/")
    pad_len = (4 - (len(normalized) % 4)) % 4
    return base64.b64decode(normalized + ("=" * pad_len), validate=True)


_DISALLOWED_WEBPUSH_HOST_PREFIXES = (
    "localhost",
    "127.",
    "0.0.0.0",
    "10.",
    "169.254.",
    "192.168.",
    "[::1]",
)


def validate_web_push_endpoint(value: str) -> str:
    """Validate a W3C Web Push subscription HTTPS endpoint URL and block private/loopback SSRF hosts."""
    cleaned = UNSAFE_CHARS_RE.sub("", (value or "")).strip()
    if len(cleaned) < 16 or len(cleaned) > 2048:
        raise ValueError("Web Push endpoint URL must be between 16 and 2048 characters.")
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError("Web Push endpoint must be a valid https:// URL.")
    if parsed.username or parsed.password:
        raise ValueError("Web Push endpoint must not contain user credentials.")
    host_lower = parsed.hostname.lower()
    if (
        host_lower.startswith(_DISALLOWED_WEBPUSH_HOST_PREFIXES)
        or host_lower.endswith(".local")
        or host_lower.endswith(".internal")
    ):
        raise ValueError("Web Push endpoint hostname is not permitted.")
    return cleaned


def validate_web_push_p256dh(value: str) -> str:
    """Validate a 65-byte uncompressed P-256 client public key (keys.p256dh) for RFC 8291 Web Push."""
    cleaned = UNSAFE_CHARS_RE.sub("", (value or "")).strip()
    if len(cleaned) < 80 or len(cleaned) > 120:
        raise ValueError("Invalid Web Push p256dh key length.")
    try:
        raw = _b64url_decode(cleaned)
    except Exception as exc:
        raise ValueError("Web Push p256dh must be valid base64/base64url.") from exc
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("Web Push p256dh must be a 65-byte uncompressed P-256 point.")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError as exc:
        raise ValueError("Web Push p256dh is not a valid P-256 curve point.") from exc
    return _b64url_encode(raw)


def validate_web_push_auth(value: str) -> str:
    """Validate a 16-byte authentication secret (keys.auth) for RFC 8291 Web Push."""
    cleaned = UNSAFE_CHARS_RE.sub("", (value or "")).strip()
    if len(cleaned) < 16 or len(cleaned) > 40:
        raise ValueError("Invalid Web Push auth secret length.")
    try:
        raw = _b64url_decode(cleaned)
    except Exception as exc:
        raise ValueError("Web Push auth secret must be valid base64/base64url.") from exc
    if len(raw) != 16 or raw == b"\x00" * 16:
        raise ValueError("Web Push auth secret must decode to 16 non-zero bytes.")
    return _b64url_encode(raw)


class WebPushSubscriptionKeys(BaseModel):
    p256dh: str = Field(..., min_length=80, max_length=120)
    auth: str = Field(..., min_length=16, max_length=40)

    @field_validator("p256dh")
    @classmethod
    def check_p256dh(cls, v: str) -> str:
        return validate_web_push_p256dh(v)

    @field_validator("auth")
    @classmethod
    def check_auth(cls, v: str) -> str:
        return validate_web_push_auth(v)


class WebPushSubscriptionRequest(BaseModel):
    endpoint: str = Field(..., min_length=16, max_length=2048)
    keys: WebPushSubscriptionKeys

    @field_validator("endpoint")
    @classmethod
    def check_endpoint(cls, v: str) -> str:
        return validate_web_push_endpoint(v)


def generate_vapid_keypair() -> dict[str, str]:
    """Generate an RFC 8292 NIST P-256 VAPID keypair encoded as unpadded base64url strings."""
    priv_key = ec.generate_private_key(ec.SECP256R1())
    priv_bytes = priv_key.private_numbers().private_value.to_bytes(32, "big")
    pub_bytes = priv_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return {
        "public_key": _b64url_encode(pub_bytes),
        "private_key": _b64url_encode(priv_bytes),
    }


def _read_local_dotenv_var(key: str) -> str:
    """Read a single key=value entry from a local .env file if not set in os.environ."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for candidate in (
        os.path.join(repo_root, ".env"),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"),
    ):
        if not os.path.isfile(candidate):
            continue
        try:
            with open(candidate, "r", encoding="utf-8") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    if k.strip() == key:
                        return v.strip().strip('"').strip("'")
        except Exception:
            pass
    return ""


class FcmPushNotifier:
    """
    Privacy-preserving Firebase Cloud Messaging (FCM HTTP v1) push dispatcher.
    Payloads are strictly content-free ('New message' event only) and never include
    plaintext, ciphertext, sender identity, room names, room_id, or encryption keys.
    """

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport
        self._project_id: str | None = None
        self._client_email: str | None = None
        self._private_key: rsa.RSAPrivateKey | None = None
        self._token_uri: str = DEFAULT_FCM_TOKEN_URI
        self._cached_access_token: str | None = None
        self._access_token_expires_at: float = 0.0
        self._seen_message_ids_order: deque[str] = deque(maxlen=2048)
        self._seen_message_ids: set[str] = set()
        self._device_last_push_ts: dict[tuple[str, int], float] = {}
        self.reload_credentials_from_env()

    def reload_credentials_from_env(self) -> None:
        """Load Firebase Service Account credentials from server environment variables."""
        self._project_id = None
        self._client_email = None
        self._private_key = None
        self._token_uri = DEFAULT_FCM_TOKEN_URI
        self._cached_access_token = None
        self._access_token_expires_at = 0.0

        raw_json = os.environ.get("HORIZON_FCM_SERVICE_ACCOUNT_JSON", "").strip()
        sa_path = (
            os.environ.get("HORIZON_FCM_SERVICE_ACCOUNT_PATH", "").strip()
            or _read_local_dotenv_var("HORIZON_FCM_SERVICE_ACCOUNT_PATH")
        )

        data: dict[str, Any] | None = None
        if raw_json:
            try:
                if raw_json.startswith("{"):
                    data = json.loads(raw_json)
                else:
                    decoded = base64.b64decode(raw_json).decode("utf-8")
                    data = json.loads(decoded)
            except Exception:
                logger.error("Failed to parse HORIZON_FCM_SERVICE_ACCOUNT_JSON.")
                return
        elif sa_path:
            if not os.path.isfile(sa_path):
                logger.error("HORIZON_FCM_SERVICE_ACCOUNT_PATH file does not exist.")
                return
            try:
                with open(sa_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                logger.error("Failed to read HORIZON_FCM_SERVICE_ACCOUNT_PATH.")
                return
        else:
            return

        if not isinstance(data, dict):
            return

        project_id = str(data.get("project_id") or "").strip()
        client_email = str(data.get("client_email") or "").strip()
        private_key_pem = str(data.get("private_key") or "").strip()
        token_uri = str(data.get("token_uri") or DEFAULT_FCM_TOKEN_URI).strip()

        if not project_id or not client_email or not private_key_pem:
            logger.error(
                "Firebase service account is missing project_id, client_email, or private_key."
            )
            return

        try:
            loaded_key = serialization.load_pem_private_key(
                private_key_pem.encode("utf-8"),
                password=None,
            )
            if not isinstance(loaded_key, rsa.RSAPrivateKey):
                logger.error("Firebase service account private_key must be an RSA key.")
                return
        except Exception:
            logger.error("Invalid PEM private_key in Firebase service account.")
            return

        self._project_id = project_id
        self._client_email = client_email
        self._private_key = loaded_key
        self._token_uri = token_uri or DEFAULT_FCM_TOKEN_URI

    def is_configured(self) -> bool:
        return bool(
            self._project_id
            and self._client_email
            and self._private_key is not None
        )

    @staticmethod
    def get_cooldown_seconds() -> float:
        raw = os.environ.get("HORIZON_PUSH_COOLDOWN_SECONDS", "2.0").strip()
        try:
            return max(0.0, float(raw))
        except ValueError:
            return 2.0

    def mark_message_seen(self, message_id: str) -> bool:
        """
        Return True if message_id has not been processed for push yet, or False if it is
        a duplicate/retry of an already processed message_id.
        """
        if not message_id:
            return False
        if message_id in self._seen_message_ids:
            return False
        if len(self._seen_message_ids_order) >= 2048:
            evicted = self._seen_message_ids_order.popleft()
            self._seen_message_ids.discard(evicted)
        self._seen_message_ids_order.append(message_id)
        self._seen_message_ids.add(message_id)
        return True

    def should_notify_device(self, user_id: str, device_id: int) -> bool:
        """Enforce per-device push cooldown to avoid duplicate notifications during message bursts."""
        cooldown = self.get_cooldown_seconds()
        now = time.monotonic()
        key = (user_id, int(device_id))
        if cooldown > 0.0:
            last_ts = self._device_last_push_ts.get(key)
            if last_ts is not None and (now - last_ts) < cooldown:
                return False
        if len(self._device_last_push_ts) > 10_000:
            oldest_key = next(iter(self._device_last_push_ts), None)
            if oldest_key is not None:
                self._device_last_push_ts.pop(oldest_key, None)
        self._device_last_push_ts[key] = now
        return True

    @staticmethod
    def build_content_free_payload(fcm_token: str) -> dict[str, Any]:
        """
        Construct a strictly content-free FCM HTTP v1 payload.
        NEVER include plaintext, ciphertext, sender identity, room names, room_id, or keys.
        """
        return {
            "message": {
                "token": fcm_token,
                "notification": {
                    "title": "HorizonChat",
                    "body": "New message",
                },
                "data": {
                    "event": "new_message",
                },
                "android": {
                    "priority": "HIGH",
                    "collapse_key": "horizonchat_new_message",
                    "notification": {
                        "channel_id": "horizonchat_messages",
                        "tag": "horizonchat_new_message",
                        "visibility": "PRIVATE",
                        "sound": "default",
                    },
                },
            }
        }

    def _mint_service_account_jwt(self) -> str:
        assert self._client_email and self._private_key is not None
        now_int = int(time.time())
        header_b64 = _b64url_encode(
            json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
        )
        claims_b64 = _b64url_encode(
            json.dumps(
                {
                    "iss": self._client_email,
                    "scope": FCM_MESSAGING_SCOPE,
                    "aud": self._token_uri,
                    "iat": now_int,
                    "exp": now_int + 3600,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
        signature = self._private_key.sign(
            signing_input,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        sig_b64 = _b64url_encode(signature)
        return f"{header_b64}.{claims_b64}.{sig_b64}"

    async def _get_access_token(self, client: httpx.AsyncClient) -> str | None:
        now = time.monotonic()
        if (
            self._cached_access_token
            and now < (self._access_token_expires_at - 300.0)
        ):
            return self._cached_access_token

        assertion = self._mint_service_account_jwt()
        resp = await client.post(
            self._token_uri,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if resp.status_code != 200:
            logger.error("FCM OAuth2 token exchange failed with HTTP %d.", resp.status_code)
            return None
        token_data = resp.json()
        access_token = token_data.get("access_token")
        expires_in = float(token_data.get("expires_in", 3600))
        if not access_token or not isinstance(access_token, str):
            return None
        self._cached_access_token = access_token
        self._access_token_expires_at = now + max(300.0, expires_in)
        return access_token

    @staticmethod
    def build_incoming_call_payload(fcm_token: str) -> dict[str, Any]:
        """
        Construct a strictly content-free FCM HTTP v1 incoming-call alert.
        NEVER include caller identity, room_id, call_id, SDP, or encryption keys.
        """
        return {
            "message": {
                "token": fcm_token,
                "notification": {
                    "title": "HorizonChat",
                    "body": "Incoming voice call",
                },
                "data": {
                    "event": "incoming_call",
                },
                "android": {
                    "priority": "HIGH",
                    "ttl": "45s",
                    "collapse_key": "horizonchat_incoming_call",
                    "notification": {
                        "channel_id": "horizonchat_calls",
                        "tag": "horizonchat_incoming_call",
                        "visibility": "PRIVATE",
                        "sound": "default",
                    },
                },
            }
        }

    async def send_incoming_call_push(self, fcm_token: str) -> str:
        """Send a high-priority content-free 'Incoming voice call' FCM notification."""
        if not self.is_configured() or not self._project_id:
            return "disabled"

        payload = self.build_incoming_call_payload(fcm_token)
        url = f"https://fcm.googleapis.com/v1/projects/{self._project_id}/messages:send"
        try:
            async with httpx.AsyncClient(
                timeout=8.0, transport=self._transport
            ) as client:
                access_token = await self._get_access_token(client)
                if not access_token:
                    return "error"
                resp = await client.post(
                    url,
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Content-Type": "application/json",
                    },
                )
                if resp.status_code == 200:
                    return "sent"
                if resp.status_code in (404, 410):
                    return "unregistered"
                if resp.status_code == 400:
                    try:
                        err_text = json.dumps(resp.json())
                        if "UNREGISTERED" in err_text or "registration token" in err_text.lower():
                            return "unregistered"
                    except Exception:
                        pass
                return "error"
        except Exception as exc:
            logger.warning("FCM call push dispatch error: %s", exc.__class__.__name__)
            return "error"

    async def send_new_message_push(self, fcm_token: str) -> str:
        """
        Send a generic content-free 'New message' notification to a single FCM token.
        Returns 'sent', 'unregistered', 'disabled', or 'error'.
        """
        if not self.is_configured() or not self._project_id:
            return "disabled"

        payload = self.build_content_free_payload(fcm_token)
        url = f"https://fcm.googleapis.com/v1/projects/{self._project_id}/messages:send"
        try:
            async with httpx.AsyncClient(
                timeout=8.0, transport=self._transport
            ) as client:
                access_token = await self._get_access_token(client)
                if not access_token:
                    return "error"
                resp = await client.post(
                    url,
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Content-Type": "application/json",
                    },
                )
                if resp.status_code == 200:
                    return "sent"
                if resp.status_code in (404, 410):
                    return "unregistered"
                if resp.status_code == 400:
                    try:
                        err_body = resp.json()
                        err_text = json.dumps(err_body)
                        if "UNREGISTERED" in err_text or "registration token" in err_text.lower():
                            return "unregistered"
                    except Exception:
                        pass
                logger.warning(
                    "FCM push send returned HTTP %d.", resp.status_code
                )
                return "error"
        except Exception as exc:
            logger.warning("FCM push dispatch error: %s", exc.__class__.__name__)
            return "error"


DEFAULT_VAPID_SUBJECT = "mailto:admin@horizonchat.local"


class WebPushNotifier:
    """
    Privacy-preserving W3C Web Push (RFC 8030 + RFC 8292 VAPID + RFC 8291 aes128gcm)
    push dispatcher for desktop browsers, Android PWAs, and iOS 16.4+ Home Screen Web Apps.
    Payloads are strictly content-free ('New message' event only) and never include
    plaintext, ciphertext, sender identity, room names, room_id, or encryption keys.
    """

    def __init__(self, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport
        self._private_key: ec.EllipticCurvePrivateKey | None = None
        self._public_key_b64url: str | None = None
        self._subject: str = DEFAULT_VAPID_SUBJECT
        self.reload_credentials_from_env()

    def reload_credentials_from_env(self) -> None:
        """Load VAPID P-256 credentials from environment variables or HORIZON_VAPID_KEYS_PATH."""
        self._private_key = None
        self._public_key_b64url = None
        self._subject = DEFAULT_VAPID_SUBJECT

        keys_path = (
            os.environ.get("HORIZON_VAPID_KEYS_PATH", "").strip()
            or _read_local_dotenv_var("HORIZON_VAPID_KEYS_PATH")
        )
        raw_priv = (
            os.environ.get("HORIZON_VAPID_PRIVATE_KEY", "").strip()
            or _read_local_dotenv_var("HORIZON_VAPID_PRIVATE_KEY")
        )
        raw_pub = (
            os.environ.get("HORIZON_VAPID_PUBLIC_KEY", "").strip()
            or _read_local_dotenv_var("HORIZON_VAPID_PUBLIC_KEY")
        )
        raw_sub = (
            os.environ.get("HORIZON_VAPID_SUBJECT", "").strip()
            or _read_local_dotenv_var("HORIZON_VAPID_SUBJECT")
        )

        if keys_path and not raw_priv:
            if not os.path.isfile(keys_path):
                logger.error("HORIZON_VAPID_KEYS_PATH file does not exist.")
                return
            try:
                with open(keys_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    raw_priv = str(data.get("private_key") or "").strip()
                    raw_pub = str(data.get("public_key") or raw_pub or "").strip()
                    raw_sub = raw_sub or str(data.get("subject") or "").strip()
            except Exception:
                logger.error("Failed to read HORIZON_VAPID_KEYS_PATH.")
                return

        if not raw_priv:
            return

        loaded_priv: ec.EllipticCurvePrivateKey | None = None
        try:
            if "BEGIN " in raw_priv:
                pem_key = serialization.load_pem_private_key(
                    raw_priv.encode("utf-8"), password=None
                )
                if isinstance(pem_key, ec.EllipticCurvePrivateKey) and isinstance(
                    pem_key.curve, ec.SECP256R1
                ):
                    loaded_priv = pem_key
            else:
                priv_bytes = _b64url_decode(raw_priv)
                if len(priv_bytes) == 32:
                    priv_int = int.from_bytes(priv_bytes, "big")
                    loaded_priv = ec.derive_private_key(priv_int, ec.SECP256R1())
        except Exception:
            logger.error("Invalid HORIZON_VAPID_PRIVATE_KEY format.")
            return

        if loaded_priv is None:
            logger.error("HORIZON_VAPID_PRIVATE_KEY must be a valid P-256 private key.")
            return

        derived_pub_bytes = loaded_priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        derived_pub_b64url = _b64url_encode(derived_pub_bytes)

        if raw_pub:
            try:
                provided_pub_bytes = _b64url_decode(raw_pub)
                if provided_pub_bytes != derived_pub_bytes:
                    logger.error(
                        "HORIZON_VAPID_PUBLIC_KEY does not match HORIZON_VAPID_PRIVATE_KEY."
                    )
                    return
            except Exception:
                logger.error("Invalid HORIZON_VAPID_PUBLIC_KEY encoding.")
                return

        subject = raw_sub or DEFAULT_VAPID_SUBJECT
        if not (subject.startswith("mailto:") or subject.startswith("https://")):
            logger.error("HORIZON_VAPID_SUBJECT must start with 'mailto:' or 'https://'.")
            return

        self._private_key = loaded_priv
        self._public_key_b64url = derived_pub_b64url
        self._subject = subject

    def is_configured(self) -> bool:
        return bool(self._private_key is not None and self._public_key_b64url)

    def get_public_key(self) -> str | None:
        return self._public_key_b64url if self.is_configured() else None

    @staticmethod
    def build_content_free_payload() -> dict[str, str]:
        """
        Construct a strictly content-free Web Push notification payload.
        NEVER include plaintext, ciphertext, sender identity, room names, room_id, or keys.
        """
        return {
            "title": "HorizonChat",
            "body": "New message",
            "tag": "horizonchat_new_message",
            "event": "new_message",
        }

    def _build_vapid_authorization_header(self, endpoint: str) -> str:
        """Mint an RFC 8292 VAPID ES256 Authorization header scoped to the endpoint origin."""
        assert self._private_key is not None and self._public_key_b64url
        parsed = urlparse(endpoint)
        audience = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        now_int = int(time.time())
        header_b64 = _b64url_encode(
            json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode(
                "utf-8"
            )
        )
        claims_b64 = _b64url_encode(
            json.dumps(
                {
                    "aud": audience,
                    "exp": now_int + 12 * 3600,
                    "sub": self._subject,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        )
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
        der_sig = self._private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r_int, s_int = utils.decode_dss_signature(der_sig)
        raw_sig = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
        jwt_token = f"{header_b64}.{claims_b64}.{_b64url_encode(raw_sig)}"
        return f"vapid t={jwt_token}, k={self._public_key_b64url}"

    @staticmethod
    def encrypt_rfc8291_aes128gcm(
        plaintext: bytes,
        p256dh_b64: str,
        auth_b64: str,
    ) -> bytes:
        """
        Encrypt Web Push payload using RFC 8291 (Web Push Encryption) and RFC 8188 (aes128gcm).
        """
        ua_public_bytes = _b64url_decode(p256dh_b64)
        auth_secret = _b64url_decode(auth_b64)
        ua_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), ua_public_bytes
        )

        as_private_key = ec.generate_private_key(ec.SECP256R1())
        as_public_bytes = as_private_key.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        shared_secret = as_private_key.exchange(ec.ECDH(), ua_public_key)

        key_info = b"WebPush: info\x00" + ua_public_bytes + as_public_bytes
        ikm = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=auth_secret,
            info=key_info,
        ).derive(shared_secret)

        salt = os.urandom(16)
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

        padded_plaintext = plaintext + b"\x02"
        ciphertext = AESGCM(cek).encrypt(nonce, padded_plaintext, None)
        header = (
            salt
            + struct.pack(">I", 4096)
            + bytes([len(as_public_bytes)])
            + as_public_bytes
        )
        return header + ciphertext

    async def send_incoming_call_push(self, subscription: dict[str, Any]) -> str:
        """Send a content-free 'Incoming voice call' Web Push notification."""
        if not self.is_configured():
            return "disabled"

        endpoint = str(subscription.get("endpoint") or "").strip()
        p256dh = str(subscription.get("p256dh") or "").strip()
        auth = str(subscription.get("auth") or "").strip()
        if not endpoint or not p256dh or not auth:
            return "error"

        try:
            payload_bytes = json.dumps(
                {
                    "title": "HorizonChat",
                    "body": "Incoming voice call",
                    "event": "incoming_call",
                },
                separators=(",", ":"),
            ).encode("utf-8")
            encrypted_body = self.encrypt_rfc8291_aes128gcm(
                payload_bytes, p256dh, auth
            )
            vapid_auth = self._build_vapid_authorization_header(endpoint)
            async with httpx.AsyncClient(
                timeout=8.0, transport=self._transport
            ) as client:
                resp = await client.post(
                    endpoint,
                    content=encrypted_body,
                    headers={
                        "Authorization": vapid_auth,
                        "Content-Type": "application/octet-stream",
                        "Content-Encoding": "aes128gcm",
                        "TTL": "45",
                        "Urgency": "high",
                        "Topic": "horizonchat-incoming-call",
                    },
                )
                if resp.status_code in (200, 201, 202):
                    return "sent"
                if resp.status_code in (404, 410):
                    return "unregistered"
                return "error"
        except Exception as exc:
            logger.warning("Web Push call dispatch error: %s", exc.__class__.__name__)
            return "error"

    async def send_new_message_push(self, subscription: dict[str, Any]) -> str:
        """
        Send a generic content-free 'New message' Web Push notification to a single subscription.
        Returns 'sent', 'unregistered', 'disabled', or 'error'.
        """
        if not self.is_configured():
            return "disabled"

        endpoint = str(subscription.get("endpoint") or "").strip()
        p256dh = str(subscription.get("p256dh") or "").strip()
        auth = str(subscription.get("auth") or "").strip()
        if not endpoint or not p256dh or not auth:
            return "error"

        try:
            payload_bytes = json.dumps(
                self.build_content_free_payload(), separators=(",", ":")
            ).encode("utf-8")
            encrypted_body = self.encrypt_rfc8291_aes128gcm(
                payload_bytes, p256dh, auth
            )
            vapid_auth = self._build_vapid_authorization_header(endpoint)

            async with httpx.AsyncClient(
                timeout=8.0, transport=self._transport
            ) as client:
                resp = await client.post(
                    endpoint,
                    content=encrypted_body,
                    headers={
                        "Authorization": vapid_auth,
                        "Content-Type": "application/octet-stream",
                        "Content-Encoding": "aes128gcm",
                        "TTL": "86400",
                        "Urgency": "high",
                        "Topic": "horizonchat-new-message",
                    },
                )
                if resp.status_code in (200, 201, 202):
                    return "sent"
                if resp.status_code in (404, 410):
                    return "unregistered"
                logger.warning(
                    "Web Push send returned HTTP %d.", resp.status_code
                )
                return "error"
        except Exception as exc:
            logger.warning("Web Push dispatch error: %s", exc.__class__.__name__)
            return "error"


class ConnectionManager:
    """Manages active WebSocket connections per room, user-level signaling sockets, and online presence."""

    def __init__(self) -> None:
        # room_id -> list of (websocket, user_id)
        self.room_connections: dict[str, list[tuple[WebSocket, str]]] = defaultdict(list)
        # user_id -> list of user-level signaling websockets (/ws/user)
        self.user_connections: dict[str, list[WebSocket]] = defaultdict(list)
        # websocket -> (user_id, device_id)
        self.ws_devices: dict[WebSocket, tuple[str, int]] = {}

    async def connect_user(
        self,
        websocket: WebSocket,
        user_id: str,
        subprotocol: str | None = None,
        device_id: int = 1,
    ) -> None:
        await websocket.accept(subprotocol=subprotocol)
        conns = self.user_connections[user_id]
        if len(conns) >= MAX_SOCKETS_PER_USER_ROOM * 2:
            oldest_ws = conns[0]
            self.disconnect_user_socket(user_id, oldest_ws)
            try:
                await oldest_ws.close(code=status.WS_1008_POLICY_VIOLATION)
            except Exception:
                pass
        self.user_connections[user_id].append(websocket)
        self.ws_devices[websocket] = (user_id, int(device_id))

    def disconnect_user_socket(self, user_id: str, websocket: WebSocket) -> None:
        conns = self.user_connections.get(user_id, [])
        self.user_connections[user_id] = [ws for ws in conns if ws is not websocket]
        if not self.user_connections[user_id]:
            self.user_connections.pop(user_id, None)
        self.ws_devices.pop(websocket, None)

    def has_active_device_socket(self, user_id: str, device_id: int) -> bool:
        target_did = int(device_id)
        for ws in self.user_connections.get(user_id, []):
            _, ws_did = self.ws_devices.get(ws, (user_id, 1))
            if ws_did == target_did:
                return True
        for conns in self.room_connections.values():
            for ws, uid in conns:
                if uid == user_id:
                    _, ws_did = self.ws_devices.get(ws, (uid, 1))
                    if ws_did == target_did:
                        return True
        return False

    def get_online_signaling_devices_for_user(self, user_id: str) -> set[int]:
        devices: set[int] = set()
        for ws in self.user_connections.get(user_id, []):
            _, ws_did = self.ws_devices.get(ws, (user_id, 1))
            devices.add(int(ws_did))
        for conns in self.room_connections.values():
            for ws, uid in conns:
                if uid == user_id:
                    _, ws_did = self.ws_devices.get(ws, (uid, 1))
                    devices.add(int(ws_did))
        return devices

    async def send_call_event_to_device(
        self, user_id: str, device_id: int, payload: dict[str, Any]
    ) -> bool:
        """
        Deliver a call signaling payload once to a specific (user_id, device_id),
        preferring its /ws/user socket and falling back to an open /ws/{room_id} socket.
        """
        target_did = int(device_id)
        stale_user_ws: list[WebSocket] = []
        for ws in list(self.user_connections.get(user_id, [])):
            _, ws_did = self.ws_devices.get(ws, (user_id, 1))
            if ws_did == target_did:
                try:
                    await asyncio.wait_for(
                        ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SECONDS
                    )
                    return True
                except Exception:
                    stale_user_ws.append(ws)
        for ws in stale_user_ws:
            self.disconnect_user_socket(user_id, ws)

        for room_id, conns in list(self.room_connections.items()):
            stale_room_ws: list[WebSocket] = []
            delivered = False
            for ws, uid in list(conns):
                if uid == user_id:
                    _, ws_did = self.ws_devices.get(ws, (uid, 1))
                    if ws_did == target_did:
                        try:
                            await asyncio.wait_for(
                                ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SECONDS
                            )
                            delivered = True
                            break
                        except Exception:
                            stale_room_ws.append(ws)
            for ws in stale_room_ws:
                self.disconnect(room_id, ws)
            if delivered:
                return True
        return False

    async def send_call_event_to_user(
        self,
        user_id: str,
        payload: dict[str, Any],
        *,
        exclude_device_id: int | None = None,
    ) -> int:
        """Deliver a call signaling payload once to each online device of user_id."""
        delivered_count = 0
        for did in sorted(self.get_online_signaling_devices_for_user(user_id)):
            if exclude_device_id is not None and did == int(exclude_device_id):
                continue
            if await self.send_call_event_to_device(user_id, did, payload):
                delivered_count += 1
        return delivered_count

    async def connect(
        self,
        room_id: str,
        websocket: WebSocket,
        user_id: str,
        subprotocol: str | None = None,
        device_id: int = 1,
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
        self.ws_devices[websocket] = (user_id, int(device_id))

    def disconnect(self, room_id: str, websocket: WebSocket) -> None:
        conns = self.room_connections.get(room_id, [])
        self.room_connections[room_id] = [
            (ws, uid) for (ws, uid) in conns if ws is not websocket
        ]
        if not self.room_connections[room_id]:
            self.room_connections.pop(room_id, None)
        self.ws_devices.pop(websocket, None)

    def get_online_user_ids(self, room_id: str) -> list[str]:
        conns = self.room_connections.get(room_id, [])
        seen: list[str] = []
        for _, uid in conns:
            if uid not in seen:
                seen.append(uid)
        return seen

    def get_online_user_devices(self, room_id: str) -> set[tuple[str, int]]:
        """Return the set of (user_id, device_id) pairs currently connected to room_id via WebSocket."""
        conns = self.room_connections.get(room_id, [])
        online: set[tuple[str, int]] = set()
        for ws, uid in conns:
            _, did = self.ws_devices.get(ws, (uid, 1))
            online.add((uid, int(did)))
        return online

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
                await asyncio.wait_for(
                    ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SECONDS
                )
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(room_id, ws)

    async def send_to_user(
        self,
        user_id: str,
        payload: dict[str, Any],
        exclude_room_id: str | None = None,
    ) -> None:
        """Send a WebSocket notification to all active connections belonging to user_id."""
        for room_id, conns in list(self.room_connections.items()):
            if exclude_room_id is not None and room_id == exclude_room_id:
                continue
            stale: list[WebSocket] = []
            for ws, uid in list(conns):
                if uid == user_id:
                    try:
                        await asyncio.wait_for(
                            ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SECONDS
                        )
                    except Exception:
                        stale.append(ws)
            for ws in stale:
                self.disconnect(room_id, ws)

    async def send_to_device(
        self, user_id: str, device_id: int, payload: dict[str, Any]
    ) -> None:
        """Send a WebSocket notification to active connections for a specific (user_id, device_id)."""
        target_did = int(device_id)
        for room_id, conns in list(self.room_connections.items()):
            stale: list[WebSocket] = []
            for ws, uid in list(conns):
                if uid == user_id:
                    _, ws_did = self.ws_devices.get(ws, (uid, 1))
                    if ws_did == target_did:
                        try:
                            await asyncio.wait_for(
                                ws.send_json(payload), timeout=WS_SEND_TIMEOUT_SECONDS
                            )
                        except Exception:
                            stale.append(ws)
            for ws in stale:
                self.disconnect(room_id, ws)

    async def disconnect_user(self, user_id: str) -> None:
        """Close and remove all active WebSocket connections for a given user_id."""
        for ws in list(self.user_connections.get(user_id, [])):
            self.disconnect_user_socket(user_id, ws)
            try:
                await ws.close(code=status.WS_1008_POLICY_VIOLATION)
            except Exception:
                pass
        for room_id, conns in list(self.room_connections.items()):
            for ws, uid in list(conns):
                if uid == user_id:
                    self.disconnect(room_id, ws)
                    try:
                        await ws.close(code=status.WS_1008_POLICY_VIOLATION)
                    except Exception:
                        pass

    async def disconnect_device(self, user_id: str, device_id: int) -> None:
        """Close and remove active WebSocket connections for a specific (user_id, device_id)."""
        target_did = int(device_id)
        for ws in list(self.user_connections.get(user_id, [])):
            _, ws_did = self.ws_devices.get(ws, (user_id, 1))
            if ws_did == target_did:
                self.disconnect_user_socket(user_id, ws)
                try:
                    await ws.close(code=status.WS_1008_POLICY_VIOLATION)
                except Exception:
                    pass
        for room_id, conns in list(self.room_connections.items()):
            for ws, uid in list(conns):
                if uid == user_id:
                    _, ws_did = self.ws_devices.get(ws, (uid, 1))
                    if ws_did == target_did:
                        self.disconnect(room_id, ws)
                        try:
                            await ws.close(code=status.WS_1008_POLICY_VIOLATION)
                        except Exception:
                            pass

    async def close_all(self, code: int = status.WS_1001_GOING_AWAY) -> None:
        """Gracefully close all active WebSocket connections on server shutdown."""
        for uid, conns in list(self.user_connections.items()):
            for ws in list(conns):
                self.disconnect_user_socket(uid, ws)
                try:
                    await ws.close(code=code)
                except Exception:
                    pass
        for room_id, conns in list(self.room_connections.items()):
            for ws, _ in list(conns):
                self.disconnect(room_id, ws)
                try:
                    await ws.close(code=code)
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


def create_app(
    db_path: str | None = None,
    *,
    call_disconnect_grace_seconds: float | None = None,
) -> FastAPI:
    db = Database(db_path) if db_path else Database()
    manager = ConnectionManager()
    call_manager = CallManager()
    if call_disconnect_grace_seconds is None:
        try:
            raw_grace = os.environ.get("HORIZON_CALL_DISCONNECT_GRACE_SECONDS", "25.0").strip()
            active_disconnect_grace_seconds = max(0.0, min(float(raw_grace), 60.0))
        except ValueError:
            active_disconnect_grace_seconds = 25.0
    else:
        active_disconnect_grace_seconds = max(0.0, float(call_disconnect_grace_seconds))
    pending_disconnect_tasks: dict[tuple[str, int], asyncio.Task[None]] = {}
    rate_limiter = SlidingWindowRateLimiter()
    fcm_notifier = FcmPushNotifier()
    web_push_notifier = WebPushNotifier()
    is_prod = is_production_env()
    initial_allowed_origins = get_allowed_origins()
    get_trusted_proxies()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        allowed = get_allowed_origins()
        if not db.ping():
            logger.error("SQLite database health check failed during startup.")
        else:
            logger.info(
                "HorizonChat backend started (env=%s, e2ee_v2=%s, allow_v1_send=%s, allowed_origins=%d, fcm_push=%s, web_push=%s)",
                "production" if is_prod else "development",
                is_e2ee_v2_enabled(),
                is_legacy_v1_send_allowed(),
                len(allowed),
                fcm_notifier.is_configured(),
                web_push_notifier.is_configured(),
            )
        try:
            yield
        finally:
            for task in list(pending_disconnect_tasks.values()):
                task.cancel()
            pending_disconnect_tasks.clear()
            await manager.close_all()
            db.checkpoint()
            logger.info("HorizonChat backend shutdown complete (WebSockets closed, WAL checkpointed).")

    app = FastAPI(
        title="HorizonChat API",
        description="Anonymous 1-to-1 real-time E2EE messaging backend",
        version="1.0.0",
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )

    app.state.db = db
    app.state.manager = manager
    app.state.rate_limiter = rate_limiter
    app.state.fcm_notifier = fcm_notifier
    app.state.web_push_notifier = web_push_notifier

    app.add_middleware(
        CORSMiddleware,
        allow_origins=initial_allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Horizon-Access-Key"],
        expose_headers=["X-Horizon-Access-Key-Required"],
    )

    def _apply_security_headers(response: Response, is_api: bool) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = DEFAULT_CSP_POLICY
        response.headers["Permissions-Policy"] = (
            "camera=(self), geolocation=(), microphone=(self), display-capture=(self), payment=(), usb=(), focus-without-user-activation=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )
        if is_api:
            response.headers["Cache-Control"] = "no-store"
            existing_vary = response.headers.get("Vary", "")
            if "Origin" not in existing_vary:
                response.headers["Vary"] = (
                    f"{existing_vary}, Origin" if existing_vary else "Origin"
                )
        return response

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        is_api = request.url.path.startswith("/api/")

        trusted_hosts = get_trusted_hosts()
        if trusted_hosts:
            raw_host = request.headers.get("host", "").strip().lower().split(":", 1)[0]
            if raw_host and raw_host != "testserver" and raw_host not in trusted_hosts:
                return _apply_security_headers(
                    JSONResponse(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        content={"detail": "Invalid Host header."},
                    ),
                    is_api=is_api,
                )

        if is_api and request.method in ("POST", "PUT", "PATCH", "DELETE"):
            req_origin = request.headers.get("origin", "").strip()
            if req_origin and req_origin != "http://testserver":
                allowed_origins = [o.rstrip("/") for o in get_allowed_origins()]
                if req_origin.rstrip("/") not in allowed_origins:
                    return _apply_security_headers(
                        JSONResponse(
                            status_code=status.HTTP_403_FORBIDDEN,
                            content={"detail": "Origin is not in HORIZON_ALLOWED_ORIGINS."},
                        ),
                        is_api=True,
                    )

        def _attach_cors_if_allowed(resp: Response) -> Response:
            if not is_api:
                return resp
            req_origin = request.headers.get("origin", "").strip()
            if req_origin:
                allowed = [o.rstrip("/") for o in get_allowed_origins()]
                if req_origin.rstrip("/") in allowed:
                    resp.headers["Access-Control-Allow-Origin"] = req_origin
                    resp.headers["Access-Control-Expose-Headers"] = (
                        "X-Horizon-Access-Key-Required"
                    )
            return resp

        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_HTTP_BODY_BYTES:
                    return _apply_security_headers(
                        _attach_cors_if_allowed(
                            JSONResponse(
                                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                                content={"detail": "Request payload exceeds maximum allowed size."},
                            )
                        ),
                        is_api=is_api,
                    )
            except ValueError:
                pass

        try:
            response: Response = await call_next(request)
        except Exception as exc:
            logger.error(
                "Unhandled error on %s %s: %s",
                request.method,
                request.url.path,
                exc.__class__.__name__,
            )
            return _apply_security_headers(
                _attach_cors_if_allowed(
                    JSONResponse(
                        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                        content={"detail": "Internal server error."},
                    )
                ),
                is_api=is_api,
            )

        return _apply_security_headers(response, is_api=is_api)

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
            "device_id": int(u.get("device_id", 1)),
            "device_name": u.get("device_name", "Primary Device"),
            "device_identity_key": u.get("device_identity_key") or u.get("identity_key"),
            "device_certificate": u.get("device_certificate"),
            "devices": u.get("devices", []),
            "revoked_devices": u.get("revoked_devices", []),
            "created_at": u["created_at"],
        }

    async def dispatch_offline_push_notifications(
        room_id: str, sender_id: str, message_id: str
    ) -> int:
        """
        Send generic content-free push notifications (Android FCM and/or PWA Web Push)
        ONLY to eligible offline recipient devices in room_id.
        - Deduplicates by message_id so idempotent client_msg_id retries never re-push.
        - Skips any recipient device currently connected to room_id over WebSocket.
        - Enforces per-device cooldown and automatically removes expired/unregistered tokens.
        """
        if not fcm_notifier.mark_message_seen(message_id):
            return 0
        fcm_ready = fcm_notifier.is_configured()
        web_ready = web_push_notifier.is_configured()
        if not fcm_ready and not web_ready:
            return 0

        online_devices = manager.get_online_user_devices(room_id)
        notified_devices: set[tuple[str, int]] = set()
        sent_count = 0

        if fcm_ready:
            fcm_targets = db.get_room_recipient_push_targets(room_id, sender_id)
            for target in fcm_targets:
                t_uid = str(target["user_id"])
                t_did = int(target["device_id"])
                if (t_uid, t_did) in online_devices:
                    continue
                if not fcm_notifier.should_notify_device(t_uid, t_did):
                    notified_devices.add((t_uid, t_did))
                    continue
                notified_devices.add((t_uid, t_did))
                outcome = await fcm_notifier.send_new_message_push(target["fcm_token"])
                if outcome == "sent":
                    sent_count += 1
                elif outcome == "unregistered":
                    db.delete_push_token_by_value(target["fcm_token"])

        if web_ready:
            web_targets = db.get_room_recipient_web_push_targets(room_id, sender_id)
            for target in web_targets:
                t_uid = str(target["user_id"])
                t_did = int(target["device_id"])
                if (t_uid, t_did) in online_devices or (t_uid, t_did) in notified_devices:
                    continue
                if not fcm_notifier.should_notify_device(t_uid, t_did):
                    continue
                notified_devices.add((t_uid, t_did))
                outcome = await web_push_notifier.send_new_message_push(target)
                if outcome == "sent":
                    sent_count += 1
                elif outcome == "unregistered":
                    db.delete_web_push_subscription_by_endpoint(target["endpoint"])

        return sent_count

    @app.get("/api/health")
    def health_check() -> Any:
        db_ok = db.ping()
        fcm_ok = fcm_notifier.is_configured()
        web_ok = web_push_notifier.is_configured()
        if not db_ok:
            logger.error("Health check failed: SQLite database unavailable.")
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "status": "error",
                    "database": "unavailable",
                    "e2ee_v2_enabled": is_e2ee_v2_enabled(),
                    "allow_legacy_v1_send": is_legacy_v1_send_allowed(),
                    "push_enabled": fcm_ok or web_ok,
                    "fcm_push_enabled": fcm_ok,
                    "web_push_enabled": web_ok,
                },
            )
        return {
            "status": "ok",
            "database": "ok",
            "e2ee_v2_enabled": is_e2ee_v2_enabled(),
            "allow_legacy_v1_send": is_legacy_v1_send_allowed(),
            "access_key_required": bool(get_server_access_key()),
            "push_enabled": fcm_ok or web_ok,
            "fcm_push_enabled": fcm_ok,
            "web_push_enabled": web_ok,
            "calling_enabled": True,
            "turn_configured": bool(build_ice_servers_for_user("health-check")["turn_configured"]),
        }

    @app.get("/api/calls/ice-servers")
    def get_call_ice_servers(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        """Return STUN and ephemeral HMAC TURN ICE server configuration for the authenticated user."""
        if not rate_limiter.allow(
            f"call_ice:{user['id']}", max_events=30, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="ICE configuration rate limit exceeded. Please wait a moment.",
            )
        return build_ice_servers_for_user(user["id"])

    @app.get("/api/calls/active")
    def get_active_call_for_session(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        """Return any active or ringing call involving the authenticated user (e.g. after push wake)."""
        session = call_manager.get_active_call_for_user(user["id"])
        if not session or not db.is_room_member(session.room_id, user["id"]):
            return {"call": None}
        return {"call": session.to_public_dict()}

    @app.get("/api/push/vapid-public-key")
    def get_vapid_public_key() -> dict[str, Any]:
        return {
            "vapid_public_key": web_push_notifier.get_public_key(),
            "web_push_enabled": web_push_notifier.is_configured(),
        }

    @app.post("/api/session")
    async def init_or_restore_session(
        request: Request,
        body: SessionCreateRequest | None = None,
        authorization: str | None = Header(default=None),
        x_horizon_access_key: str | None = Header(
            default=None, alias="X-Horizon-Access-Key"
        ),
    ) -> dict[str, Any]:
        validated_pub_key: str | None = None
        if body and body.public_key:
            try:
                validated_pub_key = validate_ecdh_public_key_spki(body.public_key)
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        client_ip = resolve_client_ip(request)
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

        if get_server_access_key():
            if not rate_limiter.allow(
                f"access_key_attempt:{client_ip}", max_events=15, window_seconds=60.0
            ):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many access key attempts. Please wait a moment.",
                )
            provided_access_key = x_horizon_access_key or (
                body.access_key if body else None
            )
            if not is_server_access_key_valid(provided_access_key):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Server access key required. Enter the private invite key to join this HorizonChat server.",
                    headers={"X-Horizon-Access-Key-Required": "true"},
                )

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
        calling_device_id = int(user.get("device_id", 1))
        db.revoke_session_by_token(user["session_token"])
        await manager.disconnect_device(user["id"], calling_device_id)
        fresh = db.get_user_by_id(user["id"])
        if fresh:
            await broadcast_user_update_to_rooms(fresh)
        response.headers["Clear-Site-Data"] = '"cookies", "storage", "cache"'
        return {"revoked": True}

    @app.put("/api/session/push-token")
    def register_push_token(
        payload: PushTokenRegisterRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        calling_device_id = int(user.get("device_id", 1))
        if not rate_limiter.allow(
            f"push_token_update:{user['id']}:{calling_device_id}",
            max_events=30,
            window_seconds=60.0,
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many push token updates. Please wait a moment.",
            )
        res, err = db.upsert_device_push_token(
            user_id=user["id"],
            device_id=calling_device_id,
            fcm_token=payload.fcm_token,
            platform=payload.platform,
        )
        if err == "device_not_found" or res is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Active device not found.",
            )
        return {
            "registered": True,
            "device_id": calling_device_id,
            "platform": res["platform"],
            "updated_at": res["updated_at"],
            "push_enabled": fcm_notifier.is_configured(),
        }

    @app.delete("/api/session/push-token")
    def unregister_push_token(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        calling_device_id = int(user.get("device_id", 1))
        deleted = db.delete_device_push_token(
            user_id=user["id"],
            device_id=calling_device_id,
        )
        return {
            "removed": True,
            "deleted": deleted,
            "device_id": calling_device_id,
        }

    @app.put("/api/session/web-push-subscription")
    def register_web_push_subscription(
        request: Request,
        payload: WebPushSubscriptionRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        calling_device_id = int(user.get("device_id", 1))
        if not rate_limiter.allow(
            f"web_push_sub_update:{user['id']}:{calling_device_id}",
            max_events=30,
            window_seconds=60.0,
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many Web Push subscription updates. Please wait a moment.",
            )
        user_agent = sanitize_single_line(
            request.headers.get("user-agent", "")
        )[:256] or None
        res, err = db.upsert_device_web_push_subscription(
            user_id=user["id"],
            device_id=calling_device_id,
            endpoint=payload.endpoint,
            p256dh=payload.keys.p256dh,
            auth=payload.keys.auth,
            user_agent=user_agent,
        )
        if err == "device_not_found" or res is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Active device not found.",
            )
        return {
            "registered": True,
            "device_id": calling_device_id,
            "platform": "web",
            "updated_at": res["updated_at"],
            "web_push_enabled": web_push_notifier.is_configured(),
        }

    @app.delete("/api/session/web-push-subscription")
    def unregister_web_push_subscription(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        calling_device_id = int(user.get("device_id", 1))
        deleted = db.delete_device_web_push_subscription(
            user_id=user["id"],
            device_id=calling_device_id,
        )
        return {
            "removed": True,
            "deleted": deleted,
            "device_id": calling_device_id,
        }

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

        calling_device_id = int(user.get("device_id", 1))
        try:
            cleaned_ik, dh_pub, sig_pub = validate_v2_identity_key(payload.identity_key)
            if payload.device_identity_key:
                cleaned_dev_ik, dev_dh_pub, dev_sig_pub = validate_v2_identity_key(
                    payload.device_identity_key
                )
            elif (
                calling_device_id > 1
                and user.get("device_identity_key")
                and cleaned_ik == user.get("device_identity_key")
            ):
                cleaned_dev_ik, dev_dh_pub, dev_sig_pub = cleaned_ik, dh_pub, sig_pub
                cleaned_ik = user.get("identity_key") or cleaned_ik
            else:
                cleaned_dev_ik, dev_dh_pub, dev_sig_pub = cleaned_ik, dh_pub, sig_pub

            cleaned_spk, spk_raw = validate_x25519_public_key(
                payload.signed_prekey, "Signed PreKey"
            )
            cleaned_sig = verify_spk_signature(
                user_id=user["id"],
                spk_id=payload.signed_prekey_id,
                ik_raw_64=dev_dh_pub + dev_sig_pub,
                spk_raw_32=spk_raw,
                signature_b64=payload.signed_prekey_signature,
            )
            validated_cert: list[dict[str, Any]] | None = None
            if calling_device_id > 1 and payload.device_certificate is not None:
                validated_cert = verify_device_certificate_chain(
                    user_id=user["id"],
                    account_identity_key_b64=user.get("identity_key") or cleaned_ik,
                    target_device_id=calling_device_id,
                    target_device_ik_b64=cleaned_dev_ik,
                    certificate=payload.device_certificate,
                    revoked_devices=user.get("revoked_devices", []),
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
            device_id=calling_device_id,
            device_identity_key=cleaned_dev_ik,
            device_certificate=validated_cert,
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

        result["user"]["device_id"] = calling_device_id
        result["user"]["device_name"] = user.get("device_name", "Primary Device")
        result["user"]["device_identity_key"] = cleaned_dev_ik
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
        return db.get_prekey_status(
            user["id"], device_id=int(user.get("device_id", 1))
        )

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
        target_user_id = payload.target_user_id if payload else None
        target_device_id = payload.target_device_id if payload else None

        # Rate-limit bundle claims per (requester, room)
        rate_key = (
            f"prekey_reset:{user['id']}:{room_id}"
            if reason == "session_reset"
            else f"prekey_claim:{user['id']}:{room_id}"
        )
        max_reqs = 5 if reason == "session_reset" else 20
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
            requester_device_id=int(user.get("device_id", 1)),
            target_user_id=target_user_id,
            target_device_id=target_device_id,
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

        for item in res.get("device_opk_counts", []):
            if item["remaining_opks"] < LOW_OPK_THRESHOLD:
                await manager.send_to_device(
                    item["user_id"],
                    int(item["device_id"]),
                    {
                        "type": "prekeys_low",
                        "remaining_opks": item["remaining_opks"],
                        "device_id": int(item["device_id"]),
                    },
                )

        return {
            "bundle": res["bundle"],
            "peer_device_bundles": res.get("peer_device_bundles", []),
            "self_companion_bundles": res.get("self_companion_bundles", []),
        }

    @app.get("/api/session/devices")
    def list_session_devices(
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        current_did = int(user.get("device_id", 1))
        devices = db.list_user_devices(user["id"], current_device_id=current_did)
        fresh = db.get_user_by_id(user["id"]) or user
        return {
            "current_device_id": current_did,
            "max_devices": MAX_DEVICES_PER_USER,
            "devices": devices,
            "revoked_devices": fresh.get("revoked_devices", []),
        }

    async def _handle_device_revocation(
        target_device_id: int,
        payload: DeviceRevokeRequest | None,
        user: dict[str, Any],
    ) -> dict[str, Any]:
        if not rate_limiter.allow(
            f"device_revoke:{user['id']}", max_events=15, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many device revocation requests. Please wait a moment.",
            )
        revoker_did = int(user.get("device_id", 1))
        active_devices = db.list_user_devices(user["id"], current_device_id=revoker_did)
        target_dev = next(
            (d for d in active_devices if int(d["device_id"]) == int(target_device_id)),
            None,
        )
        if not target_dev:
            raise HTTPException(status_code=404, detail="Active device not found.")

        revoked_at_iso = (
            payload.revoked_at.strip()
            if (payload and payload.revoked_at and payload.revoked_at.strip())
            else utc_now_iso()
        )
        cleaned_sig: str | None = None
        if payload and payload.revocation_signature:
            revoker_ik = user.get("device_identity_key") or user.get("identity_key")
            target_ik = target_dev.get("device_identity_key") or user.get("identity_key")
            if not revoker_ik or not target_ik:
                raise HTTPException(
                    status_code=422,
                    detail="Identity keys are required to verify revocation signature.",
                )
            try:
                cleaned_sig = verify_device_revocation_signature(
                    user_id=user["id"],
                    revoker_device_id=revoker_did,
                    revoker_device_ik_b64=revoker_ik,
                    target_device_id=int(target_device_id),
                    target_device_ik_b64=target_ik,
                    revoked_at_iso=revoked_at_iso,
                    signature_b64=payload.revocation_signature,
                )
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        res, err = db.revoke_user_device(
            user_id=user["id"],
            revoker_device_id=revoker_did,
            target_device_id=int(target_device_id),
            revocation_signature=cleaned_sig,
            revoked_at_iso=revoked_at_iso,
        )
        if err == "not_found":
            raise HTTPException(status_code=404, detail="Device not found.")
        if err == "forbidden":
            raise HTTPException(status_code=403, detail="Not authorized to revoke device.")
        if err == "cannot_revoke_last_device":
            raise HTTPException(
                status_code=400,
                detail="Cannot revoke the only remaining active device.",
            )
        assert res is not None

        await manager.send_to_device(
            user["id"],
            int(target_device_id),
            {
                "type": "session_revoked",
                "device_id": int(target_device_id),
                "message": "This device session has been revoked.",
            },
        )
        await manager.disconnect_device(user["id"], int(target_device_id))
        fresh_user = db.get_user_by_id(user["id"])
        if fresh_user:
            await broadcast_user_update_to_rooms(fresh_user)

        return {
            "revoked": True,
            "revoked_device_id": int(target_device_id),
            "revoked_at": res["revoked_at"],
            "devices": res["devices"],
            "revoked_devices": res["revoked_devices"],
        }

    @app.post("/api/session/devices/{target_device_id}/revoke")
    async def revoke_session_device_post(
        target_device_id: int,
        payload: DeviceRevokeRequest | None = None,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await _handle_device_revocation(target_device_id, payload, user)

    @app.delete("/api/session/devices/{target_device_id}")
    async def revoke_session_device_delete(
        target_device_id: int,
        payload: DeviceRevokeRequest | None = None,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await _handle_device_revocation(target_device_id, payload, user)

    @app.post("/api/devices/link/init", status_code=status.HTTP_201_CREATED)
    def init_device_link(
        request: Request,
        payload: DeviceLinkInitRequest,
        x_horizon_access_key: str | None = Header(
            default=None, alias="X-Horizon-Access-Key"
        ),
    ) -> dict[str, Any]:
        if not is_e2ee_v2_enabled():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="E2EE v2 is disabled on this server.",
            )
        client_ip = resolve_client_ip(request)
        if get_server_access_key():
            if not rate_limiter.allow(
                f"access_key_attempt:{client_ip}", max_events=15, window_seconds=60.0
            ):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many access key attempts. Please wait a moment.",
                )
            provided_access_key = x_horizon_access_key or payload.access_key
            if not is_server_access_key_valid(provided_access_key):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Server access key required. Enter the private invite key to join this HorizonChat server.",
                    headers={"X-Horizon-Access-Key-Required": "true"},
                )
        if not rate_limiter.allow(
            f"device_link_init:{client_ip}", max_events=15, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many device link requests. Please wait a moment.",
            )

        try:
            cleaned_eph, _ = validate_x25519_public_key(
                payload.link_ephemeral_pub, "Link Ephemeral Key"
            )
            cleaned_dev_ik, dev_dh, dev_sig = validate_v2_identity_key(
                payload.device_identity_key
            )
            cleaned_spk, spk_raw = validate_x25519_public_key(
                payload.signed_prekey, "Signed PreKey"
            )
            cleaned_sig = verify_spk_signature(
                user_id="device-link",
                spk_id=payload.signed_prekey_id,
                ik_raw_64=dev_dh + dev_sig,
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

        cleaned_name = sanitize_single_line(payload.device_name)[:32] or "Companion Device"
        return db.create_device_link_request(
            device_name=cleaned_name,
            link_ephemeral_pub=cleaned_eph,
            device_identity_key=cleaned_dev_ik,
            registration_id=payload.registration_id,
            signed_prekey_id=payload.signed_prekey_id,
            signed_prekey=cleaned_spk,
            signed_prekey_signature=cleaned_sig,
            one_time_prekeys=validated_opks,
        )

    @app.get("/api/devices/link/{link_id}")
    def get_device_link_details(
        link_id: str,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not rate_limiter.allow(
            f"device_link_get:{user['id']}", max_events=30, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many link lookup requests. Please wait a moment.",
            )
        res, err = db.get_device_link_request_for_approval(link_id, user["id"])
        if err == "not_found":
            raise HTTPException(status_code=404, detail="Device link request not found.")
        if err == "expired":
            raise HTTPException(status_code=410, detail="Device link request has expired.")
        if err == "already_approved":
            raise HTTPException(
                status_code=409, detail="Device link request was already approved."
            )
        if err == "max_devices_reached":
            raise HTTPException(
                status_code=409,
                detail=f"Maximum of {MAX_DEVICES_PER_USER} active devices reached. Revoke an old device first.",
            )
        assert res is not None
        return res

    async def _handle_device_link_approve(
        resolved_link_id: str,
        payload: DeviceLinkApproveRequest,
        user: dict[str, Any],
    ) -> dict[str, Any]:
        if not rate_limiter.allow(
            f"device_link_approve:{user['id']}", max_events=15, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many device link approvals. Please wait a moment.",
            )
        account_ik = user.get("identity_key")
        if not account_ik:
            raise HTTPException(
                status_code=400,
                detail="Approving account must have an active E2EE v2 identity key.",
            )

        info, err = db.get_device_link_request_for_approval(resolved_link_id, user["id"])
        if err == "not_found":
            raise HTTPException(status_code=404, detail="Device link request not found.")
        if err == "expired":
            raise HTTPException(status_code=410, detail="Device link request has expired.")
        if err == "already_approved":
            raise HTTPException(
                status_code=409, detail="Device link request was already approved."
            )
        if err == "max_devices_reached":
            raise HTTPException(
                status_code=409,
                detail=f"Maximum of {MAX_DEVICES_PER_USER} active devices reached.",
            )
        assert info is not None

        cleaned_approver_eph: str | None = None
        try:
            if payload.approver_ephemeral_pub:
                cleaned_approver_eph, _ = validate_x25519_public_key(
                    payload.approver_ephemeral_pub, "Approver Ephemeral Key"
                )
            validated_cert = verify_device_certificate_chain(
                user_id=user["id"],
                account_identity_key_b64=account_ik,
                target_device_id=payload.assigned_device_id,
                target_device_ik_b64=info["device_identity_key"],
                certificate=payload.device_certificate,
                revoked_devices=user.get("revoked_devices", []),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        res, app_err = db.approve_device_link_request(
            link_id=resolved_link_id,
            approver_user_id=user["id"],
            approver_device_id=int(user.get("device_id", 1)),
            assigned_device_id=payload.assigned_device_id,
            device_certificate=validated_cert,
            approver_ephemeral_pub=cleaned_approver_eph,
            encrypted_sync_payload=payload.encrypted_sync_payload,
        )
        if app_err == "device_id_mismatch":
            raise HTTPException(
                status_code=409,
                detail="Assigned device_id does not match candidate_device_id.",
            )
        if app_err == "max_devices_reached":
            raise HTTPException(
                status_code=409,
                detail=f"Maximum of {MAX_DEVICES_PER_USER} active devices reached.",
            )
        if app_err == "already_approved":
            raise HTTPException(
                status_code=409, detail="Device link request was already approved."
            )
        if app_err or res is None:
            raise HTTPException(status_code=400, detail="Could not approve device link.")
        return res

    @app.post("/api/devices/link/approve")
    async def approve_device_link_body(
        payload: DeviceLinkApproveRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not payload.link_id:
            raise HTTPException(status_code=422, detail="link_id is required.")
        return await _handle_device_link_approve(payload.link_id, payload, user)

    @app.post("/api/devices/link/{link_id}/approve")
    async def approve_device_link_path(
        link_id: str,
        payload: DeviceLinkApproveRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        return await _handle_device_link_approve(link_id, payload, user)

    async def _handle_device_link_complete(
        resolved_link_id: str,
        payload: DeviceLinkCompleteRequest,
        request: Request,
    ) -> dict[str, Any]:
        client_ip = resolve_client_ip(request)
        if not rate_limiter.allow(
            f"device_link_complete:{client_ip}", max_events=60, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many link completion attempts. Please wait a moment.",
            )

        res, err = db.complete_device_link_request(resolved_link_id, payload.link_token)
        if err == "not_found":
            raise HTTPException(status_code=404, detail="Device link request not found.")
        if err == "unauthorized":
            raise HTTPException(status_code=401, detail="Invalid device link token.")
        if err == "expired":
            raise HTTPException(status_code=410, detail="Device link request has expired.")
        if err == "pending_approval":
            raise HTTPException(
                status_code=202,
                detail="Waiting for approval from an active trusted device.",
            )
        if err == "max_devices_reached":
            raise HTTPException(
                status_code=409,
                detail=f"Maximum of {MAX_DEVICES_PER_USER} active devices reached.",
            )
        assert res is not None

        res["user"]["device_certificate"] = res["device_certificate"]
        await broadcast_user_update_to_rooms(res["user"])

        return {
            "user": serialize_user(res["user"]),
            "device_id": res["device_id"],
            "device_name": res["device_name"],
            "session_token": res["session_token"],
            "device_certificate": res["device_certificate"],
            "approver_ephemeral_pub": res["approver_ephemeral_pub"],
            "encrypted_sync_payload": res["encrypted_sync_payload"],
            "avatars": AVATAR_PRESETS,
        }

    @app.post("/api/devices/link/complete")
    async def complete_device_link_body(
        request: Request,
        payload: DeviceLinkCompleteRequest,
    ) -> dict[str, Any]:
        if not payload.link_id:
            raise HTTPException(status_code=422, detail="link_id is required.")
        return await _handle_device_link_complete(payload.link_id, payload, request)

    @app.post("/api/devices/link/{link_id}/complete")
    async def complete_device_link_path(
        link_id: str,
        request: Request,
        payload: DeviceLinkCompleteRequest,
    ) -> dict[str, Any]:
        return await _handle_device_link_complete(link_id, payload, request)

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

    @app.delete("/api/rooms/{room_id}")
    async def delete_room_for_me(
        room_id: str,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        if not rate_limiter.allow(
            f"rest_delete_room:{user['id']}", max_events=20, window_seconds=60.0
        ):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Conversation deletion rate limit exceeded. Please wait a moment.",
            )
        cleared_before_seq, err = db.delete_conversation_for_user(room_id, user["id"])
        if err == "not_found":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Room not found.",
            )
        if err == "forbidden":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not a member of this room.",
            )
        await manager.send_to_user(
            user["id"],
            {
                "type": "conversation_deleted",
                "room_id": room_id,
                "cleared_before_seq": cleared_before_seq,
            },
        )
        return {
            "deleted": True,
            "room_id": room_id,
            "cleared_before_seq": cleared_before_seq,
        }

    @app.post("/api/rooms/join")
    async def join_room(
        request: Request,
        payload: RoomJoinRequest,
        user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        client_ip = resolve_client_ip(request)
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
                        "devices": user.get("devices", []),
                        "revoked_devices": user.get("revoked_devices", []),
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
            room_id,
            limit=limit,
            after_seq=after_seq,
            before_seq=before_seq,
            user_id=user["id"],
        )
        sync_state = db.get_room_deletion_sync_state(room_id, user["id"])
        return {
            "messages": messages,
            "has_more": has_more,
            "cleared_before_seq": sync_state["cleared_before_seq"],
            "deleted_for_me_ids": sync_state["deleted_for_me_ids"],
            "deleted_for_everyone_ids": sync_state["deleted_for_everyone_ids"],
        }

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
            (
                validated_envelope,
                _,
                v2_uid,
                used_opk_id,
                used_device_opks,
            ) = parse_and_validate_e2ee_envelope_ex(payload.content, is_media=True)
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
            sender_device_id=int(user.get("device_id", 1)),
            used_device_opks=used_device_opks,
        )

        await manager.broadcast_to_room(
            room_id,
            {
                "type": "message",
                "room_id": room_id,
                "message": saved,
            },
        )
        await dispatch_offline_push_notifications(
            room_id=room_id,
            sender_id=user["id"],
            message_id=saved["id"],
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
            (
                validated_envelope,
                _,
                v2_uid,
                used_opk_id,
                used_device_opks,
            ) = parse_and_validate_e2ee_envelope_ex(payload.content, is_media=True)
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
            sender_device_id=int(user.get("device_id", 1)),
            used_device_opks=used_device_opks,
        )

        await manager.broadcast_to_room(
            room_id,
            {
                "type": "message",
                "room_id": room_id,
                "message": saved,
            },
        )
        await dispatch_offline_push_notifications(
            room_id=room_id,
            sender_id=user["id"],
            message_id=saved["id"],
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
        scope: Literal["everyone", "me"] = Query(default="everyone"),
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

        if scope == "me":
            err = db.delete_message_for_user(room_id, message_id, user["id"])
            if err == "not_found":
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Message not found.",
                )
            if err == "forbidden":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="You are not a member of this room.",
                )
            await manager.send_to_user(
                user["id"],
                {
                    "type": "message_deleted",
                    "scope": "me",
                    "room_id": room_id,
                    "message_id": message_id,
                },
            )
            return {"deleted": True, "message_id": message_id, "scope": "me"}

        deleted_at, err = db.delete_message_for_everyone(
            room_id, message_id, user["id"]
        )
        if err == "not_found":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Message not found.",
            )
        if err == "forbidden":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the original sender can delete a message for everyone.",
            )

        delete_event = {
            "type": "message_deleted",
            "scope": "everyone",
            "room_id": room_id,
            "message_id": message_id,
            "deleted_at": deleted_at,
        }
        await manager.broadcast_to_room(room_id, delete_event)
        for member in db.get_room_members(room_id):
            await manager.send_to_user(
                member["id"], delete_event, exclude_room_id=room_id
            )
        return {
            "deleted": True,
            "message_id": message_id,
            "scope": "everyone",
            "deleted_at": deleted_at,
        }

    async def dispatch_incoming_call_push_notifications(
        room_id: str,
        caller_id: str,
    ) -> int:
        """Send content-free 'Incoming voice call' push alerts to offline devices of the callee."""
        fcm_ready = fcm_notifier.is_configured()
        web_ready = web_push_notifier.is_configured()
        if not fcm_ready and not web_ready:
            return 0

        notified_devices: set[tuple[str, int]] = set()
        sent_count = 0

        if fcm_ready:
            fcm_targets = db.get_room_recipient_push_targets(room_id, caller_id)
            for target in fcm_targets:
                t_uid = str(target["user_id"])
                t_did = int(target["device_id"])
                if manager.has_active_device_socket(t_uid, t_did):
                    continue
                notified_devices.add((t_uid, t_did))
                outcome = await fcm_notifier.send_incoming_call_push(target["fcm_token"])
                if outcome == "sent":
                    sent_count += 1
                elif outcome == "unregistered":
                    db.delete_push_token_by_value(target["fcm_token"])

        if web_ready:
            web_targets = db.get_room_recipient_web_push_targets(room_id, caller_id)
            for target in web_targets:
                t_uid = str(target["user_id"])
                t_did = int(target["device_id"])
                if (t_uid, t_did) in notified_devices or manager.has_active_device_socket(t_uid, t_did):
                    continue
                notified_devices.add((t_uid, t_did))
                outcome = await web_push_notifier.send_incoming_call_push(target)
                if outcome == "sent":
                    sent_count += 1
                elif outcome == "unregistered":
                    db.delete_web_push_subscription_by_endpoint(target["endpoint"])

        return sent_count

    async def persist_and_broadcast_call_history(
        session: Any, reason: str
    ) -> dict[str, Any] | None:
        """
        Persist a single deduplicated call-history entry in SQLite for the room and
        broadcast it to active room sockets so both participants stay synchronized.
        """
        ended_at = utc_now_iso()
        history_payload = session.build_call_history_payload(reason, ended_at)
        try:
            msg, created = db.create_call_history_message(
                room_id=session.room_id,
                caller_id=session.caller_id,
                call_id=session.call_id,
                payload_json=json.dumps(history_payload, separators=(",", ":")),
                created_at_iso=ended_at,
            )
        except Exception as exc:
            logger.warning("Failed to persist call history for %s: %s", session.call_id, exc)
            return None
        if msg and created:
            msg_event = {
                "type": "message",
                "room_id": session.room_id,
                "message": msg,
            }
            await manager.broadcast_to_room(session.room_id, msg_event)
            for participant_id in (session.caller_id, session.callee_id):
                await manager.send_to_user(
                    participant_id, msg_event, exclude_room_id=session.room_id
                )
        return msg

    async def notify_expired_ringing_calls() -> None:
        expired = call_manager.prune_expired_ringing()
        for session in expired:
            cancel_call_disconnect_timers(session)
            history_msg = await persist_and_broadcast_call_history(session, "no_answer")
            payload: dict[str, Any] = {
                "type": "call_ended",
                "call_id": session.call_id,
                "room_id": session.room_id,
                "reason": "no_answer",
            }
            if history_msg:
                payload["history_message"] = history_msg
            if manager.has_active_device_socket(session.caller_id, session.caller_device_id):
                await manager.send_call_event_to_device(
                    session.caller_id, session.caller_device_id, payload
                )
            else:
                call_manager.record_ended_for_device(
                    session.caller_id, session.caller_device_id, payload
                )
            await manager.send_call_event_to_user(session.callee_id, payload)

    async def handle_call_signal_event(
        websocket: WebSocket,
        user: dict[str, Any],
        data: dict[str, Any],
        *,
        default_room_id: str | None = None,
    ) -> bool:
        """
        Handle authenticated WebRTC 1-to-1 call signaling events.
        Returns True if msg_type was a call event (handled), False otherwise.
        """
        msg_type = data.get("type")
        if msg_type not in (
            "call_invite",
            "call_accept",
            "call_reject",
            "call_cancel",
            "call_offer",
            "call_answer",
            "call_ice",
            "call_screen_state",
            "call_screen_pause_state",
            "call_end",
        ):
            return False

        await notify_expired_ringing_calls()
        user_id = str(user["id"])
        device_id = int(user.get("device_id", 1))

        # Higher rate cap for trickle ICE candidates; tighter cap for call lifecycle events
        is_ice = msg_type == "call_ice"
        if not rate_limiter.allow(
            f"ws_call_{'ice' if is_ice else 'ctrl'}:{user_id}",
            max_events=200 if is_ice else 40,
            window_seconds=10.0,
        ):
            await websocket.send_json(
                {"type": "error", "message": "Call signaling rate limit exceeded."}
            )
            return True

        if msg_type == "call_invite":
            raw_room_id = data.get("room_id") or default_room_id
            if not isinstance(raw_room_id, str) or not raw_room_id.strip():
                await websocket.send_json(
                    {"type": "error", "message": "Valid room_id is required to start a call."}
                )
                return True
            target_room_id = raw_room_id.strip()
            if not db.is_room_member(target_room_id, user_id):
                await websocket.send_json(
                    {"type": "error", "message": "You are not authorized to call in this conversation."}
                )
                return True

            members = db.get_room_members(target_room_id)
            peer = next((m for m in members if str(m["id"]) != user_id), None)
            if not peer:
                await websocket.send_json(
                    {"type": "error", "message": "No other participant has joined this conversation yet."}
                )
                return True

            caller_record = db.get_user_by_id(user_id) or user
            session, err = call_manager.create_invite(
                room_id=target_room_id,
                caller=caller_record,
                caller_device_id=device_id,
                callee=peer,
                created_at_iso=utc_now_iso(),
            )
            if err == "glare_accepted" and session:
                accepted_payload = {
                    "type": "call_accepted",
                    "call_id": session.call_id,
                    "room_id": session.room_id,
                    "call": session.to_public_dict(),
                }
                await websocket.send_json(accepted_payload)
                await manager.send_call_event_to_device(
                    session.caller_id, session.caller_device_id, accepted_payload
                )
                await manager.send_call_event_to_user(
                    session.callee_id,
                    {
                        "type": "call_answered_elsewhere",
                        "call_id": session.call_id,
                        "room_id": session.room_id,
                    },
                    exclude_device_id=device_id,
                )
                return True
            if err == "caller_busy":
                await websocket.send_json(
                    {"type": "call_busy", "room_id": target_room_id, "reason": "caller_busy"}
                )
                return True
            if err == "callee_busy":
                await websocket.send_json(
                    {"type": "call_busy", "room_id": target_room_id, "reason": "callee_busy"}
                )
                return True
            if err or not session:
                await websocket.send_json(
                    {"type": "error", "message": "Unable to start call."}
                )
                return True

            await websocket.send_json(
                {
                    "type": "call_ringing",
                    "call": session.to_public_dict(),
                }
            )
            await manager.send_call_event_to_user(
                session.callee_id,
                {
                    "type": "call_incoming",
                    "call": session.to_public_dict(),
                },
            )
            await dispatch_incoming_call_push_notifications(
                room_id=target_room_id,
                caller_id=user_id,
            )
            return True

        raw_call_id = data.get("call_id")
        if not isinstance(raw_call_id, str) or not raw_call_id.strip():
            await websocket.send_json(
                {"type": "error", "message": "Valid call_id is required."}
            )
            return True
        call_id = raw_call_id.strip()

        if msg_type == "call_accept":
            existing = call_manager.get_call(call_id)
            if not existing:
                await websocket.send_json(
                    {"type": "call_ended", "call_id": call_id, "reason": "not_found"}
                )
                return True
            if existing.callee_id != user_id:
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to accept this call."}
                )
                return True
            if not db.is_room_member(existing.room_id, user_id):
                revoked_session, _ = call_manager.reject_call(call_id, user_id)
                if revoked_session:
                    await manager.send_call_event_to_device(
                        revoked_session.caller_id,
                        revoked_session.caller_device_id,
                        {
                            "type": "call_ended",
                            "call_id": revoked_session.call_id,
                            "room_id": revoked_session.room_id,
                            "reason": "declined",
                        },
                    )
                await websocket.send_json(
                    {"type": "error", "message": "You are not a member of this conversation."}
                )
                return True

            session, err = call_manager.accept_call(
                call_id, user_id, device_id, answered_at_iso=utc_now_iso()
            )
            if err == "not_found":
                await websocket.send_json(
                    {"type": "call_ended", "call_id": call_id, "reason": "not_found"}
                )
                return True
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to accept this call."}
                )
                return True
            if err or not session:
                await websocket.send_json(
                    {"type": "error", "message": "Call is no longer ringing."}
                )
                return True

            accepted_payload = {
                "type": "call_accepted",
                "call_id": session.call_id,
                "room_id": session.room_id,
                "call": session.to_public_dict(),
            }
            await websocket.send_json(accepted_payload)
            await manager.send_call_event_to_device(
                session.caller_id, session.caller_device_id, accepted_payload
            )
            await manager.send_call_event_to_user(
                session.callee_id,
                {
                    "type": "call_answered_elsewhere",
                    "call_id": session.call_id,
                    "room_id": session.room_id,
                },
                exclude_device_id=device_id,
            )
            return True

        if msg_type == "call_reject":
            session, err = call_manager.reject_call(call_id, user_id)
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to reject this call."}
                )
                return True
            if err or not session:
                await websocket.send_json(
                    {"type": "call_ended", "call_id": call_id, "reason": "not_found"}
                )
                return True

            cancel_call_disconnect_timers(session)
            reason = "declined"
            raw_reason = data.get("reason")
            if isinstance(raw_reason, str) and raw_reason.strip() in ("declined", "busy"):
                reason = raw_reason.strip()

            history_msg = await persist_and_broadcast_call_history(session, reason)
            ended_payload: dict[str, Any] = {
                "type": "call_ended",
                "call_id": session.call_id,
                "room_id": session.room_id,
                "reason": reason,
                "ended_by": user_id,
            }
            if history_msg:
                ended_payload["history_message"] = history_msg
            if manager.has_active_device_socket(session.caller_id, session.caller_device_id):
                await manager.send_call_event_to_device(
                    session.caller_id, session.caller_device_id, ended_payload
                )
            else:
                call_manager.record_ended_for_device(
                    session.caller_id, session.caller_device_id, ended_payload
                )
            await manager.send_call_event_to_user(session.callee_id, ended_payload)
            return True

        if msg_type == "call_cancel":
            session, err = call_manager.cancel_call(call_id, user_id, device_id)
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to cancel this call."}
                )
                return True
            if err or not session:
                await websocket.send_json(
                    {"type": "call_ended", "call_id": call_id, "reason": "not_found"}
                )
                return True

            cancel_call_disconnect_timers(session)
            history_msg = await persist_and_broadcast_call_history(session, "cancelled")
            ended_payload = {
                "type": "call_ended",
                "call_id": session.call_id,
                "room_id": session.room_id,
                "reason": "cancelled",
                "ended_by": user_id,
            }
            if history_msg:
                ended_payload["history_message"] = history_msg
            await websocket.send_json(ended_payload)
            await manager.send_call_event_to_user(session.callee_id, ended_payload)
            return True

        if msg_type == "call_end":
            session, err = call_manager.end_call(call_id, user_id, device_id)
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to end this call."}
                )
                return True
            if err or not session:
                await websocket.send_json(
                    {"type": "call_ended", "call_id": call_id, "reason": "ended"}
                )
                return True

            cancel_call_disconnect_timers(session)
            raw_reason = data.get("reason")
            reason = (
                raw_reason.strip()
                if isinstance(raw_reason, str)
                and raw_reason.strip() in ("hangup", "failed", "timeout", "declined", "cancelled")
                else "hangup"
            )
            history_msg = await persist_and_broadcast_call_history(session, reason)
            ended_payload = {
                "type": "call_ended",
                "call_id": session.call_id,
                "room_id": session.room_id,
                "reason": reason,
                "ended_by": user_id,
            }
            if history_msg:
                ended_payload["history_message"] = history_msg
            if manager.has_active_device_socket(session.caller_id, session.caller_device_id):
                await manager.send_call_event_to_device(
                    session.caller_id, session.caller_device_id, ended_payload
                )
            else:
                call_manager.record_ended_for_device(
                    session.caller_id, session.caller_device_id, ended_payload
                )
            if session.callee_device_id is not None:
                if manager.has_active_device_socket(session.callee_id, session.callee_device_id):
                    await manager.send_call_event_to_device(
                        session.callee_id, session.callee_device_id, ended_payload
                    )
                else:
                    call_manager.record_ended_for_device(
                        session.callee_id, session.callee_device_id, ended_payload
                    )
            else:
                await manager.send_call_event_to_user(session.callee_id, ended_payload)
            return True

        if msg_type in ("call_offer", "call_answer"):
            session, err = call_manager.authorize_media_signal(call_id, user_id, device_id)
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to signal on this call."}
                )
                return True
            if err or not session:
                await websocket.send_json(
                    {"type": "call_ended", "call_id": call_id, "reason": "not_found"}
                )
                return True
            if not db.is_room_member(session.room_id, user_id):
                await websocket.send_json(
                    {"type": "error", "message": "You are not a member of this conversation."}
                )
                return True

            expected = "offer" if msg_type == "call_offer" else "answer"
            peer_uid, peer_did = session.peer_endpoint_for(user_id)
            if peer_did is None:
                await websocket.send_json(
                    {"type": "error", "message": "Call peer device is not bound yet."}
                )
                return True
            sender_is_sharing = session.screen_share_owner_id == user_id
            peer_is_sharing = session.screen_share_owner_id == peer_uid
            allow_video_mline = (session.screen_share_owner_id is not None) or session.has_video_mline
            valid_sdp, sdp_err = validate_sdp_payload(
                data.get("sdp"),
                expected_type=expected,
                allow_video_mline=allow_video_mline,
                allow_video_send=sender_is_sharing,
                allow_video_recv=peer_is_sharing,
            )
            if sdp_err or not valid_sdp:
                await websocket.send_json(
                    {"type": "error", "message": sdp_err or "Invalid SDP payload."}
                )
                return True

            await manager.send_call_event_to_device(
                peer_uid,
                peer_did,
                {
                    "type": msg_type,
                    "call_id": session.call_id,
                    "room_id": session.room_id,
                    "from_user_id": user_id,
                    "sdp": valid_sdp,
                    # Strictly derive forwarded screen_share flag from authoritative server state
                    "screen_share": sender_is_sharing,
                    "renegotiate": bool(data.get("renegotiate")),
                },
            )
            return True

        if msg_type == "call_ice":
            session, err = call_manager.authorize_media_signal(call_id, user_id, device_id)
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to send ICE candidates on this call."}
                )
                return True
            if err or not session:
                return True
            if not db.is_room_member(session.room_id, user_id):
                await websocket.send_json(
                    {"type": "error", "message": "You are not a member of this conversation."}
                )
                return True
            valid_cand, cand_err = validate_ice_candidate_payload(data.get("candidate"))
            if cand_err or not valid_cand:
                await websocket.send_json(
                    {"type": "error", "message": cand_err or "Invalid ICE candidate."}
                )
                return True
            peer_uid, peer_did = session.peer_endpoint_for(user_id)
            if peer_did is not None:
                await manager.send_call_event_to_device(
                    peer_uid,
                    peer_did,
                    {
                        "type": "call_ice",
                        "call_id": session.call_id,
                        "room_id": session.room_id,
                        "from_user_id": user_id,
                        "candidate": valid_cand,
                    },
                )
            return True

        if msg_type == "call_screen_state":
            sharing = bool(data.get("sharing"))
            existing_screen = call_manager.get_call(call_id)
            if existing_screen and not db.is_room_member(existing_screen.room_id, user_id):
                await websocket.send_json(
                    {"type": "error", "message": "You are not a member of this conversation."}
                )
                return True
            session, err = call_manager.set_screen_share_state(
                call_id, user_id, device_id, sharing
            )
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to update screen sharing state."}
                )
                return True
            if err == "screen_share_busy" and session:
                await websocket.send_json(
                    {
                        "type": "call_screen_state_rejected",
                        "call_id": session.call_id,
                        "room_id": session.room_id,
                        "action": "start",
                        "reason": "already_active",
                        "owner_user_id": session.screen_share_owner_id,
                        "message": "Another participant is already sharing their screen.",
                    }
                )
                return True
            if err == "not_screen_share_owner" and session:
                await websocket.send_json(
                    {
                        "type": "call_screen_state_rejected",
                        "call_id": session.call_id,
                        "room_id": session.room_id,
                        "action": "stop",
                        "reason": "not_owner",
                        "owner_user_id": session.screen_share_owner_id,
                        "message": "Only the participant who started screen sharing can stop it.",
                    }
                )
                return True
            if err == "no_active_screen_share" or err or not session:
                return True
            peer_uid, peer_did = session.peer_endpoint_for(user_id)
            if peer_did is not None:
                await manager.send_call_event_to_device(
                    peer_uid,
                    peer_did,
                    {
                        "type": "call_screen_state",
                        "call_id": session.call_id,
                        "room_id": session.room_id,
                        "from_user_id": user_id,
                        "owner_user_id": session.screen_share_owner_id,
                        "sharing": sharing,
                    },
                )
            return True

        if msg_type == "call_screen_pause_state":
            paused = bool(data.get("paused"))
            existing_pause = call_manager.get_call(call_id)
            if existing_pause and not db.is_room_member(existing_pause.room_id, user_id):
                await websocket.send_json(
                    {"type": "error", "message": "You are not a member of this conversation."}
                )
                return True
            session, err = call_manager.set_screen_share_viewer_paused(
                call_id, user_id, device_id, paused
            )
            if err == "forbidden":
                await websocket.send_json(
                    {"type": "error", "message": "Not authorized to update screen viewing pause state."}
                )
                return True
            if err or not session:
                return True
            peer_uid, peer_did = session.peer_endpoint_for(user_id)
            if peer_did is not None:
                await manager.send_call_event_to_device(
                    peer_uid,
                    peer_did,
                    {
                        "type": "call_screen_pause_state",
                        "call_id": session.call_id,
                        "room_id": session.room_id,
                        "from_user_id": user_id,
                        "owner_user_id": session.screen_share_owner_id,
                        "paused": paused,
                    },
                )
            return True

        return False

    def cancel_pending_device_disconnect(user_id: str, device_id: int) -> None:
        task = pending_disconnect_tasks.pop((user_id, int(device_id)), None)
        if task and not task.done():
            task.cancel()

    def cancel_call_disconnect_timers(session: Any) -> None:
        cancel_pending_device_disconnect(session.caller_id, session.caller_device_id)
        if session.callee_device_id is not None:
            cancel_pending_device_disconnect(session.callee_id, session.callee_device_id)

    async def finalize_device_disconnect(
        user_id: str,
        device_id: int,
        *,
        expected_call_id: str | None = None,
    ) -> None:
        if manager.has_active_device_socket(user_id, device_id):
            return
        ended_session = call_manager.handle_device_disconnect(
            user_id, device_id, expected_call_id=expected_call_id
        )
        if not ended_session:
            return
        cancel_call_disconnect_timers(ended_session)
        history_msg = await persist_and_broadcast_call_history(
            ended_session, "peer_disconnected"
        )
        ended_payload: dict[str, Any] = {
            "type": "call_ended",
            "call_id": ended_session.call_id,
            "room_id": ended_session.room_id,
            "reason": "peer_disconnected",
            "ended_by": user_id,
        }
        if history_msg:
            ended_payload["history_message"] = history_msg
        # Notify the disconnected device too as soon as it reconnects so it never stays stuck in reconnecting
        call_manager.record_ended_for_device(user_id, device_id, ended_payload)
        peer_uid, peer_did = ended_session.peer_endpoint_for(user_id)
        if peer_did is not None:
            if manager.has_active_device_socket(peer_uid, peer_did):
                await manager.send_call_event_to_device(peer_uid, peer_did, ended_payload)
            else:
                call_manager.record_ended_for_device(peer_uid, peer_did, ended_payload)
        else:
            await manager.send_call_event_to_user(peer_uid, ended_payload)

    async def cleanup_call_if_device_offline(user_id: str, device_id: int) -> None:
        if manager.has_active_device_socket(user_id, device_id):
            return
        session = call_manager.get_active_call_for_user(user_id)
        if not session:
            return
        did = int(device_id)
        target_call_id = session.call_id
        # If caller drops while still ringing, stop ringing callee immediately.
        if session.state == "ringing" and session.caller_id == user_id and session.caller_device_id == did:
            await finalize_device_disconnect(user_id, did, expected_call_id=target_call_id)
            return
        # For active calls, allow a reconnect grace period (default 25s > client 18s ICE window)
        # so Wi-Fi <-> cellular handoff can reconnect /ws/user and complete WebRTC ICE restart.
        if session.state == "active" and session.is_bound_endpoint(user_id, did):
            if active_disconnect_grace_seconds <= 0.0:
                await finalize_device_disconnect(user_id, did, expected_call_id=target_call_id)
                return
            key = (user_id, did)
            cancel_pending_device_disconnect(user_id, did)

            async def _delayed_cleanup() -> None:
                try:
                    await asyncio.sleep(active_disconnect_grace_seconds)
                    if pending_disconnect_tasks.get(key) is asyncio.current_task():
                        pending_disconnect_tasks.pop(key, None)
                    await finalize_device_disconnect(
                        user_id, did, expected_call_id=target_call_id
                    )
                except asyncio.CancelledError:
                    return

            pending_disconnect_tasks[key] = asyncio.create_task(_delayed_cleanup())

    @app.websocket("/ws/user")
    async def websocket_user_endpoint(
        websocket: WebSocket,
        token: str | None = Query(default=None),
    ) -> None:
        """
        Authenticated user-level signaling WebSocket so incoming 1-to-1 calls ring
        immediately even when the recipient is on Home or viewing another conversation.
        """
        origin = websocket.headers.get("origin")
        require_ws_origin = (
            os.environ.get("HORIZON_ENV", "").strip().lower() == "production"
            or os.environ.get("HORIZON_REQUIRE_WS_ORIGIN", "").strip().lower()
            in ("1", "true", "yes", "on")
        )
        if require_ws_origin and (not origin or origin == "http://testserver"):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        if origin and origin != "http://testserver":
            allowed_origins = [o.rstrip("/") for o in get_allowed_origins()]
            if origin.rstrip("/") not in allowed_origins:
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

        client_ip = resolve_client_ip(websocket)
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

        user_id = str(user["id"])
        device_id = int(user.get("device_id", 1))
        cancel_pending_device_disconnect(user_id, device_id)
        await manager.connect_user(
            websocket,
            user_id,
            subprotocol=subprotocol,
            device_id=device_id,
        )

        # Deliver any missed call_ended events for calls terminated while this device was offline.
        for missed_ended in call_manager.consume_ended_for_device(user_id, device_id):
            try:
                await websocket.send_json(missed_ended)
            except Exception:
                break

        # If a ringing call is already waiting for this user (e.g. opened from push notification), deliver it immediately.
        pending = call_manager.get_active_call_for_user(user_id)
        if pending and pending.state == "ringing" and pending.callee_id == user_id:
            try:
                await websocket.send_json(
                    {
                        "type": "call_incoming",
                        "call": pending.to_public_dict(),
                    }
                )
            except Exception:
                pass

        try:
            while True:
                raw_text = await websocket.receive_text()
                if len(raw_text) > 80_000:
                    await websocket.send_json(
                        {"type": "error", "message": "Signaling frame exceeds maximum size."}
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
                    continue
                if data.get("type") == "ping":
                    await websocket.send_json({"type": "pong"})
                    continue
                handled = await handle_call_signal_event(websocket, user, data)
                if not handled:
                    await websocket.send_json(
                        {"type": "error", "message": "Unsupported signaling event type."}
                    )
        except WebSocketDisconnect:
            pass
        finally:
            manager.disconnect_user_socket(user_id, websocket)
            await cleanup_call_if_device_offline(user_id, device_id)

    @app.websocket("/ws/{room_id}")
    async def websocket_room_endpoint(
        websocket: WebSocket,
        room_id: str,
        token: str | None = Query(default=None),
    ) -> None:
        origin = websocket.headers.get("origin")
        require_ws_origin = (
            os.environ.get("HORIZON_ENV", "").strip().lower() == "production"
            or os.environ.get("HORIZON_REQUIRE_WS_ORIGIN", "").strip().lower()
            in ("1", "true", "yes", "on")
        )
        if require_ws_origin and (not origin or origin == "http://testserver"):
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
            return
        if origin and origin != "http://testserver":
            allowed_origins = [o.rstrip("/") for o in get_allowed_origins()]
            if origin.rstrip("/") not in allowed_origins:
                await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
                return

        client_ip = resolve_client_ip(websocket)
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

        cancel_pending_device_disconnect(str(user["id"]), int(user.get("device_id", 1)))
        await manager.connect(
            room_id,
            websocket,
            user["id"],
            subprotocol=subprotocol,
            device_id=int(user.get("device_id", 1)),
        )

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

                max_ws_chars = (
                    MAX_MULTI_DEVICE_WS_FRAME_CHARS
                    if "e2ee:v2:m:" in raw_text
                    else MAX_WS_FRAME_CHARS
                )
                if len(raw_text) > max_ws_chars:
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
                    raw_scope = data.get("scope", "everyone")
                    if raw_scope not in ("me", "everyone"):
                        await websocket.send_json(
                            {"type": "error", "message": "Invalid deletion scope."}
                        )
                        continue
                    clean_msg_id = target_msg_id.strip()
                    if raw_scope == "me":
                        err = db.delete_message_for_user(
                            room_id, clean_msg_id, user["id"]
                        )
                        if err == "forbidden":
                            await websocket.send_json(
                                {
                                    "type": "error",
                                    "message": "You are not a member of this room.",
                                }
                            )
                            continue
                        if err == "not_found":
                            await websocket.send_json(
                                {"type": "error", "message": "Message not found."}
                            )
                            continue
                        await manager.send_to_user(
                            user["id"],
                            {
                                "type": "message_deleted",
                                "scope": "me",
                                "room_id": room_id,
                                "message_id": clean_msg_id,
                            },
                        )
                    else:
                        deleted_at, err = db.delete_message_for_everyone(
                            room_id, clean_msg_id, user["id"]
                        )
                        if err == "forbidden":
                            await websocket.send_json(
                                {
                                    "type": "error",
                                    "message": "Only the original sender can delete a message for everyone.",
                                }
                            )
                            continue
                        if err == "not_found":
                            await websocket.send_json(
                                {"type": "error", "message": "Message not found."}
                            )
                            continue
                        delete_event = {
                            "type": "message_deleted",
                            "scope": "everyone",
                            "room_id": room_id,
                            "message_id": clean_msg_id,
                            "deleted_at": deleted_at,
                        }
                        await manager.broadcast_to_room(room_id, delete_event)
                        for member in db.get_room_members(room_id):
                            await manager.send_to_user(
                                member["id"], delete_event, exclude_room_id=room_id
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

                    max_text_chars = (
                        MAX_MULTI_DEVICE_ENCRYPTED_TEXT_CHARS
                        if cleaned_content.startswith("e2ee:v2:m:")
                        else MAX_ENCRYPTED_TEXT_CHARS
                    )
                    if len(cleaned_content) > max_text_chars:
                        await websocket.send_json(
                            {
                                "type": "error",
                                "message": "Message content exceeds maximum allowed length.",
                            }
                        )
                        continue

                    v2_uid: str | None = None
                    used_opk_id: int | None = None
                    used_device_opks: list[tuple[str, int, int]] = []
                    if cleaned_content.startswith(("e2ee:v1:", "e2ee:v2:")):
                        try:
                            (
                                cleaned_content,
                                _,
                                v2_uid,
                                used_opk_id,
                                used_device_opks,
                            ) = parse_and_validate_e2ee_envelope_ex(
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
                        sender_device_id=int(user.get("device_id", 1)),
                        used_device_opks=used_device_opks,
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
                    await dispatch_offline_push_notifications(
                        room_id=room_id,
                        sender_id=user["id"],
                        message_id=saved["id"],
                    )
                else:
                    if await handle_call_signal_event(
                        websocket, user, data, default_room_id=room_id
                    ):
                        continue
                    await websocket.send_json(
                        {"type": "error", "message": "Unsupported event type."}
                    )

        except WebSocketDisconnect:
            pass
        finally:
            manager.disconnect(room_id, websocket)
            await cleanup_call_if_device_offline(
                str(user["id"]), int(user.get("device_id", 1))
            )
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
