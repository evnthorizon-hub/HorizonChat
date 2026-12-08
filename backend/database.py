import hashlib
import json
import os
import secrets
import sqlite3
import string
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Generator

DEFAULT_DB_PATH = os.environ.get(
    "HORIZON_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "horizonchat.db"),
)

DEFAULT_SESSION_TTL_SECONDS = int(
    os.environ.get("HORIZON_SESSION_TTL_SECONDS", str(30 * 24 * 3600))
)
SESSION_ACTIVITY_RENEWAL_INTERVAL_SECONDS = 3600
MAX_USER_ROOMS_LIMIT = 100
MAX_DEVICES_PER_USER = 4
LINK_REQUEST_TTL_SECONDS = 180

# Unambiguous uppercase alphanumeric alphabet for secure room invite codes (32^10 = 50 bits entropy)
INVITE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
AVATAR_PRESETS = [
    # Cosmic & Celestial Crests (original 8 IDs preserved for backward compatibility)
    "nebula",
    "supernova",
    "pulsar",
    "quasar",
    "eclipse",
    "cosmos",
    "aurora",
    "vortex",
    # Cyber Bots (@dicebear/bottts)
    "bot-atlas",
    "bot-nova",
    "bot-cipher",
    "bot-echo",
    "bot-volt",
    # Explorers & Buddies (@dicebear/adventurer-neutral & @dicebear/thumbs)
    "adv-astra",
    "adv-orion",
    "adv-lyra",
    "thumb-zen",
    "thumb-spark",
    # Critters & Expressive Mascots (MIT SVG illustrations & @dicebear/fun-emoji)
    "fox-kitsune",
    "owl-athena",
    "cat-neko",
    "fun-blaze",
    "fun-starlight",
    # Retro & Geometric Art (@dicebear/pixel-art-neutral & @dicebear/shapes)
    "pix-glitch",
    "pix-knight",
    "geo-prism",
    "geo-mirage",
    "geo-zenith",
]
ALLOWED_REACTION_EMOJIS = {"👍", "❤️", "😂", "🔥", "😮", "🎉"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_session_token(token: str) -> str:
    """Hash session token with SHA-256 so raw tokens are never stored at rest in SQLite."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_invite_code() -> str:
    """Generate a cryptographically secure 10-char room code formatted as XXXX-XXXX-XX."""
    raw = "".join(secrets.choice(INVITE_ALPHABET) for _ in range(10))
    return f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"


def normalize_invite_code(code: str) -> str:
    """Normalize user-entered invite code by stripping spaces/hyphens and uppercasing."""
    cleaned = "".join(ch for ch in code.upper() if ch in string.ascii_uppercase + string.digits)
    if len(cleaned) == 10:
        return f"{cleaned[:4]}-{cleaned[4:8]}-{cleaned[8:]}"
    return cleaned


def generate_default_name() -> str:
    suffix = "".join(secrets.choice(INVITE_ALPHABET) for _ in range(4))
    return f"Voyager-{suffix}"


class Database:
    def __init__(
        self,
        db_path: str = DEFAULT_DB_PATH,
        session_ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ) -> None:
        self.db_path = db_path
        self.session_ttl_seconds = session_ttl_seconds
        if self.db_path and self.db_path != ":memory:":
            parent_dir = os.path.dirname(os.path.abspath(self.db_path))
            if parent_dir and not os.path.exists(parent_dir):
                os.makedirs(parent_dir, mode=0o700, exist_ok=True)
        self.init_db()

    def _enforce_file_permissions(self) -> None:
        if not self.db_path or self.db_path == ":memory:":
            return
        for suffix in ("", "-wal", "-shm"):
            candidate = f"{self.db_path}{suffix}"
            if os.path.exists(candidate):
                try:
                    os.chmod(candidate, 0o600)
                except OSError:
                    pass

    def ping(self) -> bool:
        """Verify SQLite database connectivity and readability."""
        try:
            with self.connect() as conn:
                row = conn.execute("SELECT 1 AS ok;").fetchone()
                return bool(row and row["ok"] == 1)
        except Exception:
            return False

    def checkpoint(self) -> None:
        """Flush and truncate the SQLite WAL journal on graceful shutdown."""
        if not self.db_path or self.db_path == ":memory:":
            return
        try:
            with self.connect() as conn:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                conn.execute("PRAGMA optimize;")
            self._enforce_file_permissions()
        except Exception:
            pass

    @contextmanager
    def connect(self, immediate: bool = False) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(
            self.db_path,
            timeout=10.0,
            isolation_level=None if immediate else "DEFERRED",
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        try:
            if immediate:
                conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    session_token TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    avatar TEXT NOT NULL,
                    public_key TEXT,
                    identity_key TEXT,
                    registration_id INTEGER,
                    signed_prekey_id INTEGER,
                    signed_prekey TEXT,
                    signed_prekey_signature TEXT,
                    signed_prekey_updated_at TEXT,
                    created_at TEXT NOT NULL,
                    last_active_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_users_session_token ON users(session_token);

                CREATE TABLE IF NOT EXISTS one_time_prekeys (
                    user_id TEXT NOT NULL,
                    key_id INTEGER NOT NULL,
                    public_key TEXT NOT NULL,
                    reserved_by_user_id TEXT,
                    reserved_room_id TEXT,
                    reserved_at TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, key_id),
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_opk_available
                    ON one_time_prekeys(user_id, reserved_by_user_id, key_id);

                CREATE TABLE IF NOT EXISTS rooms (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    invite_code TEXT UNIQUE NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_rooms_invite_code ON rooms(invite_code);

                CREATE TABLE IF NOT EXISTS room_members (
                    room_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    joined_at TEXT NOT NULL,
                    hidden_at TEXT,
                    cleared_before_seq INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (room_id, user_id),
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    room_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    content TEXT NOT NULL,
                    message_type TEXT NOT NULL DEFAULT 'text',
                    attachment_mime TEXT,
                    reply_to_id TEXT,
                    client_msg_id TEXT,
                    delivered_at TEXT,
                    read_at TEXT,
                    deleted_for_everyone_at TEXT,
                    deleted_by_user_id TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE,
                    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
                    FOREIGN KEY (reply_to_id) REFERENCES messages(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_messages_room_created ON messages(room_id, created_at);

                CREATE TABLE IF NOT EXISTS message_user_deletions (
                    room_id TEXT NOT NULL,
                    message_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    deleted_at TEXT NOT NULL,
                    PRIMARY KEY (message_id, user_id),
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE,
                    FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_msg_user_del_room_user
                    ON message_user_deletions(room_id, user_id);

                CREATE TABLE IF NOT EXISTS message_reactions (
                    message_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    emoji TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (message_id, user_id, emoji),
                    FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_reactions_message ON message_reactions(message_id);

                CREATE TABLE IF NOT EXISTS user_devices (
                    user_id TEXT NOT NULL,
                    device_id INTEGER NOT NULL,
                    device_name TEXT NOT NULL DEFAULT 'Primary Device',
                    session_token TEXT UNIQUE NOT NULL,
                    registration_id INTEGER NOT NULL DEFAULT 1,
                    device_identity_key TEXT,
                    device_certificate TEXT,
                    signed_prekey_id INTEGER,
                    signed_prekey TEXT,
                    signed_prekey_signature TEXT,
                    signed_prekey_updated_at TEXT,
                    created_at TEXT NOT NULL,
                    last_active_at TEXT,
                    revoked_at TEXT,
                    revoked_by_device_id INTEGER,
                    revocation_signature TEXT,
                    PRIMARY KEY (user_id, device_id),
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_user_devices_token ON user_devices(session_token);

                CREATE TABLE IF NOT EXISTS device_one_time_prekeys (
                    user_id TEXT NOT NULL,
                    device_id INTEGER NOT NULL DEFAULT 1,
                    key_id INTEGER NOT NULL,
                    public_key TEXT NOT NULL,
                    reserved_by_user_id TEXT,
                    reserved_by_device_id INTEGER,
                    reserved_room_id TEXT,
                    reserved_at TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, device_id, key_id),
                    FOREIGN KEY (user_id, device_id) REFERENCES user_devices(user_id, device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_device_opk_available
                    ON device_one_time_prekeys(user_id, device_id, reserved_by_user_id, key_id);

                CREATE TABLE IF NOT EXISTS device_link_requests (
                    link_id TEXT PRIMARY KEY,
                    link_token_hash TEXT NOT NULL,
                    new_device_name TEXT NOT NULL,
                    link_ephemeral_pub TEXT NOT NULL,
                    new_device_identity_key TEXT NOT NULL,
                    new_registration_id INTEGER NOT NULL,
                    new_signed_prekey_id INTEGER NOT NULL,
                    new_signed_prekey TEXT NOT NULL,
                    new_signed_prekey_signature TEXT NOT NULL,
                    new_one_time_prekeys_json TEXT NOT NULL,
                    approved_by_user_id TEXT,
                    approved_by_device_id INTEGER,
                    assigned_device_id INTEGER,
                    device_certificate TEXT,
                    approver_ephemeral_pub TEXT,
                    encrypted_sync_payload TEXT,
                    completed_at TEXT,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS device_push_tokens (
                    user_id TEXT NOT NULL,
                    device_id INTEGER NOT NULL,
                    platform TEXT NOT NULL DEFAULT 'android',
                    fcm_token TEXT UNIQUE NOT NULL,
                    updated_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, device_id),
                    FOREIGN KEY (user_id, device_id) REFERENCES user_devices(user_id, device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_device_push_tokens_token
                    ON device_push_tokens(fcm_token);

                CREATE TABLE IF NOT EXISTS device_web_push_subscriptions (
                    user_id TEXT NOT NULL,
                    device_id INTEGER NOT NULL,
                    endpoint TEXT UNIQUE NOT NULL,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    user_agent TEXT,
                    updated_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (user_id, device_id),
                    FOREIGN KEY (user_id, device_id) REFERENCES user_devices(user_id, device_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_device_web_push_endpoint
                    ON device_web_push_subscriptions(endpoint);
                """
            )
            user_cols = [
                r["name"]
                for r in conn.execute("PRAGMA table_info(users);").fetchall()
            ]
            if "public_key" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN public_key TEXT;")
            if "identity_key" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN identity_key TEXT;")
            if "registration_id" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN registration_id INTEGER;")
            if "signed_prekey_id" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN signed_prekey_id INTEGER;")
            if "signed_prekey" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN signed_prekey TEXT;")
            if "signed_prekey_signature" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN signed_prekey_signature TEXT;")
            if "signed_prekey_updated_at" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN signed_prekey_updated_at TEXT;")
            if "last_active_at" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN last_active_at TEXT;")
                conn.execute("UPDATE users SET last_active_at = created_at WHERE last_active_at IS NULL;")

            msg_cols = [
                r["name"]
                for r in conn.execute("PRAGMA table_info(messages);").fetchall()
            ]
            if "message_type" not in msg_cols:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN message_type TEXT NOT NULL DEFAULT 'text';"
                )
            if "attachment_mime" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN attachment_mime TEXT;")
            if "reply_to_id" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN reply_to_id TEXT;")
            if "client_msg_id" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN client_msg_id TEXT;")
            if "delivered_at" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN delivered_at TEXT;")
            if "read_at" not in msg_cols:
                conn.execute("ALTER TABLE messages ADD COLUMN read_at TEXT;")
            if "sender_device_id" not in msg_cols:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN sender_device_id INTEGER NOT NULL DEFAULT 1;"
                )
            if "deleted_for_everyone_at" not in msg_cols:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN deleted_for_everyone_at TEXT;"
                )
            if "deleted_by_user_id" not in msg_cols:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN deleted_by_user_id TEXT;"
                )

            rm_cols = [
                r["name"]
                for r in conn.execute("PRAGMA table_info(room_members);").fetchall()
            ]
            if "hidden_at" not in rm_cols:
                conn.execute("ALTER TABLE room_members ADD COLUMN hidden_at TEXT;")
            if "cleared_before_seq" not in rm_cols:
                conn.execute(
                    "ALTER TABLE room_members ADD COLUMN cleared_before_seq INTEGER NOT NULL DEFAULT 0;"
                )

            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_unique_client_msg
                    ON messages(room_id, sender_id, client_msg_id)
                    WHERE client_msg_id IS NOT NULL;
                """
            )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_unique_call_event
                    ON messages(room_id, client_msg_id)
                    WHERE message_type = 'call_event' AND client_msg_id IS NOT NULL;
                """
            )

            # Backfill legacy single-device users and one-time prekeys into user_devices (device_id = 1)
            conn.execute(
                """
                INSERT OR IGNORE INTO user_devices (
                    user_id, device_id, device_name, session_token, registration_id,
                    device_identity_key, device_certificate,
                    signed_prekey_id, signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                    created_at, last_active_at, revoked_at
                )
                SELECT id, 1, 'Primary Device', session_token, COALESCE(registration_id, 1),
                       identity_key, NULL,
                       signed_prekey_id, signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at, last_active_at,
                       CASE WHEN session_token LIKE 'revoked:%' THEN created_at ELSE NULL END
                FROM users;
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO device_one_time_prekeys (
                    user_id, device_id, key_id, public_key,
                    reserved_by_user_id, reserved_by_device_id, reserved_room_id, reserved_at, created_at
                )
                SELECT user_id, 1, key_id, public_key,
                       reserved_by_user_id, CASE WHEN reserved_by_user_id IS NOT NULL THEN 1 ELSE NULL END,
                       reserved_room_id, reserved_at, created_at
                FROM one_time_prekeys;
                """
            )

        self._enforce_file_permissions()

    @staticmethod
    def _fetch_active_devices_for_user(
        conn: sqlite3.Connection, user_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT device_id, device_name, registration_id,
                   device_identity_key, device_certificate,
                   signed_prekey_id, signed_prekey, signed_prekey_signature,
                   signed_prekey_updated_at, created_at, last_active_at
            FROM user_devices
            WHERE user_id = ? AND revoked_at IS NULL
            ORDER BY device_id ASC
            """,
            (user_id,),
        ).fetchall()
        devices: list[dict[str, Any]] = []
        for r in rows:
            cert_raw = r["device_certificate"]
            cert_parsed: Any = None
            if cert_raw:
                try:
                    cert_parsed = json.loads(cert_raw)
                except Exception:
                    cert_parsed = cert_raw
            devices.append(
                {
                    "device_id": int(r["device_id"]),
                    "device_name": r["device_name"],
                    "registration_id": int(r["registration_id"] or 1),
                    "device_identity_key": r["device_identity_key"],
                    "device_certificate": cert_parsed,
                    "signed_prekey_id": r["signed_prekey_id"],
                    "signed_prekey": r["signed_prekey"],
                    "signed_prekey_signature": r["signed_prekey_signature"],
                    "signed_prekey_updated_at": r["signed_prekey_updated_at"],
                    "created_at": r["created_at"],
                    "last_active_at": r["last_active_at"],
                }
            )
        return devices

    @staticmethod
    def _fetch_revoked_devices_for_user(
        conn: sqlite3.Connection, user_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT device_id, device_identity_key, revoked_at,
                   revoked_by_device_id, revocation_signature
            FROM user_devices
            WHERE user_id = ? AND revoked_at IS NOT NULL
            ORDER BY device_id ASC
            """,
            (user_id,),
        ).fetchall()
        return [
            {
                "device_id": int(r["device_id"]),
                "device_identity_key": r["device_identity_key"],
                "revoked_at": r["revoked_at"],
                "revoked_by_device_id": r["revoked_by_device_id"],
                "revocation_signature": r["revocation_signature"],
            }
            for r in rows
        ]

    def create_anonymous_user(
        self,
        display_name: str | None = None,
        avatar: str | None = None,
        public_key: str | None = None,
        device_name: str | None = None,
    ) -> dict[str, Any]:
        user_id = str(uuid.uuid4())
        raw_session_token = secrets.token_urlsafe(32)
        token_hash = hash_session_token(raw_session_token)
        name = (display_name or "").strip() or generate_default_name()
        chosen_avatar = avatar if avatar in AVATAR_PRESETS else secrets.choice(AVATAR_PRESETS)
        dev_name = (device_name or "").strip()[:32] or "Primary Device"
        now = utc_now_iso()

        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO users (id, session_token, display_name, avatar, public_key, created_at, last_active_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (user_id, token_hash, name, chosen_avatar, public_key, now),
            )
            conn.execute(
                """
                INSERT INTO user_devices (
                    user_id, device_id, device_name, session_token, registration_id,
                    device_identity_key, device_certificate,
                    signed_prekey_id, signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                    created_at, last_active_at, revoked_at
                )
                VALUES (?, 1, ?, ?, 1, NULL, NULL, NULL, NULL, NULL, NULL, ?, NULL, NULL)
                """,
                (user_id, dev_name, token_hash, now),
            )

        return {
            "id": user_id,
            "device_id": 1,
            "device_name": dev_name,
            "session_token": raw_session_token,
            "display_name": name,
            "avatar": chosen_avatar,
            "public_key": public_key,
            "identity_key": None,
            "device_identity_key": None,
            "registration_id": None,
            "signed_prekey_id": None,
            "signed_prekey": None,
            "signed_prekey_signature": None,
            "signed_prekey_updated_at": None,
            "created_at": now,
            "last_active_at": now,
            "devices": [
                {
                    "device_id": 1,
                    "device_name": dev_name,
                    "registration_id": 1,
                    "device_identity_key": None,
                    "device_certificate": None,
                    "signed_prekey_id": None,
                    "signed_prekey": None,
                    "signed_prekey_signature": None,
                    "signed_prekey_updated_at": None,
                    "created_at": now,
                    "last_active_at": now,
                }
            ],
            "revoked_devices": [],
        }

    def get_user_by_token(self, session_token: str | None) -> dict[str, Any] | None:
        if not session_token or not isinstance(session_token, str):
            return None
        cleaned_token = session_token.strip()
        if not cleaned_token or len(cleaned_token) > 256:
            return None
        token_hash = hash_session_token(cleaned_token)
        with self.connect() as conn:
            dev_row = conn.execute(
                """
                SELECT d.user_id, d.device_id, d.device_name, d.session_token,
                       d.registration_id AS dev_registration_id,
                       d.device_identity_key, d.device_certificate,
                       d.signed_prekey_id AS dev_signed_prekey_id,
                       d.signed_prekey AS dev_signed_prekey,
                       d.signed_prekey_signature AS dev_signed_prekey_signature,
                       d.signed_prekey_updated_at AS dev_signed_prekey_updated_at,
                       d.created_at AS dev_created_at,
                       d.last_active_at AS dev_last_active_at,
                       d.revoked_at,
                       u.id, u.display_name, u.avatar, u.public_key,
                       u.identity_key, u.registration_id, u.signed_prekey_id,
                       u.signed_prekey, u.signed_prekey_signature, u.signed_prekey_updated_at,
                       u.created_at, u.last_active_at
                FROM user_devices d
                JOIN users u ON u.id = d.user_id
                WHERE d.session_token = ? AND d.revoked_at IS NULL
                """,
                (token_hash,),
            ).fetchone()

            if not dev_row:
                return None
            if not secrets.compare_digest(dev_row["session_token"], token_hash):
                return None

            now_dt = datetime.now(timezone.utc)
            now_iso = now_dt.isoformat()
            should_renew_activity = False

            try:
                is_primary = int(dev_row["device_id"]) == 1
                raw_created = (
                    dev_row["created_at"]
                    if is_primary
                    else (dev_row["dev_created_at"] or dev_row["created_at"])
                )
                created_dt = datetime.fromisoformat(raw_created)
                if created_dt.tzinfo is None:
                    created_dt = created_dt.replace(tzinfo=timezone.utc)

                raw_last_active = (
                    dev_row["last_active_at"]
                    if is_primary
                    else dev_row["dev_last_active_at"]
                )
                if raw_last_active:
                    active_dt = datetime.fromisoformat(raw_last_active)
                    if active_dt.tzinfo is None:
                        active_dt = active_dt.replace(tzinfo=timezone.utc)
                    # Guard against inconsistent timestamps (e.g. if created_at was backdated in tests)
                    if active_dt < created_dt:
                        active_dt = created_dt
                else:
                    active_dt = created_dt

                idle_seconds = (now_dt - active_dt).total_seconds()
                if self.session_ttl_seconds > 0 and idle_seconds > self.session_ttl_seconds:
                    return None
                if (
                    raw_last_active is None
                    or idle_seconds >= min(
                        SESSION_ACTIVITY_RENEWAL_INTERVAL_SECONDS,
                        max(1, self.session_ttl_seconds // 2),
                    )
                ):
                    should_renew_activity = True
                effective_last_active = active_dt.isoformat()
            except ValueError:
                return None

            if should_renew_activity:
                conn.execute(
                    "UPDATE users SET last_active_at = ? WHERE id = ?",
                    (now_iso, dev_row["id"]),
                )
                conn.execute(
                    "UPDATE user_devices SET last_active_at = ? WHERE user_id = ? AND device_id = ?",
                    (now_iso, dev_row["id"], int(dev_row["device_id"])),
                )
                effective_last_active = now_iso

            devices = self._fetch_active_devices_for_user(conn, dev_row["id"])
            revoked_devices = self._fetch_revoked_devices_for_user(conn, dev_row["id"])
            cert_raw = dev_row["device_certificate"]
            cert_parsed: Any = None
            if cert_raw:
                try:
                    cert_parsed = json.loads(cert_raw)
                except Exception:
                    cert_parsed = cert_raw

            return {
                "id": dev_row["id"],
                "device_id": int(dev_row["device_id"]),
                "device_name": dev_row["device_name"],
                "display_name": dev_row["display_name"],
                "avatar": dev_row["avatar"],
                "public_key": dev_row["public_key"],
                "identity_key": dev_row["identity_key"],
                "device_identity_key": dev_row["device_identity_key"] or dev_row["identity_key"],
                "device_certificate": cert_parsed,
                "registration_id": dev_row["dev_registration_id"] or dev_row["registration_id"],
                "signed_prekey_id": dev_row["dev_signed_prekey_id"] or dev_row["signed_prekey_id"],
                "signed_prekey": dev_row["dev_signed_prekey"] or dev_row["signed_prekey"],
                "signed_prekey_signature": dev_row["dev_signed_prekey_signature"] or dev_row["signed_prekey_signature"],
                "signed_prekey_updated_at": dev_row["dev_signed_prekey_updated_at"] or dev_row["signed_prekey_updated_at"],
                "created_at": dev_row["created_at"],
                "last_active_at": effective_last_active,
                "session_token": cleaned_token,
                "devices": devices,
                "revoked_devices": revoked_devices,
            }

    def revoke_session_by_token(self, session_token: str | None) -> tuple[str, int] | None:
        """Invalidate the calling device's session token at rest so it can no longer authenticate."""
        user = self.get_user_by_token(session_token)
        if not user:
            return None
        revoked_marker = f"revoked:{uuid.uuid4().hex}:{secrets.token_hex(16)}"
        now = utc_now_iso()
        device_id = int(user.get("device_id", 1))
        with self.connect(immediate=True) as conn:
            conn.execute(
                """
                UPDATE user_devices
                SET session_token = ?, revoked_at = ?
                WHERE user_id = ? AND device_id = ?
                """,
                (revoked_marker, now, user["id"], device_id),
            )
            conn.execute(
                "DELETE FROM device_one_time_prekeys WHERE user_id = ? AND device_id = ?",
                (user["id"], device_id),
            )
            conn.execute(
                "DELETE FROM device_push_tokens WHERE user_id = ? AND device_id = ?",
                (user["id"], device_id),
            )
            conn.execute(
                "DELETE FROM device_web_push_subscriptions WHERE user_id = ? AND device_id = ?",
                (user["id"], device_id),
            )
            if device_id == 1:
                conn.execute(
                    "UPDATE users SET session_token = ? WHERE id = ?",
                    (revoked_marker, user["id"]),
                )
                conn.execute(
                    "DELETE FROM one_time_prekeys WHERE user_id = ?",
                    (user["id"],),
                )
        return str(user["id"]), device_id

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, display_name, avatar, public_key,
                       identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if not row:
                return None
            user_dict = dict(row)
            user_dict["devices"] = self._fetch_active_devices_for_user(conn, user_id)
            user_dict["revoked_devices"] = self._fetch_revoked_devices_for_user(conn, user_id)
            return user_dict

    def update_user_profile(
        self, user_id: str, display_name: str, avatar: str
    ) -> dict[str, Any] | None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET display_name = ?, avatar = ?
                WHERE id = ?
                """,
                (display_name, avatar, user_id),
            )
            row = conn.execute(
                """
                SELECT id, display_name, avatar, public_key,
                       identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if not row:
                return None
            user_dict = dict(row)
            user_dict["devices"] = self._fetch_active_devices_for_user(conn, user_id)
            user_dict["revoked_devices"] = self._fetch_revoked_devices_for_user(conn, user_id)
            return user_dict

    def update_user_public_key(
        self, user_id: str, public_key: str
    ) -> dict[str, Any] | None:
        with self.connect() as conn:
            conn.execute(
                """
                UPDATE users
                SET public_key = ?
                WHERE id = ?
                """,
                (public_key, user_id),
            )
            row = conn.execute(
                """
                SELECT id, display_name, avatar, public_key,
                       identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if not row:
                return None
            user_dict = dict(row)
            user_dict["devices"] = self._fetch_active_devices_for_user(conn, user_id)
            user_dict["revoked_devices"] = self._fetch_revoked_devices_for_user(conn, user_id)
            return user_dict

    def upsert_prekey_bundle(
        self,
        user_id: str,
        registration_id: int,
        identity_key: str,
        signed_prekey_id: int,
        signed_prekey: str,
        signed_prekey_signature: str,
        one_time_prekeys: list[dict[str, Any]] | None = None,
        force_identity_reset: bool = False,
        device_id: int = 1,
        device_identity_key: str | None = None,
        device_certificate: Any = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Atomically register or replenish a user device's E2EE v2 PreKey bundle.
        Returns (status_dict, error_code).
        error_code may be 'user_not_found' or 'identity_key_mismatch'.
        """
        now = utc_now_iso()
        effective_dev_ik = device_identity_key or identity_key
        with self.connect(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT id, identity_key, signed_prekey_id, signed_prekey, signed_prekey_updated_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if not row:
                return None, "user_not_found"

            dev_row = conn.execute(
                """
                SELECT device_id, device_identity_key, signed_prekey_id, signed_prekey,
                       signed_prekey_updated_at, device_certificate
                FROM user_devices
                WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
                """,
                (user_id, int(device_id)),
            ).fetchone()

            existing_ik = row["identity_key"]
            identity_changed = False
            if existing_ik and existing_ik != identity_key:
                if not force_identity_reset:
                    return None, "identity_key_mismatch"
                identity_changed = True
                # Purge old one-time prekeys when root identity is explicitly reset
                conn.execute(
                    "DELETE FROM one_time_prekeys WHERE user_id = ?",
                    (user_id,),
                )
                conn.execute(
                    "DELETE FROM device_one_time_prekeys WHERE user_id = ?",
                    (user_id,),
                )
            elif not existing_ik:
                identity_changed = True

            if (
                dev_row
                and dev_row["device_identity_key"]
                and dev_row["device_identity_key"] != effective_dev_ik
                and not force_identity_reset
            ):
                return None, "identity_key_mismatch"

            ref_spk_id = dev_row["signed_prekey_id"] if dev_row else row["signed_prekey_id"]
            ref_spk = dev_row["signed_prekey"] if dev_row else row["signed_prekey"]
            ref_spk_updated = (
                dev_row["signed_prekey_updated_at"]
                if dev_row
                else row["signed_prekey_updated_at"]
            )
            spk_changed = ref_spk_id != signed_prekey_id or ref_spk != signed_prekey
            spk_updated_at = (
                now if (spk_changed or not ref_spk_updated) else ref_spk_updated
            )

            if int(device_id) == 1 or not existing_ik or force_identity_reset:
                conn.execute(
                    """
                    UPDATE users
                    SET registration_id = ?,
                        identity_key = ?,
                        signed_prekey_id = ?,
                        signed_prekey = ?,
                        signed_prekey_signature = ?,
                        signed_prekey_updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        registration_id,
                        identity_key,
                        signed_prekey_id,
                        signed_prekey,
                        signed_prekey_signature,
                        spk_updated_at,
                        user_id,
                    ),
                )

            if dev_row:
                cert_str = (
                    json.dumps(device_certificate)
                    if isinstance(device_certificate, (dict, list))
                    else (
                        str(device_certificate)
                        if device_certificate is not None
                        else dev_row["device_certificate"]
                    )
                )
                conn.execute(
                    """
                    UPDATE user_devices
                    SET registration_id = ?,
                        device_identity_key = ?,
                        device_certificate = ?,
                        signed_prekey_id = ?,
                        signed_prekey = ?,
                        signed_prekey_signature = ?,
                        signed_prekey_updated_at = ?
                    WHERE user_id = ? AND device_id = ?
                    """,
                    (
                        registration_id,
                        effective_dev_ik,
                        cert_str,
                        signed_prekey_id,
                        signed_prekey,
                        signed_prekey_signature,
                        spk_updated_at,
                        user_id,
                        int(device_id),
                    ),
                )

            if one_time_prekeys:
                for opk in one_time_prekeys:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO device_one_time_prekeys (
                            user_id, device_id, key_id, public_key,
                            reserved_by_user_id, reserved_by_device_id, reserved_room_id, reserved_at, created_at
                        )
                        VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, ?)
                        """,
                        (
                            user_id,
                            int(device_id),
                            int(opk["key_id"]),
                            str(opk["public_key"]),
                            now,
                        ),
                    )
                    if int(device_id) == 1:
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO one_time_prekeys (
                                user_id, key_id, public_key,
                                reserved_by_user_id, reserved_room_id, reserved_at, created_at
                            )
                            VALUES (?, ?, ?, NULL, NULL, NULL, ?)
                            """,
                            (user_id, int(opk["key_id"]), str(opk["public_key"]), now),
                        )

            unreserved_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM device_one_time_prekeys
                WHERE user_id = ? AND device_id = ? AND reserved_by_user_id IS NULL
                """,
                (user_id, int(device_id)),
            ).fetchone()
            remaining_opks = int(unreserved_row["cnt"]) if unreserved_row else 0

            updated_user = conn.execute(
                """
                SELECT id, display_name, avatar, public_key,
                       identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            user_dict = dict(updated_user)
            user_dict["device_id"] = int(device_id)
            user_dict["device_identity_key"] = effective_dev_ik
            user_dict["devices"] = self._fetch_active_devices_for_user(conn, user_id)
            user_dict["revoked_devices"] = self._fetch_revoked_devices_for_user(conn, user_id)

            return {
                "user": user_dict,
                "remaining_opks": remaining_opks,
                "signed_prekey_id": signed_prekey_id,
                "signed_prekey_updated_at": spk_updated_at,
                "identity_changed": identity_changed,
                "spk_changed": spk_changed,
            }, None

    def get_prekey_status(self, user_id: str, device_id: int = 1) -> dict[str, Any]:
        with self.connect() as conn:
            dev_row = conn.execute(
                """
                SELECT device_identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at
                FROM user_devices
                WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
                """,
                (user_id, int(device_id)),
            ).fetchone()
            user_row = conn.execute(
                """
                SELECT identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            if not user_row:
                return {
                    "has_bundle": False,
                    "remaining_opks": 0,
                    "signed_prekey_id": None,
                    "signed_prekey_updated_at": None,
                }
            cnt_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM device_one_time_prekeys
                WHERE user_id = ? AND device_id = ? AND reserved_by_user_id IS NULL
                """,
                (user_id, int(device_id)),
            ).fetchone()
            remaining = int(cnt_row["cnt"]) if cnt_row else 0
            eff_ik = (dev_row["device_identity_key"] if dev_row else None) or user_row["identity_key"]
            eff_spk = (dev_row["signed_prekey"] if dev_row else None) or user_row["signed_prekey"]
            eff_sig = (
                dev_row["signed_prekey_signature"] if dev_row else None
            ) or user_row["signed_prekey_signature"]
            eff_spk_id = (
                dev_row["signed_prekey_id"]
                if (dev_row and dev_row["signed_prekey_id"] is not None)
                else user_row["signed_prekey_id"]
            )
            eff_updated = (
                dev_row["signed_prekey_updated_at"] if dev_row else None
            ) or user_row["signed_prekey_updated_at"]
            has_bundle = bool(eff_ik and eff_spk and eff_sig and eff_spk_id is not None)
            return {
                "has_bundle": has_bundle,
                "remaining_opks": remaining,
                "signed_prekey_id": eff_spk_id,
                "signed_prekey_updated_at": eff_updated,
            }

    def _claim_single_device_bundle_in_tx(
        self,
        conn: sqlite3.Connection,
        target_user_id: str,
        target_account_ik: str,
        dev_row: sqlite3.Row,
        requester_id: str,
        requester_device_id: int,
        room_id: str,
        reason: str,
        exclude_opk_id: int | None,
        now: str,
    ) -> tuple[dict[str, Any], int]:
        target_dev_id = int(dev_row["device_id"])
        existing_bound = conn.execute(
            """
            SELECT key_id, public_key
            FROM device_one_time_prekeys
            WHERE user_id = ? AND device_id = ?
              AND reserved_by_user_id = ? AND COALESCE(reserved_by_device_id, 1) = ?
              AND reserved_room_id = ?
            ORDER BY key_id ASC
            LIMIT 1
            """,
            (target_user_id, target_dev_id, requester_id, int(requester_device_id), room_id),
        ).fetchone()

        chosen_opk: dict[str, Any] | None = None
        if existing_bound:
            bound_id = int(existing_bound["key_id"])
            if reason == "session_reset" or (
                exclude_opk_id is not None and bound_id == int(exclude_opk_id)
            ):
                conn.execute(
                    """
                    DELETE FROM device_one_time_prekeys
                    WHERE user_id = ? AND device_id = ? AND key_id = ?
                      AND reserved_by_user_id = ? AND COALESCE(reserved_by_device_id, 1) = ?
                      AND reserved_room_id = ?
                    """,
                    (
                        target_user_id,
                        target_dev_id,
                        bound_id,
                        requester_id,
                        int(requester_device_id),
                        room_id,
                    ),
                )
                if target_dev_id == 1:
                    conn.execute(
                        """
                        DELETE FROM one_time_prekeys
                        WHERE user_id = ? AND key_id = ?
                          AND reserved_by_user_id = ? AND reserved_room_id = ?
                        """,
                        (target_user_id, bound_id, requester_id, room_id),
                    )
            else:
                chosen_opk = {
                    "key_id": bound_id,
                    "public_key": existing_bound["public_key"],
                }

        if chosen_opk is None:
            if exclude_opk_id is not None:
                avail_row = conn.execute(
                    """
                    SELECT key_id, public_key
                    FROM device_one_time_prekeys
                    WHERE user_id = ? AND device_id = ?
                      AND reserved_by_user_id IS NULL AND key_id != ?
                    ORDER BY key_id ASC
                    LIMIT 1
                    """,
                    (target_user_id, target_dev_id, int(exclude_opk_id)),
                ).fetchone()
            else:
                avail_row = conn.execute(
                    """
                    SELECT key_id, public_key
                    FROM device_one_time_prekeys
                    WHERE user_id = ? AND device_id = ?
                      AND reserved_by_user_id IS NULL
                    ORDER BY key_id ASC
                    LIMIT 1
                    """,
                    (target_user_id, target_dev_id),
                ).fetchone()

            if avail_row:
                claimed_id = int(avail_row["key_id"])
                conn.execute(
                    """
                    UPDATE device_one_time_prekeys
                    SET reserved_by_user_id = ?,
                        reserved_by_device_id = ?,
                        reserved_room_id = ?,
                        reserved_at = ?
                    WHERE user_id = ? AND device_id = ? AND key_id = ?
                    """,
                    (
                        requester_id,
                        int(requester_device_id),
                        room_id,
                        now,
                        target_user_id,
                        target_dev_id,
                        claimed_id,
                    ),
                )
                if target_dev_id == 1:
                    conn.execute(
                        """
                        UPDATE one_time_prekeys
                        SET reserved_by_user_id = ?,
                            reserved_room_id = ?,
                            reserved_at = ?
                        WHERE user_id = ? AND key_id = ?
                        """,
                        (requester_id, room_id, now, target_user_id, claimed_id),
                    )
                chosen_opk = {
                    "key_id": claimed_id,
                    "public_key": avail_row["public_key"],
                }

        rem_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM device_one_time_prekeys
            WHERE user_id = ? AND device_id = ? AND reserved_by_user_id IS NULL
            """,
            (target_user_id, target_dev_id),
        ).fetchone()
        remaining_opks = int(rem_row["cnt"]) if rem_row else 0

        cert_raw = dev_row["device_certificate"]
        cert_parsed: Any = None
        if cert_raw:
            try:
                cert_parsed = json.loads(cert_raw)
            except Exception:
                cert_parsed = cert_raw

        dev_ik = dev_row["device_identity_key"] or target_account_ik
        return {
            "user_id": target_user_id,
            "device_id": target_dev_id,
            "device_name": dev_row["device_name"],
            "registration_id": int(dev_row["registration_id"] or 1),
            "account_identity_key": target_account_ik,
            "identity_key": dev_ik,
            "device_identity_key": dev_ik,
            "device_certificate": cert_parsed,
            "signed_prekey_id": int(dev_row["signed_prekey_id"]),
            "signed_prekey": dev_row["signed_prekey"],
            "signed_prekey_signature": dev_row["signed_prekey_signature"],
            "one_time_prekey": chosen_opk,
        }, remaining_opks

    def claim_peer_prekey_bundle(
        self,
        room_id: str,
        requester_id: str,
        reason: str = "initial",
        exclude_opk_id: int | None = None,
        requester_device_id: int = 1,
        target_user_id: str | None = None,
        target_device_id: int | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Atomically claim or return bound X3DH PreKey bundle(s) for all active peer devices
        (and any active self companion devices) in room_id.
        - Never recycles dispensed OPKs back to the general pool.
        - Idempotently returns the existing bound OPK for (requester_id, requester_device_id, room_id) when reason == 'initial'.
        - On 'session_reset' (or when exclude_opk_id matches the bound key), deletes the old bound key
          and binds a fresh OPK.
        Returns (bundle_dict_with_remaining_count, error_code).
        """
        now = utc_now_iso()
        with self.connect(immediate=True) as conn:
            member_rows = conn.execute(
                "SELECT user_id FROM room_members WHERE room_id = ?",
                (room_id,),
            ).fetchall()
            member_ids = [r["user_id"] for r in member_rows]
            if requester_id not in member_ids:
                return None, "forbidden"

            peer_id = next((uid for uid in member_ids if uid != requester_id), None)
            if not peer_id:
                return None, "no_peer"

            peer_user_row = conn.execute(
                "SELECT id, identity_key FROM users WHERE id = ?",
                (peer_id,),
            ).fetchone()
            self_user_row = conn.execute(
                "SELECT id, identity_key FROM users WHERE id = ?",
                (requester_id,),
            ).fetchone()

            if not peer_user_row or not peer_user_row["identity_key"]:
                return None, "peer_bundle_missing"

            peer_dev_rows = conn.execute(
                """
                SELECT device_id, device_name, registration_id,
                       device_identity_key, device_certificate,
                       signed_prekey_id, signed_prekey, signed_prekey_signature
                FROM user_devices
                WHERE user_id = ? AND revoked_at IS NULL
                  AND signed_prekey IS NOT NULL AND signed_prekey_signature IS NOT NULL
                  AND signed_prekey_id IS NOT NULL
                ORDER BY device_id ASC
                """,
                (peer_id,),
            ).fetchall()

            if not peer_dev_rows:
                return None, "peer_bundle_missing"

            self_dev_rows = conn.execute(
                """
                SELECT device_id, device_name, registration_id,
                       device_identity_key, device_certificate,
                       signed_prekey_id, signed_prekey, signed_prekey_signature
                FROM user_devices
                WHERE user_id = ? AND device_id != ? AND revoked_at IS NULL
                  AND signed_prekey IS NOT NULL AND signed_prekey_signature IS NOT NULL
                  AND signed_prekey_id IS NOT NULL
                ORDER BY device_id ASC
                """,
                (requester_id, int(requester_device_id)),
            ).fetchall()

            peer_device_bundles: list[dict[str, Any]] = []
            low_opk_notifications: list[dict[str, Any]] = []
            primary_peer_remaining = 0

            for idx, drow in enumerate(peer_dev_rows):
                dev_id = int(drow["device_id"])
                apply_reset = reason == "session_reset" and (
                    target_user_id is None
                    or (
                        target_user_id == peer_id
                        and (target_device_id is None or int(target_device_id) == dev_id)
                    )
                )
                eff_reason = "session_reset" if apply_reset else "initial"
                eff_exclude = (
                    exclude_opk_id
                    if (
                        target_user_id is None
                        or (
                            target_user_id == peer_id
                            and (target_device_id is None or int(target_device_id) == dev_id)
                        )
                    )
                    else None
                )
                b_dict, rem_cnt = self._claim_single_device_bundle_in_tx(
                    conn=conn,
                    target_user_id=peer_id,
                    target_account_ik=peer_user_row["identity_key"],
                    dev_row=drow,
                    requester_id=requester_id,
                    requester_device_id=int(requester_device_id),
                    room_id=room_id,
                    reason=eff_reason,
                    exclude_opk_id=eff_exclude,
                    now=now,
                )
                peer_device_bundles.append(b_dict)
                if idx == 0:
                    primary_peer_remaining = rem_cnt
                low_opk_notifications.append(
                    {
                        "user_id": peer_id,
                        "device_id": dev_id,
                        "remaining_opks": rem_cnt,
                    }
                )

            self_companion_bundles: list[dict[str, Any]] = []
            if self_user_row and self_user_row["identity_key"]:
                for drow in self_dev_rows:
                    dev_id = int(drow["device_id"])
                    apply_reset = (
                        reason == "session_reset"
                        and target_user_id == requester_id
                        and (target_device_id is None or int(target_device_id) == dev_id)
                    )
                    eff_reason = "session_reset" if apply_reset else "initial"
                    eff_exclude = (
                        exclude_opk_id
                        if (
                            target_user_id == requester_id
                            and (target_device_id is None or int(target_device_id) == dev_id)
                        )
                        else None
                    )
                    b_dict, rem_cnt = self._claim_single_device_bundle_in_tx(
                        conn=conn,
                        target_user_id=requester_id,
                        target_account_ik=self_user_row["identity_key"],
                        dev_row=drow,
                        requester_id=requester_id,
                        requester_device_id=int(requester_device_id),
                        room_id=room_id,
                        reason=eff_reason,
                        exclude_opk_id=eff_exclude,
                        now=now,
                    )
                    self_companion_bundles.append(b_dict)
                    low_opk_notifications.append(
                        {
                            "user_id": requester_id,
                            "device_id": dev_id,
                            "remaining_opks": rem_cnt,
                        }
                    )

            primary_bundle = peer_device_bundles[0]
            return {
                "bundle": primary_bundle,
                "peer_device_bundles": peer_device_bundles,
                "self_companion_bundles": self_companion_bundles,
                "peer_id": peer_id,
                "peer_remaining_opks": primary_peer_remaining,
                "device_opk_counts": low_opk_notifications,
            }, None

    def create_room(self, creator_id: str, name: str | None = None) -> dict[str, Any]:
        room_id = str(uuid.uuid4())
        now = utc_now_iso()
        room_name = (name or "").strip() or "Private Channel"

        with self.connect(immediate=True) as conn:
            for _ in range(10):
                invite_code = generate_invite_code()
                existing = conn.execute(
                    "SELECT 1 FROM rooms WHERE invite_code = ?", (invite_code,)
                ).fetchone()
                if not existing:
                    break
            else:
                raise RuntimeError("Failed to generate unique invite code")

            conn.execute(
                """
                INSERT INTO rooms (id, name, invite_code, created_by, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (room_id, room_name, invite_code, creator_id, now),
            )
            conn.execute(
                """
                INSERT INTO room_members (room_id, user_id, joined_at)
                VALUES (?, ?, ?)
                """,
                (room_id, creator_id, now),
            )

        return self.get_room_for_user(room_id, creator_id)  # type: ignore[return-value]

    @staticmethod
    def _fetch_room_members(conn: sqlite3.Connection, room_id: str) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT u.id, u.display_name, u.avatar, u.public_key,
                   u.identity_key, u.registration_id, u.signed_prekey_id,
                   u.signed_prekey, u.signed_prekey_signature, u.signed_prekey_updated_at,
                   rm.joined_at
            FROM room_members rm
            JOIN users u ON u.id = rm.user_id
            WHERE rm.room_id = ?
            ORDER BY rm.joined_at ASC
            """,
            (room_id,),
        ).fetchall()
        members: list[dict[str, Any]] = []
        for r in rows:
            m = dict(r)
            m["devices"] = Database._fetch_active_devices_for_user(conn, m["id"])
            m["revoked_devices"] = Database._fetch_revoked_devices_for_user(conn, m["id"])
            members.append(m)
        return members

    @staticmethod
    def _fetch_reactions_for_messages(
        conn: sqlite3.Connection, message_ids: list[str]
    ) -> dict[str, list[dict[str, Any]]]:
        result: dict[str, list[dict[str, Any]]] = {mid: [] for mid in message_ids}
        if not message_ids:
            return result
        placeholders = ",".join("?" for _ in message_ids)
        rows = conn.execute(
            f"""
            SELECT mr.message_id, mr.user_id, u.display_name AS user_name, mr.emoji, mr.created_at
            FROM message_reactions mr
            JOIN users u ON u.id = mr.user_id
            WHERE mr.message_id IN ({placeholders})
            ORDER BY mr.created_at ASC
            """,
            tuple(message_ids),
        ).fetchall()
        for r in rows:
            result[r["message_id"]].append(
                {
                    "emoji": r["emoji"],
                    "user_id": r["user_id"],
                    "user_name": r["user_name"],
                }
            )
        return result

    def get_room_members(self, room_id: str) -> list[dict[str, Any]]:
        with self.connect() as conn:
            return self._fetch_room_members(conn, room_id)

    @staticmethod
    def _normalize_message_dict(msg: dict[str, Any]) -> dict[str, Any]:
        deleted_at = msg.get("deleted_for_everyone_at")
        is_deleted = bool(deleted_at)
        msg["deleted_for_everyone"] = is_deleted
        msg["deleted_for_everyone_at"] = deleted_at
        if is_deleted:
            msg["content"] = ""
            msg["attachment_mime"] = None
            msg["reactions"] = []
        return msg

    def is_room_member(
        self, room_id: str, user_id: str, include_hidden: bool = False
    ) -> bool:
        with self.connect() as conn:
            if include_hidden:
                row = conn.execute(
                    "SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?",
                    (room_id, user_id),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ? AND hidden_at IS NULL",
                    (room_id, user_id),
                ).fetchone()
            return row is not None

    def get_room_for_user(self, room_id: str, user_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            room_row = conn.execute(
                """
                SELECT r.id, r.name, r.invite_code, r.created_by, r.created_at,
                       COALESCE(rm.cleared_before_seq, 0) AS cleared_before_seq
                FROM rooms r
                JOIN room_members rm ON rm.room_id = r.id
                WHERE r.id = ? AND rm.user_id = ? AND rm.hidden_at IS NULL
                """,
                (room_id, user_id),
            ).fetchone()
            if not room_row:
                return None

            cleared_before_seq = int(room_row["cleared_before_seq"] or 0)
            room = {
                "id": room_row["id"],
                "name": room_row["name"],
                "invite_code": room_row["invite_code"],
                "created_by": room_row["created_by"],
                "created_at": room_row["created_at"],
            }
            members = self._fetch_room_members(conn, room_id)
            last_msg_row = conn.execute(
                """
                SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                       COALESCE(m.sender_device_id, 1) AS sender_device_id,
                       u.display_name AS sender_name, u.avatar AS sender_avatar,
                       m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                       m.client_msg_id, m.delivered_at, m.read_at,
                       m.deleted_for_everyone_at, m.created_at
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.room_id = ?
                  AND m.rowid > ?
                  AND NOT EXISTS (
                      SELECT 1 FROM message_user_deletions mud
                      WHERE mud.message_id = m.id AND mud.user_id = ?
                  )
                ORDER BY m.created_at DESC, m.rowid DESC
                LIMIT 1
                """,
                (room_id, cleared_before_seq, user_id),
            ).fetchone()

            last_msg = None
            if last_msg_row:
                last_msg = dict(last_msg_row)
                reactions_map = self._fetch_reactions_for_messages(conn, [last_msg["id"]])
                last_msg["reactions"] = reactions_map.get(last_msg["id"], [])
                self._normalize_message_dict(last_msg)

            room["members"] = members
            room["peer"] = next((m for m in members if m["id"] != user_id), None)
            room["last_message"] = last_msg
            return room

    def list_rooms_for_user(
        self, user_id: str, limit: int = MAX_USER_ROOMS_LIMIT
    ) -> list[dict[str, Any]]:
        clamped_limit = max(1, min(limit, 200))
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT r.id
                FROM rooms r
                JOIN room_members rm ON rm.room_id = r.id
                LEFT JOIN messages m
                    ON m.room_id = r.id
                   AND m.rowid > COALESCE(rm.cleared_before_seq, 0)
                   AND NOT EXISTS (
                       SELECT 1 FROM message_user_deletions mud
                       WHERE mud.message_id = m.id AND mud.user_id = rm.user_id
                   )
                WHERE rm.user_id = ? AND rm.hidden_at IS NULL
                GROUP BY r.id
                ORDER BY COALESCE(MAX(m.created_at), r.created_at) DESC
                LIMIT ?
                """,
                (user_id, clamped_limit),
            ).fetchall()

        rooms: list[dict[str, Any]] = []
        for row in rows:
            room = self.get_room_for_user(row["id"], user_id)
            if room:
                rooms.append(room)
        return rooms

    def join_room_by_code(
        self, invite_code: str, user_id: str
    ) -> tuple[dict[str, Any] | None, str | None, bool]:
        """
        Attempt to join a room by invite_code using an immediate write lock
        to prevent TOCTOU race conditions on the 2-member limit.
        Returns (room_dict, error_code, newly_joined).
        error_code can be 'not_found' or 'room_full'.
        """
        normalized = normalize_invite_code(invite_code)
        if not normalized or len(normalized) != 12:
            return None, "not_found", False

        already_member = False
        with self.connect(immediate=True) as conn:
            room_row = conn.execute(
                "SELECT id FROM rooms WHERE invite_code = ?",
                (normalized,),
            ).fetchone()
            if not room_row:
                return None, "not_found", False

            room_id = room_row["id"]
            member_rows = conn.execute(
                "SELECT user_id FROM room_members WHERE room_id = ?",
                (room_id,),
            ).fetchall()
            member_ids = [r["user_id"] for r in member_rows]

            if user_id in member_ids:
                already_member = True
                # Re-expose room if the user previously deleted it from their own list
                # while preserving cleared_before_seq so deleted history stays cleared.
                conn.execute(
                    "UPDATE room_members SET hidden_at = NULL WHERE room_id = ? AND user_id = ?",
                    (room_id, user_id),
                )
            elif len(member_ids) >= 2:
                return None, "room_full", False
            else:
                conn.execute(
                    """
                    INSERT INTO room_members (room_id, user_id, joined_at)
                    VALUES (?, ?, ?)
                    """,
                    (room_id, user_id, utc_now_iso()),
                )

        return self.get_room_for_user(room_id, user_id), None, not already_member

    def create_message(
        self,
        room_id: str,
        sender_id: str,
        content: str,
        message_type: str = "text",
        attachment_mime: str | None = None,
        reply_to_id: str | None = None,
        delivered_at: str | None = None,
        client_msg_id: str | None = None,
        used_peer_opk_id: int | None = None,
        sender_device_id: int = 1,
        used_device_opks: list[tuple[str, int, int]] | None = None,
    ) -> dict[str, Any]:
        msg_id = str(uuid.uuid4())
        now = utc_now_iso()
        cleaned_client_id = (client_msg_id or "").strip()[:64] or None

        with self.connect(immediate=True) as conn:
            if cleaned_client_id:
                existing_row = conn.execute(
                    """
                    SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                           COALESCE(m.sender_device_id, 1) AS sender_device_id,
                           u.display_name AS sender_name, u.avatar AS sender_avatar,
                           m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                           m.client_msg_id, m.delivered_at, m.read_at,
                           m.deleted_for_everyone_at, m.created_at
                    FROM messages m
                    JOIN users u ON u.id = m.sender_id
                    WHERE m.room_id = ? AND m.sender_id = ? AND m.client_msg_id = ?
                    """,
                    (room_id, sender_id, cleaned_client_id),
                ).fetchone()
                if existing_row:
                    msg = dict(existing_row)
                    reactions_map = self._fetch_reactions_for_messages(conn, [msg["id"]])
                    msg["reactions"] = reactions_map.get(msg["id"], [])
                    return self._normalize_message_dict(msg)

            valid_reply_id: str | None = None
            if reply_to_id:
                parent = conn.execute(
                    "SELECT id FROM messages WHERE id = ? AND room_id = ? AND deleted_for_everyone_at IS NULL",
                    (reply_to_id, room_id),
                ).fetchone()
                if parent:
                    valid_reply_id = parent["id"]

            conn.execute(
                """
                INSERT INTO messages (
                    id, room_id, sender_id, sender_device_id, content, message_type,
                    attachment_mime, reply_to_id, client_msg_id,
                    delivered_at, read_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    msg_id,
                    room_id,
                    sender_id,
                    int(sender_device_id),
                    content,
                    message_type,
                    attachment_mime,
                    valid_reply_id,
                    cleaned_client_id,
                    delivered_at,
                    now,
                ),
            )
            # If the other participant had previously deleted/hidden this conversation,
            # make the conversation visible again for new messages while preserving
            # their cleared_before_seq watermark so old deleted history never reappears.
            conn.execute(
                "UPDATE room_members SET hidden_at = NULL WHERE room_id = ? AND hidden_at IS NOT NULL",
                (room_id,),
            )

            # Delete ONLY the exact One-Time PreKey IDs used in an e2ee:v2 PreKey message
            if used_device_opks:
                for target_uid, target_did, opk_id in used_device_opks:
                    conn.execute(
                        """
                        DELETE FROM device_one_time_prekeys
                        WHERE user_id = ?
                          AND device_id = ?
                          AND key_id = ?
                          AND reserved_by_user_id = ?
                          AND COALESCE(reserved_by_device_id, 1) = ?
                          AND reserved_room_id = ?
                        """,
                        (
                            target_uid,
                            int(target_did),
                            int(opk_id),
                            sender_id,
                            int(sender_device_id),
                            room_id,
                        ),
                    )
                    if int(target_did) == 1:
                        conn.execute(
                            """
                            DELETE FROM one_time_prekeys
                            WHERE user_id = ?
                              AND key_id = ?
                              AND reserved_by_user_id = ?
                              AND reserved_room_id = ?
                            """,
                            (
                                target_uid,
                                int(opk_id),
                                sender_id,
                                room_id,
                            ),
                        )
            elif used_peer_opk_id is not None:
                peer_row = conn.execute(
                    """
                    SELECT user_id FROM room_members
                    WHERE room_id = ? AND user_id != ?
                    LIMIT 1
                    """,
                    (room_id, sender_id),
                ).fetchone()
                if peer_row:
                    conn.execute(
                        """
                        DELETE FROM device_one_time_prekeys
                        WHERE user_id = ?
                          AND key_id = ?
                          AND reserved_by_user_id = ?
                          AND COALESCE(reserved_by_device_id, 1) = ?
                          AND reserved_room_id = ?
                        """,
                        (
                            peer_row["user_id"],
                            int(used_peer_opk_id),
                            sender_id,
                            int(sender_device_id),
                            room_id,
                        ),
                    )
                    conn.execute(
                        """
                        DELETE FROM one_time_prekeys
                        WHERE user_id = ?
                          AND key_id = ?
                          AND reserved_by_user_id = ?
                          AND reserved_room_id = ?
                        """,
                        (
                            peer_row["user_id"],
                            int(used_peer_opk_id),
                            sender_id,
                            room_id,
                        ),
                    )

            row = conn.execute(
                """
                SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                       COALESCE(m.sender_device_id, 1) AS sender_device_id,
                       u.display_name AS sender_name, u.avatar AS sender_avatar,
                       m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                       m.client_msg_id, m.delivered_at, m.read_at,
                       m.deleted_for_everyone_at, m.created_at
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.id = ?
                """,
                (msg_id,),
            ).fetchone()
            msg = dict(row)
            msg["reactions"] = []
            return self._normalize_message_dict(msg)

    def create_call_history_message(
        self,
        *,
        room_id: str,
        caller_id: str,
        call_id: str,
        payload_json: str,
        created_at_iso: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        """
        Persist an immutable, deduplicated call-history timeline record (`message_type='call_event'`)
        in the existing messages table keyed by `client_msg_id='call:<call_id>'`.
        Returns (message_dict, newly_created). Never touches E2EE keys or message ciphertext.
        """
        cleaned_call_id = (call_id or "").strip()[:56]
        if not room_id or not caller_id or not cleaned_call_id:
            return None, False
        client_key = f"call:{cleaned_call_id}"
        now = created_at_iso or utc_now_iso()
        msg_id = str(uuid.uuid4())

        select_existing_sql = """
            SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                   COALESCE(m.sender_device_id, 1) AS sender_device_id,
                   u.display_name AS sender_name, u.avatar AS sender_avatar,
                   m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                   m.client_msg_id, m.delivered_at, m.read_at,
                   m.deleted_for_everyone_at, m.created_at
            FROM messages m
            JOIN users u ON u.id = m.sender_id
            WHERE m.room_id = ? AND m.message_type = 'call_event' AND m.client_msg_id = ?
        """

        with self.connect(immediate=True) as conn:
            existing_row = conn.execute(select_existing_sql, (room_id, client_key)).fetchone()
            if existing_row:
                msg = dict(existing_row)
                msg["reactions"] = []
                return self._normalize_message_dict(msg), False

            room_exists = conn.execute(
                "SELECT 1 FROM rooms WHERE id = ?", (room_id,)
            ).fetchone()
            caller_exists = conn.execute(
                "SELECT 1 FROM users WHERE id = ?", (caller_id,)
            ).fetchone()
            if not room_exists or not caller_exists:
                return None, False

            try:
                conn.execute(
                    """
                    INSERT INTO messages (
                        id, room_id, sender_id, sender_device_id, content, message_type,
                        attachment_mime, reply_to_id, client_msg_id,
                        delivered_at, read_at, created_at
                    )
                    VALUES (?, ?, ?, 1, ?, 'call_event', NULL, NULL, ?, ?, NULL, ?)
                    """,
                    (
                        msg_id,
                        room_id,
                        caller_id,
                        payload_json,
                        client_key,
                        now,
                        now,
                    ),
                )
            except sqlite3.IntegrityError:
                raced = conn.execute(select_existing_sql, (room_id, client_key)).fetchone()
                if raced:
                    msg = dict(raced)
                    msg["reactions"] = []
                    return self._normalize_message_dict(msg), False
                return None, False

            # Surface conversation again if either participant had hidden it, while preserving cleared_before_seq
            conn.execute(
                "UPDATE room_members SET hidden_at = NULL WHERE room_id = ? AND hidden_at IS NOT NULL",
                (room_id,),
            )

            created_row = conn.execute(
                """
                SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                       COALESCE(m.sender_device_id, 1) AS sender_device_id,
                       u.display_name AS sender_name, u.avatar AS sender_avatar,
                       m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                       m.client_msg_id, m.delivered_at, m.read_at,
                       m.deleted_for_everyone_at, m.created_at
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.id = ?
                """,
                (msg_id,),
            ).fetchone()
            if not created_row:
                return None, False
            msg = dict(created_row)
            msg["reactions"] = []
            return self._normalize_message_dict(msg), True

    def get_room_messages(
        self,
        room_id: str,
        limit: int = 200,
        after_seq: int | None = None,
        before_seq: int | None = None,
        user_id: str | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        clamped_limit = max(1, min(limit, 500))
        fetch_limit = clamped_limit + 1
        with self.connect() as conn:
            cleared_before_seq = 0
            if user_id:
                rm_row = conn.execute(
                    "SELECT COALESCE(cleared_before_seq, 0) AS cleared_before_seq FROM room_members WHERE room_id = ? AND user_id = ?",
                    (room_id, user_id),
                ).fetchone()
                if rm_row:
                    cleared_before_seq = int(rm_row["cleared_before_seq"] or 0)

            user_filter_sql = (
                "AND m.rowid > ? "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM message_user_deletions mud "
                "  WHERE mud.message_id = m.id AND mud.user_id = ?"
                ")"
                if user_id
                else ""
            )
            user_filter_params: tuple[Any, ...] = (
                (cleared_before_seq, user_id) if user_id else ()
            )

            if after_seq is not None:
                rows = conn.execute(
                    f"""
                    SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                           COALESCE(m.sender_device_id, 1) AS sender_device_id,
                           u.display_name AS sender_name, u.avatar AS sender_avatar,
                           m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                           m.client_msg_id, m.delivered_at, m.read_at,
                           m.deleted_for_everyone_at, m.created_at
                    FROM messages m
                    JOIN users u ON u.id = m.sender_id
                    WHERE m.room_id = ? AND m.rowid > ? {user_filter_sql}
                    ORDER BY m.rowid ASC
                    LIMIT ?
                    """,
                    (room_id, int(after_seq), *user_filter_params, fetch_limit),
                ).fetchall()
                has_more = len(rows) > clamped_limit
                trimmed = rows[:clamped_limit]
                messages = [dict(r) for r in trimmed]
            elif before_seq is not None:
                rows = conn.execute(
                    f"""
                    SELECT seq_id, id, room_id, sender_id, sender_device_id, sender_name, sender_avatar,
                           content, message_type, attachment_mime, reply_to_id,
                           client_msg_id, delivered_at, read_at, deleted_for_everyone_at, created_at
                    FROM (
                        SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                               COALESCE(m.sender_device_id, 1) AS sender_device_id,
                               u.display_name AS sender_name, u.avatar AS sender_avatar,
                               m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                               m.client_msg_id, m.delivered_at, m.read_at,
                               m.deleted_for_everyone_at, m.created_at
                        FROM messages m
                        JOIN users u ON u.id = m.sender_id
                        WHERE m.room_id = ? AND m.rowid < ? {user_filter_sql}
                        ORDER BY m.rowid DESC
                        LIMIT ?
                    )
                    ORDER BY seq_id ASC
                    """,
                    (room_id, int(before_seq), *user_filter_params, fetch_limit),
                ).fetchall()
                has_more = len(rows) > clamped_limit
                trimmed = rows[len(rows) - clamped_limit :] if has_more else rows
                messages = [dict(r) for r in trimmed]
            else:
                rows = conn.execute(
                    f"""
                    SELECT seq_id, id, room_id, sender_id, sender_device_id, sender_name, sender_avatar,
                           content, message_type, attachment_mime, reply_to_id,
                           client_msg_id, delivered_at, read_at, deleted_for_everyone_at, created_at
                    FROM (
                        SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                               COALESCE(m.sender_device_id, 1) AS sender_device_id,
                               u.display_name AS sender_name, u.avatar AS sender_avatar,
                               m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                               m.client_msg_id, m.delivered_at, m.read_at,
                               m.deleted_for_everyone_at, m.created_at
                        FROM messages m
                        JOIN users u ON u.id = m.sender_id
                        WHERE m.room_id = ? {user_filter_sql}
                        ORDER BY m.created_at DESC, m.rowid DESC
                        LIMIT ?
                    )
                    ORDER BY created_at ASC, seq_id ASC
                    """,
                    (room_id, *user_filter_params, fetch_limit),
                ).fetchall()
                has_more = len(rows) > clamped_limit
                trimmed = rows[len(rows) - clamped_limit :] if has_more else rows
                messages = [dict(r) for r in trimmed]

            reactions_map = self._fetch_reactions_for_messages(
                conn, [m["id"] for m in messages]
            )
            for m in messages:
                m["reactions"] = reactions_map.get(m["id"], [])
                self._normalize_message_dict(m)
            return messages, has_more

    def get_room_deletion_sync_state(
        self, room_id: str, user_id: str
    ) -> dict[str, Any]:
        """Return authoritative deletion state for (room_id, user_id) so offline/reconnecting devices reconcile deletions."""
        with self.connect() as conn:
            rm_row = conn.execute(
                "SELECT COALESCE(cleared_before_seq, 0) AS cleared_before_seq FROM room_members WHERE room_id = ? AND user_id = ?",
                (room_id, user_id),
            ).fetchone()
            cleared_before_seq = int(rm_row["cleared_before_seq"] or 0) if rm_row else 0

            me_rows = conn.execute(
                """
                SELECT message_id
                FROM message_user_deletions
                WHERE room_id = ? AND user_id = ?
                """,
                (room_id, user_id),
            ).fetchall()
            deleted_for_me_ids = [r["message_id"] for r in me_rows]

            everyone_rows = conn.execute(
                """
                SELECT m.id
                FROM messages m
                WHERE m.room_id = ?
                  AND m.rowid > ?
                  AND m.deleted_for_everyone_at IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM message_user_deletions mud
                      WHERE mud.message_id = m.id AND mud.user_id = ?
                  )
                """,
                (room_id, cleared_before_seq, user_id),
            ).fetchall()
            deleted_for_everyone_ids = [r["id"] for r in everyone_rows]

            return {
                "cleared_before_seq": cleared_before_seq,
                "deleted_for_me_ids": deleted_for_me_ids,
                "deleted_for_everyone_ids": deleted_for_everyone_ids,
            }

    def mark_messages_delivered(
        self, room_id: str, recipient_id: str
    ) -> tuple[list[str], str]:
        """Mark all undelivered messages in room_id sent by the peer as delivered."""
        now = utc_now_iso()
        with self.connect(immediate=True) as conn:
            rows = conn.execute(
                """
                SELECT id FROM messages
                WHERE room_id = ? AND sender_id != ? AND delivered_at IS NULL
                """,
                (room_id, recipient_id),
            ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE messages SET delivered_at = ? WHERE id IN ({placeholders})",
                    (now, *ids),
                )
            return ids, now

    def mark_messages_read(
        self, room_id: str, reader_id: str, message_ids: list[str] | None = None
    ) -> tuple[list[str], str]:
        """Mark unread messages sent by the peer in room_id as read (and delivered)."""
        now = utc_now_iso()
        with self.connect(immediate=True) as conn:
            if message_ids:
                placeholders = ",".join("?" for _ in message_ids)
                rows = conn.execute(
                    f"""
                    SELECT id FROM messages
                    WHERE room_id = ? AND sender_id != ? AND read_at IS NULL
                      AND id IN ({placeholders})
                    """,
                    (room_id, reader_id, *message_ids),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id FROM messages
                    WHERE room_id = ? AND sender_id != ? AND read_at IS NULL
                    """,
                    (room_id, reader_id),
                ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"""
                    UPDATE messages
                    SET delivered_at = COALESCE(delivered_at, ?),
                        read_at = ?
                    WHERE id IN ({placeholders})
                    """,
                    (now, now, *ids),
                )
            return ids, now

    def toggle_reaction(
        self, room_id: str, message_id: str, user_id: str, emoji: str
    ) -> tuple[list[dict[str, Any]] | None, str | None]:
        """
        Toggle an emoji reaction on a message in room_id.
        Returns (reactions_list, error_code).
        """
        if emoji not in ALLOWED_REACTION_EMOJIS:
            return None, "invalid_emoji"

        with self.connect(immediate=True) as conn:
            msg_row = conn.execute(
                """
                SELECT m.id FROM messages m
                WHERE m.id = ? AND m.room_id = ?
                  AND m.deleted_for_everyone_at IS NULL
                  AND NOT EXISTS (
                      SELECT 1 FROM message_user_deletions mud
                      WHERE mud.message_id = m.id AND mud.user_id = ?
                  )
                """,
                (message_id, room_id, user_id),
            ).fetchone()
            if not msg_row:
                return None, "not_found"

            existing = conn.execute(
                """
                SELECT 1 FROM message_reactions
                WHERE message_id = ? AND user_id = ? AND emoji = ?
                """,
                (message_id, user_id, emoji),
            ).fetchone()

            if existing:
                conn.execute(
                    """
                    DELETE FROM message_reactions
                    WHERE message_id = ? AND user_id = ? AND emoji = ?
                    """,
                    (message_id, user_id, emoji),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO message_reactions (message_id, user_id, emoji, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (message_id, user_id, emoji, utc_now_iso()),
                )

            reactions_map = self._fetch_reactions_for_messages(conn, [message_id])
            return reactions_map.get(message_id, []), None

    def delete_message_for_everyone(
        self, room_id: str, message_id: str, requester_id: str
    ) -> tuple[str | None, str | None]:
        """
        Tombstone a message in room_id for both participants only if requester_id is
        the original sender. Permanently scrubs ciphertext and clears reactions while
        preserving message ID/seq_id for deterministic placeholder rendering and offline sync.
        Returns (deleted_at_iso, error_code) where error_code is None, 'not_found', or 'forbidden'.
        """
        now = utc_now_iso()
        with self.connect(immediate=True) as conn:
            rm_row = conn.execute(
                "SELECT COALESCE(cleared_before_seq, 0) AS cleared_before_seq FROM room_members WHERE room_id = ? AND user_id = ? AND hidden_at IS NULL",
                (room_id, requester_id),
            ).fetchone()
            if not rm_row:
                return None, "forbidden"
            cleared_before_seq = int(rm_row["cleared_before_seq"] or 0)

            row = conn.execute(
                "SELECT rowid AS seq_id, id, sender_id, deleted_for_everyone_at FROM messages WHERE id = ? AND room_id = ?",
                (message_id, room_id),
            ).fetchone()
            if not row or int(row["seq_id"]) <= cleared_before_seq:
                return None, "not_found"
            if row["sender_id"] != requester_id:
                return None, "forbidden"

            deleted_at = row["deleted_for_everyone_at"] or now
            conn.execute(
                """
                UPDATE messages
                SET content = '',
                    attachment_mime = NULL,
                    deleted_for_everyone_at = COALESCE(deleted_for_everyone_at, ?),
                    deleted_by_user_id = COALESCE(deleted_by_user_id, ?)
                WHERE id = ? AND room_id = ? AND sender_id = ?
                """,
                (deleted_at, requester_id, message_id, room_id, requester_id),
            )
            conn.execute(
                "DELETE FROM message_reactions WHERE message_id = ?",
                (message_id,),
            )
            return deleted_at, None

    def delete_message_for_user(
        self, room_id: str, message_id: str, requester_id: str
    ) -> str | None:
        """
        Hide a message in room_id only for requester_id (works for own or peer messages).
        Returns None on success, 'forbidden' if requester is not an active member,
        or 'not_found' if the message does not exist in requester's visible history.
        """
        now = utc_now_iso()
        with self.connect(immediate=True) as conn:
            rm_row = conn.execute(
                "SELECT COALESCE(cleared_before_seq, 0) AS cleared_before_seq FROM room_members WHERE room_id = ? AND user_id = ? AND hidden_at IS NULL",
                (room_id, requester_id),
            ).fetchone()
            if not rm_row:
                return "forbidden"
            cleared_before_seq = int(rm_row["cleared_before_seq"] or 0)

            msg_row = conn.execute(
                "SELECT rowid AS seq_id, id FROM messages WHERE id = ? AND room_id = ?",
                (message_id, room_id),
            ).fetchone()
            if not msg_row or int(msg_row["seq_id"]) <= cleared_before_seq:
                return "not_found"

            conn.execute(
                """
                INSERT OR IGNORE INTO message_user_deletions (room_id, message_id, user_id, deleted_at)
                VALUES (?, ?, ?, ?)
                """,
                (room_id, message_id, requester_id, now),
            )
            return None

    def delete_message(
        self, room_id: str, message_id: str, requester_id: str
    ) -> str | None:
        """Backward-compatible wrapper for deleting a message for everyone."""
        _, err = self.delete_message_for_everyone(room_id, message_id, requester_id)
        return err

    def delete_conversation_for_user(
        self, room_id: str, user_id: str
    ) -> tuple[int | None, str | None]:
        """
        Delete/hide a conversation and all its prior history only for user_id.
        Never deletes the room, its messages, or the other participant's membership/history.
        Returns (cleared_before_seq, error_code) where error_code is None, 'not_found', or 'forbidden'.
        """
        now = utc_now_iso()
        with self.connect(immediate=True) as conn:
            room_row = conn.execute(
                "SELECT id FROM rooms WHERE id = ?",
                (room_id,),
            ).fetchone()
            if not room_row:
                return None, "not_found"

            rm_row = conn.execute(
                "SELECT COALESCE(cleared_before_seq, 0) AS cleared_before_seq FROM room_members WHERE room_id = ? AND user_id = ?",
                (room_id, user_id),
            ).fetchone()
            if not rm_row:
                return None, "forbidden"

            max_row = conn.execute(
                "SELECT COALESCE(MAX(rowid), 0) AS max_seq FROM messages WHERE room_id = ?",
                (room_id,),
            ).fetchone()
            max_seq = int(max_row["max_seq"] or 0) if max_row else 0
            new_cleared_seq = max(int(rm_row["cleared_before_seq"] or 0), max_seq)

            conn.execute(
                """
                UPDATE room_members
                SET hidden_at = COALESCE(hidden_at, ?),
                    cleared_before_seq = ?
                WHERE room_id = ? AND user_id = ?
                """,
                (now, new_cleared_seq, room_id, user_id),
            )
            return new_cleared_seq, None

    def list_user_devices(
        self, user_id: str, current_device_id: int = 1
    ) -> list[dict[str, Any]]:
        with self.connect() as conn:
            devices = self._fetch_active_devices_for_user(conn, user_id)
            for d in devices:
                d["is_current"] = int(d["device_id"]) == int(current_device_id)
            return devices

    def revoke_user_device(
        self,
        user_id: str,
        revoker_device_id: int,
        target_device_id: int,
        revocation_signature: str | None = None,
        revoked_at_iso: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Revoke an active device belonging to user_id.
        Any active device belonging to user_id may revoke another device, provided at least
        one active device remains (or if revoking another device).
        """
        now = revoked_at_iso or utc_now_iso()
        revoked_marker = f"revoked:{uuid.uuid4().hex}:{secrets.token_hex(16)}"
        with self.connect(immediate=True) as conn:
            active_rows = conn.execute(
                """
                SELECT device_id, device_identity_key
                FROM user_devices
                WHERE user_id = ? AND revoked_at IS NULL
                ORDER BY device_id ASC
                """,
                (user_id,),
            ).fetchall()
            active_ids = [int(r["device_id"]) for r in active_rows]
            if int(revoker_device_id) not in active_ids:
                return None, "forbidden"
            if int(target_device_id) not in active_ids:
                return None, "not_found"
            if len(active_ids) <= 1 and int(target_device_id) == int(revoker_device_id):
                return None, "cannot_revoke_last_device"

            conn.execute(
                """
                UPDATE user_devices
                SET session_token = ?,
                    revoked_at = ?,
                    revoked_by_device_id = ?,
                    revocation_signature = ?
                WHERE user_id = ? AND device_id = ?
                """,
                (
                    revoked_marker,
                    now,
                    int(revoker_device_id),
                    revocation_signature,
                    user_id,
                    int(target_device_id),
                ),
            )
            conn.execute(
                "DELETE FROM device_one_time_prekeys WHERE user_id = ? AND device_id = ?",
                (user_id, int(target_device_id)),
            )
            conn.execute(
                "DELETE FROM device_push_tokens WHERE user_id = ? AND device_id = ?",
                (user_id, int(target_device_id)),
            )
            conn.execute(
                "DELETE FROM device_web_push_subscriptions WHERE user_id = ? AND device_id = ?",
                (user_id, int(target_device_id)),
            )
            if int(target_device_id) == 1:
                conn.execute(
                    "DELETE FROM one_time_prekeys WHERE user_id = ?",
                    (user_id,),
                )

            devices = self._fetch_active_devices_for_user(conn, user_id)
            for d in devices:
                d["is_current"] = int(d["device_id"]) == int(revoker_device_id)
            revoked_devices = self._fetch_revoked_devices_for_user(conn, user_id)
            return {
                "revoked_device_id": int(target_device_id),
                "revoked_at": now,
                "devices": devices,
                "revoked_devices": revoked_devices,
            }, None

    def create_device_link_request(
        self,
        device_name: str,
        link_ephemeral_pub: str,
        device_identity_key: str,
        registration_id: int,
        signed_prekey_id: int,
        signed_prekey: str,
        signed_prekey_signature: str,
        one_time_prekeys: list[dict[str, Any]],
    ) -> dict[str, Any]:
        link_id = str(uuid.uuid4())
        link_token = secrets.token_urlsafe(32)
        link_token_hash = hash_session_token(link_token)
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        expires_iso = (now_dt + timedelta(seconds=LINK_REQUEST_TTL_SECONDS)).isoformat()
        clean_name = (device_name or "").strip()[:32] or "Companion Device"

        with self.connect(immediate=True) as conn:
            # Purge expired unapproved link requests
            conn.execute(
                "DELETE FROM device_link_requests WHERE expires_at < ?",
                (now_iso,),
            )
            conn.execute(
                """
                INSERT INTO device_link_requests (
                    link_id, link_token_hash, new_device_name, link_ephemeral_pub,
                    new_device_identity_key, new_registration_id,
                    new_signed_prekey_id, new_signed_prekey, new_signed_prekey_signature,
                    new_one_time_prekeys_json,
                    approved_by_user_id, approved_by_device_id, assigned_device_id,
                    device_certificate, approver_ephemeral_pub, encrypted_sync_payload,
                    completed_at, expires_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, NULL, NULL, ?, ?)
                """,
                (
                    link_id,
                    link_token_hash,
                    clean_name,
                    link_ephemeral_pub,
                    device_identity_key,
                    int(registration_id),
                    int(signed_prekey_id),
                    signed_prekey,
                    signed_prekey_signature,
                    json.dumps(one_time_prekeys),
                    expires_iso,
                    now_iso,
                ),
            )

        return {
            "link_id": link_id,
            "link_token": link_token,
            "device_name": clean_name,
            "link_ephemeral_pub": link_ephemeral_pub,
            "device_identity_key": device_identity_key,
            "expires_at": expires_iso,
            "created_at": now_iso,
        }

    def get_device_link_request_for_approval(
        self, link_id: str, approver_user_id: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        now_dt = datetime.now(timezone.utc)
        with self.connect(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT link_id, new_device_name, link_ephemeral_pub,
                       new_device_identity_key, new_registration_id,
                       new_signed_prekey_id, new_signed_prekey, new_signed_prekey_signature,
                       approved_by_user_id, assigned_device_id, expires_at, created_at
                FROM device_link_requests
                WHERE link_id = ?
                """,
                (link_id.strip(),),
            ).fetchone()
            if not row:
                return None, "not_found"

            try:
                exp_dt = datetime.fromisoformat(row["expires_at"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    return None, "expired"
            except ValueError:
                return None, "expired"

            if row["approved_by_user_id"] and row["approved_by_user_id"] != approver_user_id:
                return None, "already_approved"

            active_cnt_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt, COALESCE(MAX(device_id), 1) AS max_id
                FROM user_devices
                WHERE user_id = ? AND revoked_at IS NULL
                """,
                (approver_user_id,),
            ).fetchone()
            active_cnt = int(active_cnt_row["cnt"]) if active_cnt_row else 0
            if active_cnt >= MAX_DEVICES_PER_USER and not row["assigned_device_id"]:
                return None, "max_devices_reached"

            max_any_row = conn.execute(
                "SELECT COALESCE(MAX(device_id), 1) AS max_id FROM user_devices WHERE user_id = ?",
                (approver_user_id,),
            ).fetchone()
            candidate_device_id = (
                int(row["assigned_device_id"])
                if row["assigned_device_id"]
                else (int(max_any_row["max_id"]) + 1 if max_any_row else 2)
            )
            if not row["assigned_device_id"]:
                conn.execute(
                    "UPDATE device_link_requests SET assigned_device_id = ? WHERE link_id = ?",
                    (candidate_device_id, link_id.strip()),
                )

            return {
                "link_id": row["link_id"],
                "device_name": row["new_device_name"],
                "candidate_device_id": candidate_device_id,
                "link_ephemeral_pub": row["link_ephemeral_pub"],
                "device_identity_key": row["new_device_identity_key"],
                "registration_id": int(row["new_registration_id"]),
                "signed_prekey_id": int(row["new_signed_prekey_id"]),
                "signed_prekey": row["new_signed_prekey"],
                "signed_prekey_signature": row["new_signed_prekey_signature"],
                "expires_at": row["expires_at"],
            }, None

    def approve_device_link_request(
        self,
        link_id: str,
        approver_user_id: str,
        approver_device_id: int,
        assigned_device_id: int,
        device_certificate: Any,
        approver_ephemeral_pub: str | None = None,
        encrypted_sync_payload: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        with self.connect(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT link_id, new_device_name, link_ephemeral_pub,
                       new_device_identity_key, new_registration_id,
                       new_signed_prekey_id, new_signed_prekey, new_signed_prekey_signature,
                       new_one_time_prekeys_json,
                       approved_by_user_id, assigned_device_id, expires_at
                FROM device_link_requests
                WHERE link_id = ?
                """,
                (link_id.strip(),),
            ).fetchone()
            if not row:
                return None, "not_found"

            try:
                exp_dt = datetime.fromisoformat(row["expires_at"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    return None, "expired"
            except ValueError:
                return None, "expired"

            if row["approved_by_user_id"]:
                return None, "already_approved"

            active_rows = conn.execute(
                """
                SELECT device_id FROM user_devices
                WHERE user_id = ? AND revoked_at IS NULL
                """,
                (approver_user_id,),
            ).fetchall()
            active_ids = [int(r["device_id"]) for r in active_rows]
            if int(approver_device_id) not in active_ids:
                return None, "forbidden"
            if len(active_ids) >= MAX_DEVICES_PER_USER:
                return None, "max_devices_reached"

            max_any_row = conn.execute(
                "SELECT COALESCE(MAX(device_id), 1) AS max_id FROM user_devices WHERE user_id = ?",
                (approver_user_id,),
            ).fetchone()
            expected_next_id = (
                int(row["assigned_device_id"])
                if row["assigned_device_id"]
                else (int(max_any_row["max_id"]) + 1 if max_any_row else 2)
            )
            if int(assigned_device_id) != expected_next_id:
                return None, "device_id_mismatch"

            cert_str = (
                json.dumps(device_certificate)
                if isinstance(device_certificate, (dict, list))
                else str(device_certificate)
            )

            conn.execute(
                """
                UPDATE device_link_requests
                SET approved_by_user_id = ?,
                    approved_by_device_id = ?,
                    assigned_device_id = ?,
                    device_certificate = ?,
                    approver_ephemeral_pub = ?,
                    encrypted_sync_payload = ?
                WHERE link_id = ?
                """,
                (
                    approver_user_id,
                    int(approver_device_id),
                    int(assigned_device_id),
                    cert_str,
                    approver_ephemeral_pub,
                    encrypted_sync_payload,
                    link_id.strip(),
                ),
            )

            return {
                "link_id": row["link_id"],
                "approved": True,
                "user_id": approver_user_id,
                "assigned_device_id": int(assigned_device_id),
                "device_name": row["new_device_name"],
            }, None

    def complete_device_link_request(
        self, link_id: str, link_token: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        if not link_token or not isinstance(link_token, str):
            return None, "unauthorized"
        token_hash = hash_session_token(link_token.strip())
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()

        with self.connect(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT link_id, link_token_hash, new_device_name, link_ephemeral_pub,
                       new_device_identity_key, new_registration_id,
                       new_signed_prekey_id, new_signed_prekey, new_signed_prekey_signature,
                       new_one_time_prekeys_json,
                       approved_by_user_id, approved_by_device_id, assigned_device_id,
                       device_certificate, approver_ephemeral_pub, encrypted_sync_payload,
                       completed_at, expires_at
                FROM device_link_requests
                WHERE link_id = ?
                """,
                (link_id.strip(),),
            ).fetchone()
            if not row:
                return None, "not_found"
            if not secrets.compare_digest(row["link_token_hash"], token_hash):
                return None, "unauthorized"

            try:
                exp_dt = datetime.fromisoformat(row["expires_at"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                if now_dt > exp_dt:
                    return None, "expired"
            except ValueError:
                return None, "expired"

            if not row["approved_by_user_id"] or not row["assigned_device_id"]:
                return None, "pending_approval"

            user_id = str(row["approved_by_user_id"])
            device_id = int(row["assigned_device_id"])

            active_cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM user_devices WHERE user_id = ? AND revoked_at IS NULL",
                (user_id,),
            ).fetchone()
            if active_cnt_row and int(active_cnt_row["cnt"]) >= MAX_DEVICES_PER_USER:
                return None, "max_devices_reached"

            raw_session_token = secrets.token_urlsafe(32)
            session_token_hash = hash_session_token(raw_session_token)

            conn.execute(
                """
                INSERT INTO user_devices (
                    user_id, device_id, device_name, session_token, registration_id,
                    device_identity_key, device_certificate,
                    signed_prekey_id, signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                    created_at, last_active_at, revoked_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    user_id,
                    device_id,
                    row["new_device_name"],
                    session_token_hash,
                    int(row["new_registration_id"]),
                    row["new_device_identity_key"],
                    row["device_certificate"],
                    int(row["new_signed_prekey_id"]),
                    row["new_signed_prekey"],
                    row["new_signed_prekey_signature"],
                    now_iso,
                    now_iso,
                    now_iso,
                ),
            )

            try:
                opks = json.loads(row["new_one_time_prekeys_json"] or "[]")
            except Exception:
                opks = []

            for opk in opks:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO device_one_time_prekeys (
                        user_id, device_id, key_id, public_key,
                        reserved_by_user_id, reserved_by_device_id, reserved_room_id, reserved_at, created_at
                    )
                    VALUES (?, ?, ?, ?, NULL, NULL, NULL, NULL, ?)
                    """,
                    (
                        user_id,
                        device_id,
                        int(opk["key_id"]),
                        str(opk["public_key"]),
                        now_iso,
                    ),
                )

            conn.execute(
                "DELETE FROM device_link_requests WHERE link_id = ?",
                (link_id.strip(),),
            )

            user_row = conn.execute(
                """
                SELECT id, display_name, avatar, public_key,
                       identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()
            user_dict = dict(user_row)
            user_dict["device_id"] = device_id
            user_dict["device_name"] = row["new_device_name"]
            user_dict["device_identity_key"] = row["new_device_identity_key"]
            user_dict["devices"] = self._fetch_active_devices_for_user(conn, user_id)
            user_dict["revoked_devices"] = self._fetch_revoked_devices_for_user(conn, user_id)

            cert_parsed: Any = None
            if row["device_certificate"]:
                try:
                    cert_parsed = json.loads(row["device_certificate"])
                except Exception:
                    cert_parsed = row["device_certificate"]

            return {
                "user": user_dict,
                "device_id": device_id,
                "device_name": row["new_device_name"],
                "session_token": raw_session_token,
                "device_certificate": cert_parsed,
                "approver_ephemeral_pub": row["approver_ephemeral_pub"],
                "encrypted_sync_payload": row["encrypted_sync_payload"],
            }, None

    def upsert_device_push_token(
        self,
        user_id: str,
        device_id: int,
        fcm_token: str,
        platform: str = "android",
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Register or refresh an FCM push token for an active authenticated (user_id, device_id).
        If the same fcm_token was previously bound to another user or device, that old binding
        is deleted first so cross-account notifications never occur on a shared/reset phone.
        """
        now = utc_now_iso()
        target_did = int(device_id)
        cleaned_platform = (platform or "android").strip().lower()
        cleaned_token = fcm_token.strip()
        with self.connect(immediate=True) as conn:
            dev_row = conn.execute(
                """
                SELECT device_id FROM user_devices
                WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
                """,
                (user_id, target_did),
            ).fetchone()
            if not dev_row:
                return None, "device_not_found"

            conn.execute(
                """
                DELETE FROM device_push_tokens
                WHERE fcm_token = ? AND NOT (user_id = ? AND device_id = ?)
                """,
                (cleaned_token, user_id, target_did),
            )
            conn.execute(
                """
                INSERT INTO device_push_tokens (
                    user_id, device_id, platform, fcm_token, updated_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, device_id) DO UPDATE SET
                    platform = excluded.platform,
                    fcm_token = excluded.fcm_token,
                    updated_at = excluded.updated_at
                """,
                (user_id, target_did, cleaned_platform, cleaned_token, now, now),
            )

        return {
            "user_id": user_id,
            "device_id": target_did,
            "platform": cleaned_platform,
            "registered": True,
            "updated_at": now,
        }, None

    def delete_device_push_token(self, user_id: str, device_id: int) -> bool:
        """Delete the push token registered for (user_id, device_id)."""
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM device_push_tokens WHERE user_id = ? AND device_id = ?",
                (user_id, int(device_id)),
            )
            return (cur.rowcount or 0) > 0

    def delete_push_token_by_value(self, fcm_token: str) -> bool:
        """Delete a stale or unregistered push token by its token value."""
        cleaned = (fcm_token or "").strip()
        if not cleaned:
            return False
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM device_push_tokens WHERE fcm_token = ?",
                (cleaned,),
            )
            return (cur.rowcount or 0) > 0

    def get_device_push_token(
        self, user_id: str, device_id: int
    ) -> dict[str, Any] | None:
        """Fetch push token metadata for (user_id, device_id)."""
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT p.user_id, p.device_id, p.platform, p.fcm_token, p.updated_at, p.created_at
                FROM device_push_tokens p
                JOIN user_devices d ON d.user_id = p.user_id AND d.device_id = p.device_id
                WHERE p.user_id = ? AND p.device_id = ? AND d.revoked_at IS NULL
                """,
                (user_id, int(device_id)),
            ).fetchone()
            return dict(row) if row else None

    def get_room_recipient_push_targets(
        self, room_id: str, sender_id: str
    ) -> list[dict[str, Any]]:
        """
        Return all active (non-revoked) devices with registered push tokens belonging to
        members of room_id other than sender_id.
        """
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT p.user_id, p.device_id, p.platform, p.fcm_token
                FROM room_members rm
                JOIN user_devices d
                  ON d.user_id = rm.user_id AND d.revoked_at IS NULL
                JOIN device_push_tokens p
                  ON p.user_id = d.user_id AND p.device_id = d.device_id
                WHERE rm.room_id = ? AND rm.user_id != ?
                ORDER BY p.user_id ASC, p.device_id ASC
                """,
                (room_id, sender_id),
            ).fetchall()
            return [
                {
                    "user_id": str(r["user_id"]),
                    "device_id": int(r["device_id"]),
                    "platform": str(r["platform"]),
                    "fcm_token": str(r["fcm_token"]),
                }
                for r in rows
            ]

    def upsert_device_web_push_subscription(
        self,
        user_id: str,
        device_id: int,
        endpoint: str,
        p256dh: str,
        auth: str,
        user_agent: str | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Register or refresh a W3C Web Push subscription for an active authenticated (user_id, device_id).
        If the same endpoint was previously bound to another user or device, that old binding
        is deleted first so cross-account notifications never occur on a shared browser profile.
        """
        now = utc_now_iso()
        target_did = int(device_id)
        cleaned_endpoint = endpoint.strip()
        cleaned_p256dh = p256dh.strip()
        cleaned_auth = auth.strip()
        cleaned_ua = (user_agent or "").strip()[:256] or None

        with self.connect(immediate=True) as conn:
            dev_row = conn.execute(
                """
                SELECT device_id FROM user_devices
                WHERE user_id = ? AND device_id = ? AND revoked_at IS NULL
                """,
                (user_id, target_did),
            ).fetchone()
            if not dev_row:
                return None, "device_not_found"

            conn.execute(
                """
                DELETE FROM device_web_push_subscriptions
                WHERE endpoint = ? AND NOT (user_id = ? AND device_id = ?)
                """,
                (cleaned_endpoint, user_id, target_did),
            )
            conn.execute(
                """
                INSERT INTO device_web_push_subscriptions (
                    user_id, device_id, endpoint, p256dh, auth, user_agent, updated_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id, device_id) DO UPDATE SET
                    endpoint = excluded.endpoint,
                    p256dh = excluded.p256dh,
                    auth = excluded.auth,
                    user_agent = excluded.user_agent,
                    updated_at = excluded.updated_at
                """,
                (
                    user_id,
                    target_did,
                    cleaned_endpoint,
                    cleaned_p256dh,
                    cleaned_auth,
                    cleaned_ua,
                    now,
                    now,
                ),
            )

        return {
            "user_id": user_id,
            "device_id": target_did,
            "platform": "web",
            "registered": True,
            "updated_at": now,
        }, None

    def delete_device_web_push_subscription(
        self, user_id: str, device_id: int
    ) -> bool:
        """Delete the Web Push subscription registered for (user_id, device_id)."""
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM device_web_push_subscriptions WHERE user_id = ? AND device_id = ?",
                (user_id, int(device_id)),
            )
            return (cur.rowcount or 0) > 0

    def delete_web_push_subscription_by_endpoint(self, endpoint: str) -> bool:
        """Delete an expired or unsubscribed Web Push subscription by its endpoint URL."""
        cleaned = (endpoint or "").strip()
        if not cleaned:
            return False
        with self.connect(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM device_web_push_subscriptions WHERE endpoint = ?",
                (cleaned,),
            )
            return (cur.rowcount or 0) > 0

    def get_device_web_push_subscription(
        self, user_id: str, device_id: int
    ) -> dict[str, Any] | None:
        """Fetch Web Push subscription metadata for (user_id, device_id)."""
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT w.user_id, w.device_id, w.endpoint, w.p256dh, w.auth,
                       w.user_agent, w.updated_at, w.created_at
                FROM device_web_push_subscriptions w
                JOIN user_devices d ON d.user_id = w.user_id AND d.device_id = w.device_id
                WHERE w.user_id = ? AND w.device_id = ? AND d.revoked_at IS NULL
                """,
                (user_id, int(device_id)),
            ).fetchone()
            return dict(row) if row else None

    def get_room_recipient_web_push_targets(
        self, room_id: str, sender_id: str
    ) -> list[dict[str, Any]]:
        """
        Return all active (non-revoked) devices with registered Web Push subscriptions
        belonging to members of room_id other than sender_id.
        """
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT w.user_id, w.device_id, w.endpoint, w.p256dh, w.auth
                FROM room_members rm
                JOIN user_devices d
                  ON d.user_id = rm.user_id AND d.revoked_at IS NULL
                JOIN device_web_push_subscriptions w
                  ON w.user_id = d.user_id AND w.device_id = d.device_id
                WHERE rm.room_id = ? AND rm.user_id != ?
                ORDER BY w.user_id ASC, w.device_id ASC
                """,
                (room_id, sender_id),
            ).fetchall()
            return [
                {
                    "user_id": str(r["user_id"]),
                    "device_id": int(r["device_id"]),
                    "endpoint": str(r["endpoint"]),
                    "p256dh": str(r["p256dh"]),
                    "auth": str(r["auth"]),
                }
                for r in rows
            ]
