import hashlib
import os
import secrets
import sqlite3
import string
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Generator

DEFAULT_DB_PATH = os.environ.get(
    "HORIZON_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "horizonchat.db"),
)

DEFAULT_SESSION_TTL_SECONDS = int(
    os.environ.get("HORIZON_SESSION_TTL_SECONDS", str(30 * 24 * 3600))
)
MAX_USER_ROOMS_LIMIT = 100

# Unambiguous uppercase alphanumeric alphabet for secure room invite codes (32^10 = 50 bits entropy)
INVITE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
AVATAR_PRESETS = [
    "nebula",
    "supernova",
    "pulsar",
    "quasar",
    "eclipse",
    "cosmos",
    "aurora",
    "vortex",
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
        self.init_db()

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
                    created_at TEXT NOT NULL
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
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE,
                    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
                    FOREIGN KEY (reply_to_id) REFERENCES messages(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_messages_room_created ON messages(room_id, created_at);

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

            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_unique_client_msg
                    ON messages(room_id, sender_id, client_msg_id)
                    WHERE client_msg_id IS NOT NULL;
                """
            )

        if self.db_path and self.db_path != ":memory:" and os.path.exists(self.db_path):
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def create_anonymous_user(
        self,
        display_name: str | None = None,
        avatar: str | None = None,
        public_key: str | None = None,
    ) -> dict[str, Any]:
        user_id = str(uuid.uuid4())
        raw_session_token = secrets.token_urlsafe(32)
        token_hash = hash_session_token(raw_session_token)
        name = (display_name or "").strip() or generate_default_name()
        chosen_avatar = avatar if avatar in AVATAR_PRESETS else secrets.choice(AVATAR_PRESETS)
        now = utc_now_iso()

        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO users (id, session_token, display_name, avatar, public_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (user_id, token_hash, name, chosen_avatar, public_key, now),
            )

        return {
            "id": user_id,
            "session_token": raw_session_token,
            "display_name": name,
            "avatar": chosen_avatar,
            "public_key": public_key,
            "identity_key": None,
            "registration_id": None,
            "signed_prekey_id": None,
            "signed_prekey": None,
            "signed_prekey_signature": None,
            "signed_prekey_updated_at": None,
            "created_at": now,
        }

    def get_user_by_token(self, session_token: str | None) -> dict[str, Any] | None:
        if not session_token or not isinstance(session_token, str):
            return None
        cleaned_token = session_token.strip()
        if not cleaned_token or len(cleaned_token) > 256:
            return None
        token_hash = hash_session_token(cleaned_token)
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, session_token, display_name, avatar, public_key,
                       identity_key, registration_id, signed_prekey_id,
                       signed_prekey, signed_prekey_signature, signed_prekey_updated_at,
                       created_at
                FROM users
                WHERE session_token = ?
                """,
                (token_hash,),
            ).fetchone()
            if not row:
                return None
            if not secrets.compare_digest(row["session_token"], token_hash):
                return None
            if self.session_ttl_seconds > 0:
                try:
                    created_dt = datetime.fromisoformat(row["created_at"])
                    if created_dt.tzinfo is None:
                        created_dt = created_dt.replace(tzinfo=timezone.utc)
                    age_seconds = (datetime.now(timezone.utc) - created_dt).total_seconds()
                    if age_seconds > self.session_ttl_seconds:
                        return None
                except ValueError:
                    return None
            return {
                "id": row["id"],
                "display_name": row["display_name"],
                "avatar": row["avatar"],
                "public_key": row["public_key"],
                "identity_key": row["identity_key"],
                "registration_id": row["registration_id"],
                "signed_prekey_id": row["signed_prekey_id"],
                "signed_prekey": row["signed_prekey"],
                "signed_prekey_signature": row["signed_prekey_signature"],
                "signed_prekey_updated_at": row["signed_prekey_updated_at"],
                "created_at": row["created_at"],
                "session_token": cleaned_token,
            }

    def revoke_session_by_token(self, session_token: str | None) -> str | None:
        """Invalidate a session token at rest so it can no longer authenticate."""
        user = self.get_user_by_token(session_token)
        if not user:
            return None
        revoked_marker = f"revoked:{uuid.uuid4().hex}:{secrets.token_hex(16)}"
        with self.connect(immediate=True) as conn:
            conn.execute(
                "UPDATE users SET session_token = ? WHERE id = ?",
                (revoked_marker, user["id"]),
            )
            conn.execute(
                "DELETE FROM one_time_prekeys WHERE user_id = ?",
                (user["id"],),
            )
        return str(user["id"])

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
            return dict(row) if row else None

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
            return dict(row) if row else None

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
            return dict(row) if row else None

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
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Atomically register or replenish a user's E2EE v2 PreKey bundle.
        Returns (status_dict, error_code).
        error_code may be 'user_not_found' or 'identity_key_mismatch'.
        """
        now = utc_now_iso()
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

            existing_ik = row["identity_key"]
            identity_changed = False
            if existing_ik and existing_ik != identity_key:
                if not force_identity_reset:
                    return None, "identity_key_mismatch"
                identity_changed = True
                # Purge old one-time prekeys when identity is explicitly reset
                conn.execute(
                    "DELETE FROM one_time_prekeys WHERE user_id = ?",
                    (user_id,),
                )
            elif not existing_ik:
                identity_changed = True

            spk_changed = (
                row["signed_prekey_id"] != signed_prekey_id
                or row["signed_prekey"] != signed_prekey
            )
            spk_updated_at = (
                now
                if (spk_changed or not row["signed_prekey_updated_at"])
                else row["signed_prekey_updated_at"]
            )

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

            if one_time_prekeys:
                for opk in one_time_prekeys:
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
                FROM one_time_prekeys
                WHERE user_id = ? AND reserved_by_user_id IS NULL
                """,
                (user_id,),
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

            return {
                "user": dict(updated_user),
                "remaining_opks": remaining_opks,
                "signed_prekey_id": signed_prekey_id,
                "signed_prekey_updated_at": spk_updated_at,
                "identity_changed": identity_changed,
                "spk_changed": spk_changed,
            }, None

    def get_prekey_status(self, user_id: str) -> dict[str, Any]:
        with self.connect() as conn:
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
                FROM one_time_prekeys
                WHERE user_id = ? AND reserved_by_user_id IS NULL
                """,
                (user_id,),
            ).fetchone()
            remaining = int(cnt_row["cnt"]) if cnt_row else 0
            has_bundle = bool(
                user_row["identity_key"]
                and user_row["signed_prekey"]
                and user_row["signed_prekey_signature"]
                and user_row["signed_prekey_id"] is not None
            )
            return {
                "has_bundle": has_bundle,
                "remaining_opks": remaining,
                "signed_prekey_id": user_row["signed_prekey_id"],
                "signed_prekey_updated_at": user_row["signed_prekey_updated_at"],
            }

    def claim_peer_prekey_bundle(
        self,
        room_id: str,
        requester_id: str,
        reason: str = "initial",
        exclude_opk_id: int | None = None,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """
        Atomically claim or return a bound X3DH PreKey bundle for the peer in room_id.
        - Never recycles dispensed OPKs back to the general pool.
        - Idempotently returns the existing bound OPK for (requester_id, room_id) when reason == 'initial'.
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

            peer_row = conn.execute(
                """
                SELECT id, registration_id, identity_key,
                       signed_prekey_id, signed_prekey, signed_prekey_signature
                FROM users
                WHERE id = ?
                """,
                (peer_id,),
            ).fetchone()
            if (
                not peer_row
                or not peer_row["identity_key"]
                or not peer_row["signed_prekey"]
                or not peer_row["signed_prekey_signature"]
                or peer_row["signed_prekey_id"] is None
            ):
                return None, "peer_bundle_missing"

            existing_bound = conn.execute(
                """
                SELECT key_id, public_key
                FROM one_time_prekeys
                WHERE user_id = ? AND reserved_by_user_id = ? AND reserved_room_id = ?
                ORDER BY key_id ASC
                LIMIT 1
                """,
                (peer_id, requester_id, room_id),
            ).fetchone()

            chosen_opk: dict[str, Any] | None = None
            if existing_bound:
                bound_id = int(existing_bound["key_id"])
                if reason == "session_reset" or (
                    exclude_opk_id is not None and bound_id == int(exclude_opk_id)
                ):
                    conn.execute(
                        """
                        DELETE FROM one_time_prekeys
                        WHERE user_id = ? AND key_id = ?
                          AND reserved_by_user_id = ? AND reserved_room_id = ?
                        """,
                        (peer_id, bound_id, requester_id, room_id),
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
                        FROM one_time_prekeys
                        WHERE user_id = ? AND reserved_by_user_id IS NULL AND key_id != ?
                        ORDER BY key_id ASC
                        LIMIT 1
                        """,
                        (peer_id, int(exclude_opk_id)),
                    ).fetchone()
                else:
                    avail_row = conn.execute(
                        """
                        SELECT key_id, public_key
                        FROM one_time_prekeys
                        WHERE user_id = ? AND reserved_by_user_id IS NULL
                        ORDER BY key_id ASC
                        LIMIT 1
                        """,
                        (peer_id,),
                    ).fetchone()

                if avail_row:
                    claimed_id = int(avail_row["key_id"])
                    conn.execute(
                        """
                        UPDATE one_time_prekeys
                        SET reserved_by_user_id = ?,
                            reserved_room_id = ?,
                            reserved_at = ?
                        WHERE user_id = ? AND key_id = ?
                        """,
                        (requester_id, room_id, now, peer_id, claimed_id),
                    )
                    chosen_opk = {
                        "key_id": claimed_id,
                        "public_key": avail_row["public_key"],
                    }

            rem_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM one_time_prekeys
                WHERE user_id = ? AND reserved_by_user_id IS NULL
                """,
                (peer_id,),
            ).fetchone()
            peer_remaining_opks = int(rem_row["cnt"]) if rem_row else 0

            return {
                "bundle": {
                    "user_id": peer_row["id"],
                    "registration_id": peer_row["registration_id"] or 1,
                    "identity_key": peer_row["identity_key"],
                    "signed_prekey_id": int(peer_row["signed_prekey_id"]),
                    "signed_prekey": peer_row["signed_prekey"],
                    "signed_prekey_signature": peer_row["signed_prekey_signature"],
                    "one_time_prekey": chosen_opk,
                },
                "peer_id": peer_row["id"],
                "peer_remaining_opks": peer_remaining_opks,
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
        return [dict(r) for r in rows]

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

    def is_room_member(self, room_id: str, user_id: str) -> bool:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM room_members WHERE room_id = ? AND user_id = ?",
                (room_id, user_id),
            ).fetchone()
            return row is not None

    def get_room_for_user(self, room_id: str, user_id: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            room_row = conn.execute(
                """
                SELECT r.id, r.name, r.invite_code, r.created_by, r.created_at
                FROM rooms r
                JOIN room_members rm ON rm.room_id = r.id
                WHERE r.id = ? AND rm.user_id = ?
                """,
                (room_id, user_id),
            ).fetchone()
            if not room_row:
                return None

            room = dict(room_row)
            members = self._fetch_room_members(conn, room_id)
            last_msg_row = conn.execute(
                """
                SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                       u.display_name AS sender_name, u.avatar AS sender_avatar,
                       m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                       m.client_msg_id, m.delivered_at, m.read_at, m.created_at
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.room_id = ?
                ORDER BY m.created_at DESC, m.rowid DESC
                LIMIT 1
                """,
                (room_id,),
            ).fetchone()

            last_msg = None
            if last_msg_row:
                last_msg = dict(last_msg_row)
                reactions_map = self._fetch_reactions_for_messages(conn, [last_msg["id"]])
                last_msg["reactions"] = reactions_map.get(last_msg["id"], [])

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
                LEFT JOIN messages m ON m.room_id = r.id
                WHERE rm.user_id = ?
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
    ) -> dict[str, Any]:
        msg_id = str(uuid.uuid4())
        now = utc_now_iso()
        cleaned_client_id = (client_msg_id or "").strip()[:64] or None

        with self.connect(immediate=True) as conn:
            if cleaned_client_id:
                existing_row = conn.execute(
                    """
                    SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                           u.display_name AS sender_name, u.avatar AS sender_avatar,
                           m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                           m.client_msg_id, m.delivered_at, m.read_at, m.created_at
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
                    return msg

            valid_reply_id: str | None = None
            if reply_to_id:
                parent = conn.execute(
                    "SELECT id FROM messages WHERE id = ? AND room_id = ?",
                    (reply_to_id, room_id),
                ).fetchone()
                if parent:
                    valid_reply_id = parent["id"]

            conn.execute(
                """
                INSERT INTO messages (
                    id, room_id, sender_id, content, message_type,
                    attachment_mime, reply_to_id, client_msg_id,
                    delivered_at, read_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    msg_id,
                    room_id,
                    sender_id,
                    content,
                    message_type,
                    attachment_mime,
                    valid_reply_id,
                    cleaned_client_id,
                    delivered_at,
                    now,
                ),
            )

            # Delete ONLY the exact One-Time PreKey ID used in an e2ee:v2 PreKey message
            if used_peer_opk_id is not None:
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
                       u.display_name AS sender_name, u.avatar AS sender_avatar,
                       m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                       m.client_msg_id, m.delivered_at, m.read_at, m.created_at
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.id = ?
                """,
                (msg_id,),
            ).fetchone()
            msg = dict(row)
            msg["reactions"] = []
            return msg

    def get_room_messages(
        self,
        room_id: str,
        limit: int = 200,
        after_seq: int | None = None,
        before_seq: int | None = None,
    ) -> tuple[list[dict[str, Any]], bool]:
        clamped_limit = max(1, min(limit, 500))
        fetch_limit = clamped_limit + 1
        with self.connect() as conn:
            if after_seq is not None:
                rows = conn.execute(
                    """
                    SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                           u.display_name AS sender_name, u.avatar AS sender_avatar,
                           m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                           m.client_msg_id, m.delivered_at, m.read_at, m.created_at
                    FROM messages m
                    JOIN users u ON u.id = m.sender_id
                    WHERE m.room_id = ? AND m.rowid > ?
                    ORDER BY m.rowid ASC
                    LIMIT ?
                    """,
                    (room_id, int(after_seq), fetch_limit),
                ).fetchall()
                has_more = len(rows) > clamped_limit
                trimmed = rows[:clamped_limit]
                messages = [dict(r) for r in trimmed]
            elif before_seq is not None:
                rows = conn.execute(
                    """
                    SELECT seq_id, id, room_id, sender_id, sender_name, sender_avatar,
                           content, message_type, attachment_mime, reply_to_id,
                           client_msg_id, delivered_at, read_at, created_at
                    FROM (
                        SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                               u.display_name AS sender_name, u.avatar AS sender_avatar,
                               m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                               m.client_msg_id, m.delivered_at, m.read_at, m.created_at
                        FROM messages m
                        JOIN users u ON u.id = m.sender_id
                        WHERE m.room_id = ? AND m.rowid < ?
                        ORDER BY m.rowid DESC
                        LIMIT ?
                    )
                    ORDER BY seq_id ASC
                    """,
                    (room_id, int(before_seq), fetch_limit),
                ).fetchall()
                has_more = len(rows) > clamped_limit
                trimmed = rows[len(rows) - clamped_limit :] if has_more else rows
                messages = [dict(r) for r in trimmed]
            else:
                rows = conn.execute(
                    """
                    SELECT seq_id, id, room_id, sender_id, sender_name, sender_avatar,
                           content, message_type, attachment_mime, reply_to_id,
                           client_msg_id, delivered_at, read_at, created_at
                    FROM (
                        SELECT m.rowid AS seq_id, m.id, m.room_id, m.sender_id,
                               u.display_name AS sender_name, u.avatar AS sender_avatar,
                               m.content, m.message_type, m.attachment_mime, m.reply_to_id,
                               m.client_msg_id, m.delivered_at, m.read_at, m.created_at
                        FROM messages m
                        JOIN users u ON u.id = m.sender_id
                        WHERE m.room_id = ?
                        ORDER BY m.created_at DESC, m.rowid DESC
                        LIMIT ?
                    )
                    ORDER BY created_at ASC, seq_id ASC
                    """,
                    (room_id, fetch_limit),
                ).fetchall()
                has_more = len(rows) > clamped_limit
                trimmed = rows[len(rows) - clamped_limit :] if has_more else rows
                messages = [dict(r) for r in trimmed]

            reactions_map = self._fetch_reactions_for_messages(
                conn, [m["id"] for m in messages]
            )
            for m in messages:
                m["reactions"] = reactions_map.get(m["id"], [])
            return messages, has_more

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
                "SELECT id FROM messages WHERE id = ? AND room_id = ?",
                (message_id, room_id),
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

    def delete_message(
        self, room_id: str, message_id: str, requester_id: str
    ) -> str | None:
        """
        Delete a message in room_id only if requester_id is the sender.
        Returns None on success, 'not_found' if message does not exist,
        or 'forbidden' if requester_id != sender_id.
        """
        with self.connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT id, sender_id FROM messages WHERE id = ? AND room_id = ?",
                (message_id, room_id),
            ).fetchone()
            if not row:
                return "not_found"
            if row["sender_id"] != requester_id:
                return "forbidden"
            conn.execute(
                "DELETE FROM messages WHERE id = ? AND room_id = ? AND sender_id = ?",
                (message_id, room_id, requester_id),
            )
            return None
