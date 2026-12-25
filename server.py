import json
import os
import threading
import hashlib
import secrets
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

TIKTOK_ALLOWED_HOSTS = {"tiktok.com", "www.tiktok.com", "m.tiktok.com", "vm.tiktok.com", "vt.tiktok.com"}


def is_allowed_tiktok_url(raw_url):
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in TIKTOK_ALLOWED_HOSTS


class TikTokRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not is_allowed_tiktok_url(newurl):
            raise ValueError("Redirección fuera de TikTok bloqueada")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def resolve_tiktok_url(raw_url):
    raw_url = str(raw_url or "").strip()
    if not is_allowed_tiktok_url(raw_url):
        raise ValueError("Enlace de TikTok no válido")
    final_url = raw_url
    parsed = urlparse(raw_url)
    if (parsed.hostname or "").lower() in ("vm.tiktok.com", "vt.tiktok.com") or "/t/" in parsed.path:
        opener = build_opener(TikTokRedirectHandler())
        req = Request(raw_url, method="GET", headers={"User-Agent": "Mozilla/5.0"})
        with opener.open(req, timeout=6) as resp:
            final_url = resp.geturl()
    if not is_allowed_tiktok_url(final_url):
        raise ValueError("Destino de TikTok no válido")
    fp = urlparse(final_url)
    vm = re.search(r"/@([a-zA-Z0-9._]+)/video/(\d+)", fp.path)
    if vm:
        user, video_id = vm.group(1), vm.group(2)
        return {"type": "video", "user": user, "id": video_id, "url": f"https://www.tiktok.com/@{user}/video/{video_id}"}
    vid_only = re.search(r"/video/(\d+)", fp.path)
    if vid_only:
        video_id = vid_only.group(1)
        return {"type": "video", "user": "tiktok", "id": video_id, "url": f"https://www.tiktok.com/video/{video_id}"}
    cm = re.search(r"/@([a-zA-Z0-9._]+)/?$", fp.path)
    if cm:
        user = cm.group(1)
        return {"type": "creator", "user": user, "id": "", "url": f"https://www.tiktok.com/@{user}"}
    raise ValueError("No se encontró un video ni perfil público en ese enlace")

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = Path(os.environ.get("WQMSS_DATA_FILE", str(BASE_DIR / "wqmss-data.json")))
HOST = os.environ.get("WQMSS_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", os.environ.get("WQMSS_PORT", "8080")))
ADMIN_KEY = os.environ.get("WQMSS_ADMIN_KEY", "wqmss2026")
lock = threading.Lock()


def new_data():
    return {"users": [], "chats": [], "messages": [], "nextUser": 1, "nextChat": 1, "nextMessage": 1}


def load_data():
    if not DATA_FILE.exists():
        return new_data()
    with DATA_FILE.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    for key, default in new_data().items():
        data.setdefault(key, default)
    return data


def save_data(data):
    temp_file = DATA_FILE.with_suffix(".tmp")
    with temp_file.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
    temp_file.replace(DATA_FILE)


DATA = load_data()
DATABASE_URL = os.environ.get("DATABASE_URL", "")

try:
    import psycopg
except ImportError:
    psycopg = None


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"{salt}${digest}"


def verify_password(password, stored):
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    return secrets.compare_digest(hash_password(password, salt).split("$", 1)[1], expected)


def init_database():
    if not DATABASE_URL or psycopg is None:
        return
    try:
        with psycopg.connect(DATABASE_URL, sslmode="require", connect_timeout=10) as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS wqmss_users (
                        id SERIAL PRIMARY KEY,
                        name TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        bio TEXT NOT NULL DEFAULT '',
                        avatar_url TEXT,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_chats (
                        id SERIAL PRIMARY KEY,
                        user1_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        user2_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        UNIQUE(user1_id, user2_id)
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_messages (
                        id SERIAL PRIMARY KEY,
                        chat_id INTEGER NOT NULL REFERENCES wqmss_chats(id),
                        sender_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        text TEXT NOT NULL,
                        image_url TEXT,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                """)
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS image_url TEXT")
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ")
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS bio TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS avatar_url TEXT")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS is_online BOOLEAN NOT NULL DEFAULT FALSE")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS email TEXT")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS recovery_hash TEXT")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS mood TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_chats ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'direct'")
                cur.execute("ALTER TABLE wqmss_chats ADD COLUMN IF NOT EXISTS name TEXT")
                cur.execute("ALTER TABLE wqmss_chats ADD COLUMN IF NOT EXISTS avatar_url TEXT")
                cur.execute("ALTER TABLE wqmss_chats ADD COLUMN IF NOT EXISTS created_by INTEGER REFERENCES wqmss_users(id)")
                cur.execute("ALTER TABLE wqmss_chats ALTER COLUMN user2_id DROP NOT NULL")
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS wqmss_chat_members (
                        chat_id INTEGER NOT NULL REFERENCES wqmss_chats(id) ON DELETE CASCADE,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        role TEXT NOT NULL DEFAULT 'member',
                        joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        PRIMARY KEY(chat_id, user_id)
                    )
                """)
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS reply_to_id INTEGER REFERENCES wqmss_messages(id)")
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS reaction TEXT")
                cur.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS wqmss_users_email_unique
                    ON wqmss_users(lower(email))
                    WHERE email IS NOT NULL
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS wqmss_user_blocks (
                        blocker_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        blocked_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        PRIMARY KEY(blocker_id, blocked_id)
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS wqmss_reports (
                        id SERIAL PRIMARY KEY,
                        reporter_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        target_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        reason TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
    except psycopg.OperationalError as exc:
        print(f"Base de datos temporalmente no disponible: {exc}", flush=True)


init_database()


def db_find_user_by_name(name):
    if not DATABASE_URL or psycopg is None:
        return None
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, password_hash, bio, avatar_url, email, recovery_hash, created_at
                FROM wqmss_users
                WHERE lower(name)=lower(%s)
            """, (name,))
            row = cur.fetchone()
            return {
                "id": row[0],
                "name": row[1],
                "passwordHash": row[2],
                "bio": row[3] or "",
                "avatarUrl": row[4],
                "email": row[5],
                "recoveryHash": row[6],
                "createdAt": row[7].isoformat()
            } if row else None


def db_create_user(name, password_hash, email, recovery_hash):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO wqmss_users(name, password_hash, email, recovery_hash)
                VALUES (%s, %s, lower(%s), %s)
                ON CONFLICT (name) DO NOTHING
                RETURNING id, name, email, created_at
                """,
                (name, password_hash, email, recovery_hash),
            )
            row = cur.fetchone()
            return {
                "id": row[0],
                "name": row[1],
                "email": row[2],
                "createdAt": row[3].isoformat()
            } if row else None


def db_find_user_by_email(email):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, password_hash, recovery_hash, email
                FROM wqmss_users
                WHERE lower(email)=lower(%s)
            """, (email,))
            row = cur.fetchone()
            return {
                "id": row[0],
                "name": row[1],
                "passwordHash": row[2],
                "recoveryHash": row[3],
                "email": row[4]
            } if row else None


def db_reset_password(email, recovery_code, new_password):
    user = db_find_user_by_email(email)
    if not user or not verify_password(recovery_code, user["recoveryHash"] or ""):
        return None
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE wqmss_users SET password_hash=%s, recovery_hash=%s WHERE id=%s RETURNING id, name",
                (hash_password(new_password), hash_password(secrets.token_urlsafe(12)), user["id"]),
            )
            row = cur.fetchone()
            return {"id": row[0], "name": row[1]} if row else None


def db_users():
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, bio, avatar_url, mood, is_online, last_seen_at, created_at
                FROM wqmss_users
                ORDER BY name
            """)
            users = []
            now = datetime.now(timezone.utc)
            for row in cur.fetchall():
                last_seen = row[6]
                is_online = bool(row[5] and last_seen and (now - last_seen).total_seconds() < 90)
                users.append({
                    "id": row[0],
                    "name": row[1],
                    "bio": row[2] or "",
                    "avatarUrl": row[3],
                    "mood": row[4] or "",
                    "isOnline": is_online,
                    "lastSeenAt": last_seen.isoformat() if last_seen else None,
                    "createdAt": row[7].isoformat()
                })
            return users


def db_set_presence(user_id, online):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE wqmss_users
                SET is_online=%s,
                    last_seen_at=now()
                WHERE id=%s
                RETURNING id, is_online, last_seen_at
            """, (online, user_id))
            row = cur.fetchone()
            return {
                "id": row[0],
                "isOnline": bool(row[1]),
                "lastSeenAt": row[2].isoformat() if row[2] else None
            } if row else None


def db_get_presence(user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT is_online, last_seen_at
                FROM wqmss_users
                WHERE id=%s
            """, (user_id,))
            row = cur.fetchone()
            if not row:
                return None
            last_seen = row[1]
            is_online = bool(row[0] and last_seen)
            if is_online:
                is_online = (datetime.now(timezone.utc) - last_seen).total_seconds() < 90
            return {
                "isOnline": is_online,
                "lastSeenAt": last_seen.isoformat() if last_seen else None
            }


def db_get_or_create_chat(user_id, other_id):
    first, second = sorted((user_id, other_id))
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO wqmss_chats(user1_id, user2_id) VALUES (%s,%s) "
                "ON CONFLICT (user1_id, user2_id) DO UPDATE SET id=wqmss_chats.id "
                "RETURNING id",
                (first, second),
            )
            return cur.fetchone()[0]


def db_create_group(owner_id, name, avatar_url, member_ids):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO wqmss_chats(kind, name, avatar_url, created_by, user1_id)
                VALUES ('group', %s, %s, %s, %s)
                RETURNING id
            """, (name[:60], avatar_url, owner_id, owner_id))
            chat_id = cur.fetchone()[0]
            cur.execute("""
                INSERT INTO wqmss_chat_members(chat_id, user_id, role)
                VALUES (%s,%s,'owner')
                ON CONFLICT (chat_id,user_id) DO UPDATE SET role='owner'
            """, (chat_id, owner_id))
            for member_id in set(member_ids):
                if member_id != owner_id:
                    cur.execute("""
                        INSERT INTO wqmss_chat_members(chat_id,user_id,role)
                        VALUES (%s,%s,'member')
                        ON CONFLICT (chat_id,user_id) DO NOTHING
                    """, (chat_id, member_id))
            return chat_id


def db_group_add_member(chat_id, requester_id, member_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT role FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, requester_id))
            requester = cur.fetchone()
            if not requester or requester[0] not in ("owner", "admin"):
                return False
            cur.execute("""
                INSERT INTO wqmss_chat_members(chat_id,user_id,role)
                VALUES (%s,%s,'member')
                ON CONFLICT (chat_id,user_id) DO NOTHING
            """, (chat_id, member_id))
            return True


def db_group_remove_member(chat_id, requester_id, member_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT role FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, requester_id))
            requester = cur.fetchone()
            if not requester or requester[0] not in ("owner", "admin") or requester_id == member_id:
                return False
            cur.execute("DELETE FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, member_id))
            return True


def presence_payload(is_online, last_seen):
    if is_online and last_seen:
        is_online = (datetime.now(timezone.utc) - last_seen).total_seconds() < 90
    else:
        is_online = False
    return {
        "isOnline": is_online,
        "lastSeenAt": last_seen.isoformat() if last_seen else None
    }


def db_conversations(user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT c.id, c.kind, c.name, c.avatar_url,
                       u.id, u.name, u.is_online, u.last_seen_at,
                       (SELECT CASE WHEN text<>'' THEN text WHEN image_url IS NOT NULL THEN '📷 Imagen' ELSE '' END
                        FROM wqmss_messages m WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1)
                FROM wqmss_chats c
                LEFT JOIN wqmss_users u
                  ON c.kind='direct'
                 AND u.id=CASE WHEN c.user1_id=%s THEN c.user2_id ELSE c.user1_id END
                WHERE c.kind='direct' AND (c.user1_id=%s OR c.user2_id=%s)
                   OR c.kind='group' AND EXISTS (
                       SELECT 1 FROM wqmss_chat_members cm
                       WHERE cm.chat_id=c.id AND cm.user_id=%s
                   )
                ORDER BY c.id DESC
            """, (user_id, user_id, user_id, user_id))
            conversations = []
            for row in cur.fetchall():
                kind = row[1]
                if kind == "group":
                    presence = {"isOnline": False, "lastSeenAt": None}
                    conversations.append({
                        "id": row[0],
                        "kind": "group",
                        "otherId": None,
                        "otherName": row[2] or "Grupo",
                        "avatarUrl": row[3],
                        "lastMessage": row[8] or "",
                        **presence
                    })
                    continue
                presence = presence_payload(row[6], row[7])
                conversations.append({
                    "id": row[0],
                    "kind": "direct",
                    "otherId": row[4],
                    "otherName": row[5] or "Usuario",
                    "avatarUrl": None,
                    "lastMessage": row[8] or "",
                    **presence
                })
            return conversations


def db_chat_messages(chat_id, user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT kind, name, avatar_url, user1_id, user2_id FROM wqmss_chats WHERE id=%s", (chat_id,))
            row = cur.fetchone()
            if not row:
                return None
            kind = row[0]
            if kind == "direct":
                if user_id not in (row[3], row[4]):
                    return None
            else:
                cur.execute("SELECT 1 FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, user_id))
                if not cur.fetchone():
                    return None
            cur.execute("""
                UPDATE wqmss_messages
                SET delivered_at=COALESCE(delivered_at, now()),
                    read_at=COALESCE(read_at, now())
                WHERE chat_id=%s AND sender_id<>%s
            """, (chat_id, user_id))
            cur.execute("""
                SELECT id, sender_id, text, image_url, delivered_at, read_at, reply_to_id, reaction, created_at
                FROM wqmss_messages
                WHERE chat_id=%s
                ORDER BY id
            """, (chat_id,))
            messages = [{
                "id": r[0],
                "senderId": r[1],
                "text": r[2],
                "imageUrl": r[3],
                "deliveredAt": r[4].isoformat() if r[4] else None,
                "readAt": r[5].isoformat() if r[5] else None,
                "replyToId": r[6],
                "reaction": r[7],
                "createdAt": r[8].isoformat()
            } for r in cur.fetchall()]
            if kind == "group":
                cur.execute("""
                    SELECT id, name, avatar_url
                    FROM wqmss_users
                    WHERE id=ANY(SELECT user_id FROM wqmss_chat_members WHERE chat_id=%s)
                """, (chat_id,))
                members = [{"id": r[0], "name": r[1], "avatarUrl": r[2]} for r in cur.fetchall()]
                sender_ids = {m["senderId"] for m in messages}
                cur.execute("SELECT id,name,avatar_url FROM wqmss_users WHERE id=ANY(%s)", (list(sender_ids),))
                sender_names = {r[0]: {"name": r[1], "avatarUrl": r[2]} for r in cur.fetchall()}
                for message in messages:
                    message["senderName"] = sender_names.get(message["senderId"], {}).get("name", "Usuario")
                return {
                    "kind": "group",
                    "otherName": row[1] or "Grupo",
                    "avatarUrl": row[2],
                    "members": members,
                    "messages": messages,
                    "isOnline": False,
                    "lastSeenAt": None
                }
            other_id = row[4] if row[3] == user_id else row[3]
            cur.execute("SELECT name, is_online, last_seen_at FROM wqmss_users WHERE id=%s", (other_id,))
            other = cur.fetchone()
            presence = presence_payload(other[1], other[2]) if other else {"isOnline": False, "lastSeenAt": None}
            return {
                "otherName": other[0] if other else "Usuario",
                "messages": messages,
                **presence
            }


def db_add_message(chat_id, user_id, text, image_url=None, reply_to_id=None, reaction=None):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT kind,user1_id,user2_id FROM wqmss_chats WHERE id=%s", (chat_id,))
            row = cur.fetchone()
            if not row:
                return None
            if row[0] == "direct":
                if user_id not in (row[1], row[2]):
                    return None
                recipient_id = row[2] if row[1] == user_id else row[1]
            else:
                cur.execute("SELECT 1 FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, user_id))
                if not cur.fetchone():
                    return None
                recipient_id = None
            cur.execute(
                "INSERT INTO wqmss_messages(chat_id, sender_id, text, image_url, reply_to_id, reaction) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id, sender_id, text, image_url, reply_to_id, reaction, created_at",
                (chat_id, user_id, text[:500], image_url, reply_to_id, reaction),
            )
            r = cur.fetchone()
            if recipient_id:
                cur.execute("SELECT is_online, last_seen_at FROM wqmss_users WHERE id=%s", (recipient_id,))
                recipient = cur.fetchone()
                recipient_online = bool(recipient and recipient[0] and recipient[1])
                if recipient_online:
                    recipient_online = (datetime.now(timezone.utc) - recipient[1]).total_seconds() < 90
                if recipient_online:
                    cur.execute("UPDATE wqmss_messages SET delivered_at=now() WHERE id=%s", (r[0],))
            cur.execute("SELECT delivered_at, read_at FROM wqmss_messages WHERE id=%s", (r[0],))
            status_row = cur.fetchone()
            return {
                "id": r[0],
                "chatId": chat_id,
                "senderId": r[1],
                "text": r[2],
                "imageUrl": r[3],
                "replyToId": r[4],
                "reaction": r[5],
                "deliveredAt": status_row[0].isoformat() if status_row[0] else None,
                "readAt": status_row[1].isoformat() if status_row[1] else None,
                "createdAt": r[6].isoformat()
            }


def db_get_profile(user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, bio, avatar_url, email, mood, is_online, last_seen_at, created_at
                FROM wqmss_users
                WHERE id=%s
            """, (user_id,))
            row = cur.fetchone()
            if not row:
                return None
            presence = presence_payload(row[6], row[7])
            return {
                "id": row[0],
                "name": row[1],
                "bio": row[2] or "",
                "avatarUrl": row[3],
                "email": row[4],
                "mood": row[5] or "",
                "createdAt": row[8].isoformat(),
                **presence
            }


def db_update_profile(user_id, name, bio, avatar_url, mood=""):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM wqmss_users WHERE lower(name)=lower(%s) AND id<>%s", (name, user_id))
            if cur.fetchone():
                return None
            cur.execute(
                "UPDATE wqmss_users SET name=%s, bio=%s, avatar_url=%s, mood=%s WHERE id=%s RETURNING id, name, bio, avatar_url, mood, is_online, last_seen_at, created_at",
                (name, bio[:160], avatar_url, mood[:30], user_id),
            )
            row = cur.fetchone()
            presence = presence_payload(row[5], row[6])
            return {
                "id": row[0],
                "name": row[1],
                "bio": row[2] or "",
                "avatarUrl": row[3],
                "mood": row[4] or "",
                "createdAt": row[7].isoformat(),
                **presence
            }


class Handler(BaseHTTPRequestHandler):
    server_version = "WQMSS/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, content_type):
        try:
            body = path.read_bytes()
        except FileNotFoundError:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not length:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ("/", "/wqmss.html"):
            self.send_file(BASE_DIR / "index.html", "text/html; charset=utf-8")
            return
        if url.path == "/manifest.json":
            self.send_file(BASE_DIR / "manifest.json", "application/json; charset=utf-8")
            return
        if url.path == "/sw.js":
            self.send_file(BASE_DIR / "sw.js", "application/javascript; charset=utf-8")
            return
        if url.path == "/icon.svg":
            self.send_file(BASE_DIR / "icon.svg", "image/svg+xml")
            return
        if url.path == "/api/tiktok/resolve":
            raw_url = parse_qs(url.query).get("url", [""])[0]
            try:
                self.send_json(200, resolve_tiktok_url(raw_url))
            except ValueError as err:
                self.send_json(400, {"error": str(err)})
            except Exception:
                self.send_json(502, {"error": "No se pudo resolver el enlace corto de TikTok."})
            return
        if url.path == "/api/users":
            with lock:
                users = db_users() if DATABASE_URL else [{"id": u["id"], "name": u["name"]} for u in DATA["users"]]
                self.send_json(200, users)
            return
        if url.path == "/api/presence":
            params = parse_qs(url.query)
            user_id = int(params.get("userId", ["0"])[0])
            if DATABASE_URL:
                presence = db_get_presence(user_id)
                if not presence:
                    self.send_json(404, {"error": "Usuario no encontrado"})
                    return
                self.send_json(200, presence)
            else:
                user = next((u for u in DATA["users"] if u["id"] == user_id), None)
                self.send_json(200, user if user else {"isOnline": False, "lastSeenAt": None})
            return
        if url.path == "/api/groups/member":
            chat_id = int(body["chatId"])
            requester_id = int(body["requesterId"])
            member_id = int(body["memberId"])
            action = str(body.get("action", "add"))
            if DATABASE_URL:
                ok = db_group_remove_member(chat_id, requester_id, member_id) if action == "remove" else db_group_add_member(chat_id, requester_id, member_id)
                self.send_json(200, {"ok": ok})
                return
            chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
            if not chat or requester_id not in chat.get("members", []):
                self.send_json(403, {"error": "Sin permisos"})
                return
            if action == "remove":
                chat["members"] = [member for member in chat["members"] if member != member_id]
            elif member_id not in chat["members"]:
                chat["members"].append(member_id)
            save_data(DATA)
            self.send_json(200, {"ok": True})
            return
        if url.path == "/api/block":
            blocker_id = int(body["blockerId"])
            blocked_id = int(body["blockedId"])
            if DATABASE_URL:
                with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                    with conn.cursor() as cur:
                        cur.execute("INSERT INTO wqmss_user_blocks(blocker_id,blocked_id) VALUES (%s,%s) ON CONFLICT DO NOTHING", (blocker_id, blocked_id))
                self.send_json(200, {"ok": True})
                return
            self.send_json(200, {"ok": True})
            return
        if url.path == "/api/report":
            reporter_id = int(body["reporterId"])
            target_id = int(body["targetId"])
            reason = str(body.get("reason", "")).strip()[:500]
            if not reason:
                self.send_json(400, {"error": "Escribe el motivo."})
                return
            if DATABASE_URL:
                with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                    with conn.cursor() as cur:
                        cur.execute("INSERT INTO wqmss_reports(reporter_id,target_id,reason) VALUES (%s,%s,%s)", (reporter_id, target_id, reason))
                self.send_json(200, {"ok": True})
                return
            self.send_json(200, {"ok": True})
            return
        if url.path == "/api/profile":
            user_id = int(parse_qs(url.query).get("userId", ["0"])[0])
            if DATABASE_URL:
                profile = db_get_profile(user_id)
                if not profile:
                    self.send_json(404, {"error": "Perfil no encontrado"})
                    return
                self.send_json(200, profile)
            else:
                user = next((u for u in DATA["users"] if u["id"] == user_id), None)
                self.send_json(200, user or {"id": user_id, "name": "", "bio": "", "avatarUrl": None})
            return
        if url.path == "/api/conversations":
            user_id = int(parse_qs(url.query).get("userId", ["0"])[0])
            with lock:
                if DATABASE_URL:
                    self.send_json(200, db_conversations(user_id))
                    return
                chats = [c for c in DATA["chats"] if user_id in c["members"]]
                result = []
                for chat in chats:
                    other_id = next((member for member in chat["members"] if member != user_id), None)
                    other = next((u for u in DATA["users"] if u["id"] == other_id), None)
                    chat_messages = [m for m in DATA["messages"] if m["chatId"] == chat["id"]]
                    last = chat_messages[-1]["text"] if chat_messages else ""
                    result.append({
                        "id": chat["id"],
                        "otherName": other["name"] if other else "Usuario",
                        "lastMessage": last,
                        "isOnline": bool(other.get("isOnline")) if other else False,
                        "lastSeenAt": other.get("lastSeenAt") if other else None
                    })
                result.sort(key=lambda item: item["lastMessage"], reverse=True)
                self.send_json(200, result)
            return
        if url.path == "/api/messages":
            params = parse_qs(url.query)
            chat_id = int(params.get("chatId", ["0"])[0])
            user_id = int(params.get("userId", ["0"])[0])
            with lock:
                if DATABASE_URL:
                    chat = db_chat_messages(chat_id, user_id)
                    if not chat:
                        self.send_json(403, {"error": "Sin acceso a esta conversación"})
                        return
                    self.send_json(200, chat)
                    return
                chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                if not chat or user_id not in chat["members"]:
                    self.send_json(403, {"error": "Sin acceso a esta conversación"})
                    return
                other_id = next((member for member in chat["members"] if member != user_id), None)
                other = next((u for u in DATA["users"] if u["id"] == other_id), None)
                messages = [m for m in DATA["messages"] if m["chatId"] == chat_id]
                now_iso=datetime.now(timezone.utc).isoformat()
                for message in messages:
                    if message["senderId"] != user_id:
                        if not message.get("deliveredAt"):
                            message["deliveredAt"] = now_iso
                        if not message.get("readAt"):
                            message["readAt"] = now_iso
                save_data(DATA)
                self.send_json(200, {
                    "otherName": other["name"] if other else "Usuario",
                    "messages": messages,
                    "isOnline": bool(other.get("isOnline")) if other else False,
                    "lastSeenAt": other.get("lastSeenAt") if other else None
                })
            return
        if url.path == "/api/admin/users":
            key = parse_qs(url.query).get("key", [""])[0]
            if key != ADMIN_KEY:
                self.send_json(401, {"error": "Clave incorrecta"})
                return
            with lock:
                users = db_users() if DATABASE_URL else [{"id": u["id"], "name": u["name"], "createdAt": u["createdAt"]} for u in DATA["users"]]
                self.send_json(200, {"users": users})
            return
        self.send_error(404)

    def do_POST(self):
        url = urlparse(self.path)
        try:
            body = self.read_json()
            if url.path == "/api/groups/create":
                owner_id=int(body["ownerId"]);name=str(body.get("name","")).strip();member_ids=[int(x) for x in body.get("memberIds",[])];avatar_url=str(body.get("avatarUrl","")).strip()
                if len(name)<2:self.send_json(400,{"error":"Escribe un nombre para el grupo."});return
                if DATABASE_URL:
                    chat_id=db_create_group(owner_id,name,avatar_url or None,member_ids)
                    self.send_json(200,{"id":chat_id,"name":name})
                    return
                chat_id=DATA["nextChat"];DATA["nextChat"]+=1
                DATA["chats"].append({"id":chat_id,"kind":"group","members":[owner_id]+member_ids,"name":name,"avatarUrl":avatar_url or None})
                save_data(DATA);self.send_json(200,{"id":chat_id,"name":name})
                return
            if url.path == "/api/register":
                name = str(body.get("name", "")).strip()
                password = str(body.get("password", ""))
                email = str(body.get("email", "")).strip().lower()
                if len(name) < 2:
                    self.send_json(400, {"error": "Escribe al menos 2 letras."})
                    return
                if len(password) < 6:
                    self.send_json(400, {"error": "La contraseña debe tener al menos 6 caracteres."})
                    return
                if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                    self.send_json(400, {"error": "Escribe un correo válido."})
                    return
                with lock:
                    if DATABASE_URL:
                        existing = db_find_user_by_name(name)
                        if existing:
                            self.send_json(409, {"error": "Ese nombre ya está registrado."})
                            return
                        if db_find_user_by_email(email):
                            self.send_json(409, {"error": "Ese correo ya está registrado."})
                            return
                        recovery_code = secrets.token_urlsafe(12)
                        recovery_hash = hash_password(recovery_code)
                        user = db_create_user(name, hash_password(password), email, recovery_hash)
                        if not user:
                            self.send_json(409, {"error": "No se pudo crear la cuenta."})
                            return
                        db_set_presence(user["id"], True)
                        self.send_json(200, {
                            "id": user["id"],
                            "name": user["name"],
                            "email": user["email"],
                            "bio": "",
                            "avatarUrl": None,
                            "recoveryCode": recovery_code
                        })
                        return
                    existing = next((u for u in DATA["users"] if u["name"].casefold() == name.casefold()), None)
                    if existing:
                        self.send_json(409, {"error": "Ese nombre ya está registrado."})
                        return
                    if any(u.get("email", "").lower() == email.lower() for u in DATA["users"]):
                        self.send_json(409, {"error": "Ese correo ya está registrado."})
                        return
                    recovery_code = secrets.token_urlsafe(12)
                    user = {
                        "id": DATA["nextUser"],
                        "name": name,
                        "email": email,
                        "passwordHash": hash_password(password),
                        "recoveryHash": hash_password(recovery_code),
                        "createdAt": datetime.now(timezone.utc).isoformat()
                    }
                    DATA["nextUser"] += 1
                    DATA["users"].append(user)
                    save_data(DATA)
                    self.send_json(200, {"id": user["id"], "name": user["name"], "email": email, "recoveryCode": recovery_code})
                return
            if url.path == "/api/login":
                identifier = str(body.get("identifier", body.get("name", ""))).strip()
                password = str(body.get("password", ""))
                if not identifier or not password:
                    self.send_json(400, {"error": "Completa el usuario/correo y la contraseña."})
                    return
                with lock:
                    if DATABASE_URL:
                        user = db_find_user_by_email(identifier) if "@" in identifier else db_find_user_by_name(identifier)
                        if not user or not verify_password(password, user["passwordHash"]):
                            self.send_json(401, {"error": "Usuario/correo o contraseña incorrectos."})
                            return
                        db_set_presence(user["id"], True)
                        self.send_json(200, {
                            "id": user["id"],
                            "name": user["name"],
                            "email": user.get("email"),
                            "bio": user.get("bio", ""),
                            "avatarUrl": user.get("avatarUrl")
                        })
                    else:
                        user = next((u for u in DATA["users"] if u["name"].casefold() == identifier.casefold() or u.get("email", "").casefold() == identifier.lower()), None)
                        if not user or not verify_password(password, user.get("passwordHash", "")):
                            self.send_json(401, {"error": "Usuario/correo o contraseña incorrectos."})
                            return
                        self.send_json(200, {"id": user["id"], "name": user["name"], "email": user.get("email"), "bio": user.get("bio", ""), "avatarUrl": user.get("avatarUrl")})
                return
            if url.path == "/api/recover":
                email = str(body.get("email", "")).strip().lower()
                recovery_code = str(body.get("recoveryCode", "")).strip()
                new_password = str(body.get("password", ""))
                if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                    self.send_json(400, {"error": "Escribe un correo válido."})
                    return
                if len(recovery_code) < 8:
                    self.send_json(400, {"error": "Escribe el código de recuperación."})
                    return
                if len(new_password) < 6:
                    self.send_json(400, {"error": "La nueva contraseña debe tener al menos 6 caracteres."})
                    return
                with lock:
                    if DATABASE_URL:
                        user = db_reset_password(email, recovery_code, new_password)
                        if not user:
                            self.send_json(401, {"error": "Correo o código incorrectos."})
                            return
                        self.send_json(200, {"ok": True, "name": user["name"]})
                    else:
                        user = next((u for u in DATA["users"] if u.get("email", "").lower() == email), None)
                        if not user or not verify_password(recovery_code, user.get("recoveryHash", "")):
                            self.send_json(401, {"error": "Correo o código incorrectos."})
                            return
                        user["passwordHash"] = hash_password(new_password)
                        user["recoveryHash"] = hash_password(secrets.token_urlsafe(12))
                        save_data(DATA)
                        self.send_json(200, {"ok": True, "name": user["name"]})
                return
            if url.path in ("/api/presence", "/api/presence/offline"):
                user_id = int(body["userId"])
                online = url.path == "/api/presence" and body.get("online", True)
                with lock:
                    if DATABASE_URL:
                        presence = db_set_presence(user_id, bool(online))
                        if not presence:
                            self.send_json(404, {"error": "Usuario no encontrado"})
                            return
                        self.send_json(200, presence)
                    else:
                        user = next((u for u in DATA["users"] if u["id"] == user_id), None)
                        if not user:
                            self.send_json(404, {"error": "Usuario no encontrado"})
                            return
                        user["isOnline"] = bool(online)
                        user["lastSeenAt"] = datetime.now(timezone.utc).isoformat()
                        save_data(DATA)
                        self.send_json(200, {"isOnline": user["isOnline"], "lastSeenAt": user["lastSeenAt"]})
                return
            if url.path == "/api/groups":
                owner_id=int(body["ownerId"]);name=str(body.get("name","")).strip();member_ids=[int(x) for x in body.get("memberIds",[])];avatar_url=str(body.get("avatarUrl","")).strip()
                if len(name)<2:self.send_json(400,{"error":"Escribe un nombre para el grupo."});return
                if DATABASE_URL:
                    chat_id=db_create_group(owner_id,name,avatar_url or None,member_ids)
                    self.send_json(200,{"id":chat_id,"name":name})
                    return
                chat_id=DATA["nextChat"];DATA["nextChat"]+=1
                DATA["chats"].append({"id":chat_id,"kind":"group","members":[owner_id]+member_ids,"name":name,"avatarUrl":avatar_url or None})
                save_data(DATA);self.send_json(200,{"id":chat_id,"name":name})
                return
            if url.path == "/api/groups/member":
                chat_id=int(body["chatId"]);requester_id=int(body["requesterId"]);member_id=int(body["memberId"]);action=str(body.get("action","add"))
                if DATABASE_URL:
                    ok=db_group_remove_member(chat_id,requester_id,member_id) if action=="remove" else db_group_add_member(chat_id,requester_id,member_id)
                    self.send_json(200,{"ok":ok});return
                chat=next((c for c in DATA["chats"] if c["id"]==chat_id),None)
                if not chat or requester_id not in chat.get("members",[]):self.send_json(403,{"error":"Sin permisos"});return
                if action=="remove":chat["members"]=[x for x in chat["members"] if x!=member_id]
                elif member_id not in chat["members"]:chat["members"].append(member_id)
                save_data(DATA);self.send_json(200,{"ok":True})
                return
            if url.path == "/api/block":
                blocker_id=int(body["blockerId"]);blocked_id=int(body["blockedId"])
                if DATABASE_URL:
                    with psycopg.connect(DATABASE_URL,sslmode="require") as conn:
                        with conn.cursor() as cur:
                            cur.execute("INSERT INTO wqmss_user_blocks(blocker_id,blocked_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",(blocker_id,blocked_id))
                self.send_json(200,{"ok":True});return
            if url.path == "/api/report":
                reporter_id=int(body["reporterId"]);target_id=int(body["targetId"]);reason=str(body.get("reason","")).strip()
                if not reason:self.send_json(400,{"error":"Escribe el motivo."});return
                if DATABASE_URL:
                    with psycopg.connect(DATABASE_URL,sslmode="require") as conn:
                        with conn.cursor() as cur:
                            cur.execute("INSERT INTO wqmss_reports(reporter_id,target_id,reason) VALUES (%s,%s,%s)",(reporter_id,target_id,reason))
                self.send_json(200,{"ok":True});return
            if url.path == "/api/profile":
                user_id = int(body["userId"])
                name = str(body.get("name", "")).strip()
                bio = str(body.get("bio", "")).strip()
                mood = str(body.get("mood", "")).strip()
                avatar_url = str(body.get("avatarUrl", "")).strip()
                if len(name) < 2:
                    self.send_json(400, {"error": "Escribe al menos 2 letras."})
                    return
                if len(name) > 30:
                    self.send_json(400, {"error": "El nombre es demasiado largo."})
                    return
                if avatar_url and (not avatar_url.startswith("data:image/") or len(avatar_url) > 3500000):
                    self.send_json(400, {"error": "Selecciona una imagen válida menor de 2.5 MB."})
                    return
                with lock:
                    if DATABASE_URL:
                        profile = db_update_profile(user_id, name, bio, avatar_url or None, mood)
                        if not profile:
                            self.send_json(409, {"error": "Ese nombre ya está en uso"})
                            return
                        self.send_json(200, profile)
                    else:
                        user = next((u for u in DATA["users"] if u["id"] == user_id), None)
                        if not user:
                            self.send_json(404, {"error": "Perfil no encontrado"})
                            return
                        if any(u["id"] != user_id and u["name"].casefold() == name.casefold() for u in DATA["users"]):
                            self.send_json(409, {"error": "Ese nombre ya está en uso"})
                            return
                        user.update({"name": name, "bio": bio, "mood": mood, "avatarUrl": avatar_url or None})
                        save_data(DATA)
                        self.send_json(200, user)
                return
            if url.path == "/api/chats":
                user_id = int(body["userId"])
                other_id = int(body["otherId"])
                with lock:
                    if DATABASE_URL:
                        chat_id = db_get_or_create_chat(user_id, other_id)
                        self.send_json(200, {"id": chat_id})
                        return
                    chat = next((c for c in DATA["chats"] if set(c["members"]) == {user_id, other_id}), None)
                    if not chat:
                        chat = {"id": DATA["nextChat"], "members": [user_id, other_id]}
                        DATA["nextChat"] += 1
                        DATA["chats"].append(chat)
                        save_data(DATA)
                    self.send_json(200, {"id": chat["id"]})
                return
            if url.path == "/api/messages":
                chat_id = int(body["chatId"])
                user_id = int(body["userId"])
                text = str(body.get("text", "")).strip()
                image_url = str(body.get("imageUrl", "")).strip()
                reply_to_id = body.get("replyToId")
                reaction_value = body.get("reaction")
                reaction = str(reaction_value).strip() if reaction_value is not None else ""
                try:
                    reply_to_id = int(reply_to_id) if reply_to_id not in (None, "") else None
                except (TypeError, ValueError):
                    reply_to_id = None
                react_to_id = body.get("reactToId")
                if react_to_id not in (None, ""):
                    try:
                        react_to_id = int(react_to_id)
                    except (TypeError, ValueError):
                        react_to_id = None
                if react_to_id:
                    if DATABASE_URL:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("UPDATE wqmss_messages SET reaction=%s WHERE id=%s AND chat_id=%s RETURNING id", (reaction or "❤️", react_to_id, chat_id))
                                if not cur.fetchone():
                                    self.send_json(404, {"error": "Mensaje no encontrado"})
                                    return
                        self.send_json(200, {"ok": True})
                        return
                    else:
                        chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                        if chat and user_id in chat["members"]:
                            message = next((m for m in DATA["messages"] if m["id"] == react_to_id and m["chatId"] == chat_id), None)
                            if message:
                                message["reaction"] = reaction or "❤️"
                                save_data(DATA)
                                self.send_json(200, {"ok": True})
                                return
                        self.send_json(404, {"error": "Mensaje no encontrado"})
                        return
                if not text and not image_url:
                    self.send_json(400, {"error": "El mensaje está vacío"})
                    return
                if image_url and not (image_url.startswith("data:image/") or image_url.startswith("data:video/") or image_url.startswith("data:audio/")):
                    self.send_json(400, {"error": "Formato de imagen no válido"})
                    return
                if len(image_url) > 3500000:
                    self.send_json(413, {"error": "La imagen supera el límite permitido"})
                    return
                with lock:
                    if DATABASE_URL:
                        message = db_add_message(chat_id, user_id, text, image_url or None, reply_to_id, reaction or None)
                        if not message:
                            self.send_json(403, {"error": "Sin acceso a esta conversación"})
                            return
                        self.send_json(200, message)
                        return
                    chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                    if not chat or user_id not in chat["members"]:
                        self.send_json(403, {"error": "Sin acceso a esta conversación"})
                        return
                    recipient_id = next((member for member in chat["members"] if member != user_id), None)
                    recipient = next((u for u in DATA["users"] if u["id"] == recipient_id), None)
                    message = {
                        "id": DATA["nextMessage"],
                        "chatId": chat_id,
                        "senderId": user_id,
                        "text": text[:500],
                        "imageUrl": image_url or None,
                        "replyToId": reply_to_id,
                        "reaction": reaction or None,
                        "deliveredAt": None,
                        "readAt": None,
                        "createdAt": datetime.now(timezone.utc).isoformat()
                    }
                    if recipient and recipient.get("isOnline"):
                        message["deliveredAt"] = datetime.now(timezone.utc).isoformat()
                    DATA["nextMessage"] += 1
                    DATA["messages"].append(message)
                    save_data(DATA)
                    self.send_json(200, message)
                return
            if url.path == "/api/admin":
                if body.get("key") != ADMIN_KEY:
                    self.send_json(401, {"error": "Clave incorrecta"})
                    return
                self.send_json(200, {"ok": True})
                return
            self.send_error(404)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            self.send_json(400, {"error": "Datos inválidos"})

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"WQMSS disponible en http://{HOST}:{PORT}")
    server.serve_forever()
