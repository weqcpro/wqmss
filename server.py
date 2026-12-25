import hashlib
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

TIKTOK_ALLOWED_HOSTS = {"tiktok.com", "www.tiktok.com", "m.tiktok.com", "vm.tiktok.com", "vt.tiktok.com"}
SESSION_TTL_DAYS = 30
TYPING_TTL_SECONDS = 5.0
TYPING_STATE = {}  # (chat_id, user_id) -> unix timestamp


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
    if re.fullmatch(r"@?[a-zA-Z0-9._]{2,30}", raw_url):
        user = raw_url.lstrip("@")
        return {"type": "creator", "user": user, "id": "", "url": f"https://www.tiktok.com/@{user}"}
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
ADMIN_KEY = os.environ.get("WQMSS_ADMIN_KEY", "")
if not ADMIN_KEY:
    ADMIN_KEY = "wqmss2026"
    print("Aviso: WQMSS_ADMIN_KEY no está configurada; usando clave local por defecto.", flush=True)
lock = threading.Lock()


def new_data():
    return {
        "users": [],
        "chats": [],
        "messages": [],
        "sessions": {},
        "blocks": [],
        "reports": [],
        "stories": [],
        "feedItems": [],
        "feedLikes": [],
        "feedComments": [],
        "pushSubs": [],
        "settings": {},
        "nextUser": 1,
        "nextChat": 1,
        "nextMessage": 1,
        "nextReport": 1,
        "nextStory": 1,
        "nextFeedItem": 1,
        "nextFeedComment": 1,
    }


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
    import psycopg  # type: ignore[import-not-found]
except ImportError:
    psycopg = None

try:
    import base64
    from cryptography.hazmat.primitives import serialization  # type: ignore[import-not-found]
    from pywebpush import WebPushException, webpush  # type: ignore[import-not-found]
    from py_vapid import Vapid01 as Vapid  # type: ignore[import-not-found]
except ImportError:
    webpush = None
    WebPushException = Exception
    Vapid = None

APK_URL = os.environ.get("WQMSS_APK_URL", "").strip()
VAPID_SUBJECT = os.environ.get("WQMSS_VAPID_SUBJECT", "mailto:admin@wqmss.app").strip()


def _load_setting(key):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT value FROM wqmss_settings WHERE key=%s", (key,))
                row = cur.fetchone()
                return row[0] if row else None
    return DATA.get("settings", {}).get(key)


def _save_setting(key, value):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO wqmss_settings(key, value) VALUES (%s,%s) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value",
                    (key, value),
                )
    else:
        DATA.setdefault("settings", {})[key] = value
        save_data(DATA)


def get_vapid_keys():
    if webpush is None or Vapid is None:
        return None, None
    pub = os.environ.get("WQMSS_VAPID_PUBLIC_KEY", "").strip()
    priv = os.environ.get("WQMSS_VAPID_PRIVATE_KEY", "").strip()
    if pub and priv:
        return pub, priv
    try:
        pub = _load_setting("vapid_public_key")
        priv = _load_setting("vapid_private_key")
        if pub and priv:
            return pub, priv
        v = Vapid()
        v.generate_keys()
        raw_pub = v.public_key.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        pub = base64.urlsafe_b64encode(raw_pub).decode("ascii").rstrip("=")
        priv = v.private_pem().decode("utf-8")
        _save_setting("vapid_public_key", pub)
        _save_setting("vapid_private_key", priv)
        return pub, priv
    except Exception as exc:
        print(f"VAPID no disponible: {exc}", flush=True)
        return None, None


def get_push_subs_for_users(user_ids):
    if not user_ids:
        return []
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT endpoint, p256dh, auth FROM wqmss_push_subs WHERE user_id=ANY(%s)",
                    (list(user_ids),),
                )
                return [{"endpoint": r[0], "keys": {"p256dh": r[1], "auth": r[2]}} for r in cur.fetchall()]
    return [
        {"endpoint": s["endpoint"], "keys": {"p256dh": s["p256dh"], "auth": s["auth"]}}
        for s in DATA.get("pushSubs", [])
        if s.get("userId") in user_ids
    ]


def remove_push_endpoint(endpoint):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM wqmss_push_subs WHERE endpoint=%s", (endpoint,))
    else:
        DATA["pushSubs"] = [s for s in DATA.get("pushSubs", []) if s.get("endpoint") != endpoint]
        save_data(DATA)


def dispatch_push_for_chat(chat_id, sender_id, title, body_text):
    if webpush is None:
        return
    def _send():
        try:
            pub, priv = get_vapid_keys()
            if not pub or not priv:
                return
            recipients = []
            if DATABASE_URL and psycopg is not None:
                with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT kind, user1_id, user2_id FROM wqmss_chats WHERE id=%s", (chat_id,))
                        row = cur.fetchone()
                        if not row:
                            return
                        if row[0] == "direct":
                            other = row[2] if row[1] == sender_id else row[1]
                            if other:
                                recipients = [other]
                        else:
                            cur.execute("SELECT user_id FROM wqmss_chat_members WHERE chat_id=%s AND user_id<>%s", (chat_id, sender_id))
                            recipients = [r[0] for r in cur.fetchall()]
            else:
                chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                if chat:
                    recipients = [m for m in chat["members"] if m != sender_id]
            subs = get_push_subs_for_users(recipients)
            payload = json.dumps({"title": title, "body": (body_text or "Te envió un archivo")[:120], "url": "/#chat", "tag": f"wqmss-{chat_id}"})
            for sub in subs:
                try:
                    webpush(
                        subscription_info=sub,
                        data=payload,
                        vapid_private_key=priv,
                        vapid_claims={"sub": VAPID_SUBJECT},
                        ttl=3600,
                    )
                except WebPushException as exc:
                    status = getattr(getattr(exc, "response", None), "status_code", None)
                    if status in (404, 410):
                        remove_push_endpoint(sub["endpoint"])
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"{salt}${digest}"


def verify_password(password, stored):
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    return secrets.compare_digest(hash_password(password, salt).split("$", 1)[1], expected)


def hash_token(token):
    return hashlib.sha256(str(token).encode("utf-8")).hexdigest()


def now_utc():
    return datetime.now(timezone.utc)


def parse_iso(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def presence_payload(is_online, last_seen):
    last_seen_dt = parse_iso(last_seen)
    online = bool(is_online and last_seen_dt and (now_utc() - last_seen_dt).total_seconds() < 90)
    return {
        "isOnline": online,
        "lastSeenAt": last_seen_dt.isoformat() if last_seen_dt else None,
    }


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
                        user2_id INTEGER REFERENCES wqmss_users(id),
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
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS reply_to_id INTEGER REFERENCES wqmss_messages(id)")
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS reaction TEXT")
                cur.execute("ALTER TABLE wqmss_messages ADD COLUMN IF NOT EXISTS edited_at TIMESTAMPTZ")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS bio TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS avatar_url TEXT")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS is_online BOOLEAN NOT NULL DEFAULT FALSE")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS email TEXT")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS recovery_hash TEXT")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS mood TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS banner TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN NOT NULL DEFAULT FALSE")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS is_banned BOOLEAN NOT NULL DEFAULT FALSE")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS is_verified BOOLEAN NOT NULL DEFAULT FALSE")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS coins INTEGER NOT NULL DEFAULT 25")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS streak INTEGER NOT NULL DEFAULT 0")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS last_checkin_date TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS last_spin_date TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS badge TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS avatar_frame TEXT NOT NULL DEFAULT ''")
                cur.execute("ALTER TABLE wqmss_users ADD COLUMN IF NOT EXISTS owned_items TEXT NOT NULL DEFAULT '[]'")
                cur.execute("ALTER TABLE wqmss_stories ADD COLUMN IF NOT EXISTS image_url TEXT")
                cur.execute("ALTER TABLE wqmss_feed_items ADD COLUMN IF NOT EXISTS media_url TEXT")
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
                    );
                    CREATE UNIQUE INDEX IF NOT EXISTS wqmss_users_email_unique
                    ON wqmss_users(lower(email))
                    WHERE email IS NOT NULL;
                    CREATE TABLE IF NOT EXISTS wqmss_user_blocks (
                        blocker_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        blocked_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        PRIMARY KEY(blocker_id, blocked_id)
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_reports (
                        id SERIAL PRIMARY KEY,
                        reporter_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        target_id INTEGER NOT NULL REFERENCES wqmss_users(id),
                        reason TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_sessions (
                        token_hash TEXT PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        expires_at TIMESTAMPTZ NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_stories (
                        id SERIAL PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        text TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_feed_items (
                        id SERIAL PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        type TEXT NOT NULL,
                        tt_user TEXT NOT NULL DEFAULT '',
                        video_id TEXT NOT NULL DEFAULT '',
                        url TEXT NOT NULL UNIQUE,
                        caption TEXT NOT NULL DEFAULT '',
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_feed_likes (
                        item_id INTEGER NOT NULL REFERENCES wqmss_feed_items(id) ON DELETE CASCADE,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        PRIMARY KEY(item_id, user_id)
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_feed_comments (
                        id SERIAL PRIMARY KEY,
                        item_id INTEGER NOT NULL REFERENCES wqmss_feed_items(id) ON DELETE CASCADE,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        text TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_push_subs (
                        id SERIAL PRIMARY KEY,
                        user_id INTEGER NOT NULL REFERENCES wqmss_users(id) ON DELETE CASCADE,
                        endpoint TEXT NOT NULL UNIQUE,
                        p256dh TEXT NOT NULL,
                        auth TEXT NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    );
                    CREATE TABLE IF NOT EXISTS wqmss_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                """)
    except psycopg.OperationalError as exc:
        print(f"Base de datos temporalmente no disponible: {exc}", flush=True)


init_database()


# ---------- Sessions ----------
def create_session(user_id):
    token = secrets.token_urlsafe(32)
    th = hash_token(token)
    expires = now_utc() + timedelta(days=SESSION_TTL_DAYS)
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM wqmss_sessions WHERE expires_at < now()")
                cur.execute(
                    "INSERT INTO wqmss_sessions(token_hash, user_id, expires_at) VALUES (%s, %s, %s)",
                    (th, user_id, expires),
                )
    else:
        DATA["sessions"][th] = {"userId": user_id, "expiresAt": expires.isoformat()}
        save_data(DATA)
    return token


def lookup_session_user_id(token):
    if not token:
        return None
    th = hash_token(token)
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT user_id FROM wqmss_sessions WHERE token_hash=%s AND expires_at > now()",
                    (th,),
                )
                row = cur.fetchone()
                return row[0] if row else None
    entry = DATA["sessions"].get(th)
    if not entry:
        return None
    exp = parse_iso(entry.get("expiresAt"))
    if not exp or exp <= now_utc():
        DATA["sessions"].pop(th, None)
        save_data(DATA)
        return None
    return entry.get("userId")


def revoke_session(token):
    if not token:
        return
    th = hash_token(token)
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM wqmss_sessions WHERE token_hash=%s", (th,))
    else:
        if DATA["sessions"].pop(th, None) is not None:
            save_data(DATA)


# ---------- Users & Auth DB ----------
SHOP_ITEMS = [
    {"id": "badge_fire", "slot": "badge", "name": "Insignia Fuego", "value": "🔥", "price": 30},
    {"id": "badge_bolt", "slot": "badge", "name": "Insignia Rayo", "value": "⚡", "price": 50},
    {"id": "badge_star", "slot": "badge", "name": "Insignia Estrella", "value": "⭐", "price": 70},
    {"id": "badge_gem", "slot": "badge", "name": "Insignia Diamante", "value": "💎", "price": 100},
    {"id": "badge_crown", "slot": "badge", "name": "Insignia Corona VIP", "value": "👑", "price": 150},
    {"id": "frame_gold", "slot": "frame", "name": "Marco Dorado", "value": "gold", "price": 40},
    {"id": "frame_neon", "slot": "frame", "name": "Marco Neón", "value": "neon", "price": 60},
    {"id": "frame_rainbow", "slot": "frame", "name": "Marco Arcoíris VIP", "value": "rainbow", "price": 120},
    {"id": "banner_aurora", "slot": "banner", "name": "Banner Aurora", "value": "linear-gradient(135deg,#00c6ff,#0072ff,#7f00ff)", "price": 45},
    {"id": "banner_sunset", "slot": "banner", "name": "Banner Atardecer", "value": "linear-gradient(135deg,#ff512f,#f09819,#ff6a88)", "price": 45},
    {"id": "banner_galaxy", "slot": "banner", "name": "Banner Galaxia VIP", "value": "linear-gradient(135deg,#090979,#6d28d9,#ec4899)", "price": 80},
]

SITE_CONFIG_KEYS = (
    "announcement", "supportUrl", "supportText",
    "sponsorTitle", "sponsorDesc", "sponsorUrl", "sponsorBtn",
    "adsenseClient", "adsenseSlot",
)


def parse_owned(raw):
    if isinstance(raw, list):
        return raw
    try:
        v = json.loads(raw or "[]")
        return v if isinstance(v, list) else []
    except Exception:
        return []


def get_site_config():
    cfg = {}
    for k in SITE_CONFIG_KEYS:
        cfg[k] = (_load_setting(f"site_{k}") or "").strip()
    return cfg


def is_user_admin(user_id):
    if not user_id:
        return False
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT is_admin, is_banned FROM wqmss_users WHERE id=%s", (user_id,))
                row = cur.fetchone()
                return bool(row and row[0] and not row[1])
    u = next((x for x in DATA["users"] if x["id"] == user_id), None)
    return bool(u and u.get("isAdmin") and not u.get("isBanned"))


def is_user_banned(user_id):
    if not user_id:
        return False
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT is_banned FROM wqmss_users WHERE id=%s", (user_id,))
                row = cur.fetchone()
                return bool(row and row[0])
    u = next((x for x in DATA["users"] if x["id"] == user_id), None)
    return bool(u and u.get("isBanned"))


def delete_user_cascade(target_id):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM wqmss_reports WHERE reporter_id=%s OR target_id=%s", (target_id, target_id))
                cur.execute("UPDATE wqmss_messages SET reply_to_id=NULL WHERE reply_to_id IN (SELECT id FROM wqmss_messages WHERE sender_id=%s)", (target_id,))
                cur.execute("DELETE FROM wqmss_messages WHERE sender_id=%s", (target_id,))
                cur.execute("DELETE FROM wqmss_messages WHERE chat_id IN (SELECT id FROM wqmss_chats WHERE kind='direct' AND (user1_id=%s OR user2_id=%s))", (target_id, target_id))
                cur.execute("DELETE FROM wqmss_chats WHERE kind='direct' AND (user1_id=%s OR user2_id=%s)", (target_id, target_id))
                cur.execute("UPDATE wqmss_chats SET created_by=NULL WHERE created_by=%s", (target_id,))
                cur.execute("DELETE FROM wqmss_messages WHERE chat_id IN (SELECT id FROM wqmss_chats WHERE kind='group' AND user1_id=%s)", (target_id,))
                cur.execute("DELETE FROM wqmss_chats WHERE kind='group' AND user1_id=%s", (target_id,))
                cur.execute("DELETE FROM wqmss_users WHERE id=%s", (target_id,))
    else:
        direct_ids = {c["id"] for c in DATA["chats"] if c.get("kind", "direct") == "direct" and target_id in c["members"]}
        DATA["messages"] = [m for m in DATA["messages"] if m["chatId"] not in direct_ids and m["senderId"] != target_id]
        DATA["chats"] = [c for c in DATA["chats"] if c["id"] not in direct_ids]
        for c in DATA["chats"]:
            c["members"] = [m for m in c["members"] if m != target_id]
        DATA["sessions"] = {k: v for k, v in DATA["sessions"].items() if v.get("userId") != target_id}
        DATA["blocks"] = [b for b in DATA["blocks"] if b["blockerId"] != target_id and b["blockedId"] != target_id]
        DATA["reports"] = [r for r in DATA["reports"] if r["reporterId"] != target_id and r["targetId"] != target_id]
        DATA["stories"] = [s for s in DATA["stories"] if s["userId"] != target_id]
        del_items = {f["id"] for f in DATA["feedItems"] if f["userId"] == target_id}
        DATA["feedItems"] = [f for f in DATA["feedItems"] if f["userId"] != target_id]
        DATA["feedLikes"] = [lk for lk in DATA["feedLikes"] if lk["userId"] != target_id and lk["itemId"] not in del_items]
        DATA["feedComments"] = [c for c in DATA["feedComments"] if c["userId"] != target_id and c["itemId"] not in del_items]
        DATA["pushSubs"] = [s for s in DATA.get("pushSubs", []) if s.get("userId") != target_id]
        DATA["users"] = [u for u in DATA["users"] if u["id"] != target_id]
        save_data(DATA)


def db_find_user_by_name(name):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, password_hash, bio, avatar_url, email, recovery_hash, mood, banner,
                       is_admin, is_banned, is_verified, coins, streak, last_checkin_date, last_spin_date,
                       badge, avatar_frame, owned_items, created_at
                FROM wqmss_users WHERE lower(name)=lower(%s)
            """, (name,))
            row = cur.fetchone()
            return {
                "id": row[0], "name": row[1], "passwordHash": row[2],
                "bio": row[3] or "", "avatarUrl": row[4], "email": row[5],
                "recoveryHash": row[6], "mood": row[7] or "", "banner": row[8] or "",
                "isAdmin": bool(row[9]), "isBanned": bool(row[10]), "isVerified": bool(row[11]),
                "coins": int(row[12] or 0), "streak": int(row[13] or 0),
                "lastCheckinDate": row[14] or "", "lastSpinDate": row[15] or "",
                "badge": row[16] or "", "avatarFrame": row[17] or "",
                "ownedItems": parse_owned(row[18]), "createdAt": row[19].isoformat(),
            } if row else None


def db_find_user_by_email(email):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, password_hash, bio, avatar_url, email, recovery_hash, mood, banner,
                       is_admin, is_banned, is_verified, coins, streak, last_checkin_date, last_spin_date,
                       badge, avatar_frame, owned_items, created_at
                FROM wqmss_users WHERE lower(email)=lower(%s)
            """, (email,))
            row = cur.fetchone()
            return {
                "id": row[0], "name": row[1], "passwordHash": row[2],
                "bio": row[3] or "", "avatarUrl": row[4], "email": row[5],
                "recoveryHash": row[6], "mood": row[7] or "", "banner": row[8] or "",
                "isAdmin": bool(row[9]), "isBanned": bool(row[10]), "isVerified": bool(row[11]),
                "coins": int(row[12] or 0), "streak": int(row[13] or 0),
                "lastCheckinDate": row[14] or "", "lastSpinDate": row[15] or "",
                "badge": row[16] or "", "avatarFrame": row[17] or "",
                "ownedItems": parse_owned(row[18]), "createdAt": row[19].isoformat(),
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
            return {"id": row[0], "name": row[1], "email": row[2], "createdAt": row[3].isoformat()} if row else None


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
            cur.execute("DELETE FROM wqmss_sessions WHERE user_id=%s", (user["id"],))
            row = cur.fetchone()
            return {"id": row[0], "name": row[1]} if row else None


def db_users(include_private=False):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, bio, avatar_url, mood, banner, is_online, last_seen_at,
                       is_admin, is_banned, is_verified, coins, streak, badge, avatar_frame, email, created_at
                FROM wqmss_users ORDER BY is_admin DESC, name
            """)
            out = []
            for r in cur.fetchall():
                item = {
                    "id": r[0], "name": r[1], "bio": r[2] or "", "avatarUrl": r[3],
                    "mood": r[4] or "", "banner": r[5] or "",
                    **presence_payload(r[6], r[7]),
                    "isAdmin": bool(r[8]), "isBanned": bool(r[9]), "isVerified": bool(r[10]),
                    "badge": r[13] or "", "avatarFrame": r[14] or "",
                    "createdAt": r[16].isoformat(),
                }
                if include_private:
                    item["coins"] = int(r[11] or 0)
                    item["streak"] = int(r[12] or 0)
                    item["email"] = r[15] or ""
                out.append(item)
            return out


def json_public_user(u, include_private=False):
    item = {
        "id": u["id"], "name": u["name"], "bio": u.get("bio", ""),
        "avatarUrl": u.get("avatarUrl"), "mood": u.get("mood", ""),
        "banner": u.get("banner", ""),
        **presence_payload(u.get("isOnline"), u.get("lastSeenAt")),
        "isAdmin": bool(u.get("isAdmin")), "isBanned": bool(u.get("isBanned")),
        "isVerified": bool(u.get("isVerified")),
        "badge": u.get("badge", ""), "avatarFrame": u.get("avatarFrame", ""),
        "createdAt": u.get("createdAt"),
    }
    if include_private:
        item["coins"] = int(u.get("coins", 25))
        item["streak"] = int(u.get("streak", 0))
        item["email"] = u.get("email", "")
        item["lastCheckinDate"] = u.get("lastCheckinDate", "")
        item["lastSpinDate"] = u.get("lastSpinDate", "")
        item["ownedItems"] = parse_owned(u.get("ownedItems", []))
    return item


def db_set_presence(user_id, online):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE wqmss_users SET is_online=%s, last_seen_at=now() WHERE id=%s RETURNING id, is_online, last_seen_at",
                (online, user_id),
            )
            row = cur.fetchone()
            return {"id": row[0], "isOnline": bool(row[1]), "lastSeenAt": row[2].isoformat() if row[2] else None} if row else None


def db_get_presence(user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT is_online, last_seen_at FROM wqmss_users WHERE id=%s", (user_id,))
            row = cur.fetchone()
            return presence_payload(row[0], row[1]) if row else None


def db_get_profile(user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, name, bio, avatar_url, email, mood, banner, is_online, last_seen_at,
                       is_admin, is_banned, is_verified, coins, streak, last_checkin_date, last_spin_date,
                       badge, avatar_frame, owned_items, created_at
                FROM wqmss_users WHERE id=%s
            """, (user_id,))
            row = cur.fetchone()
            if not row:
                return None
            return {
                "id": row[0], "name": row[1], "bio": row[2] or "", "avatarUrl": row[3],
                "email": row[4], "mood": row[5] or "", "banner": row[6] or "",
                "isAdmin": bool(row[9]), "isBanned": bool(row[10]), "isVerified": bool(row[11]),
                "coins": int(row[12] or 0), "streak": int(row[13] or 0),
                "lastCheckinDate": row[14] or "", "lastSpinDate": row[15] or "",
                "badge": row[16] or "", "avatarFrame": row[17] or "",
                "ownedItems": parse_owned(row[18]), "createdAt": row[19].isoformat(),
                **presence_payload(row[7], row[8]),
            }


def db_update_profile(user_id, name, bio, avatar_url, mood="", banner=""):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM wqmss_users WHERE lower(name)=lower(%s) AND id<>%s", (name, user_id))
            if cur.fetchone():
                return None
            cur.execute(
                """UPDATE wqmss_users SET name=%s, bio=%s, avatar_url=%s, mood=%s, banner=%s
                   WHERE id=%s
                   RETURNING id, name, bio, avatar_url, mood, banner, is_online, last_seen_at,
                             is_admin, is_verified, coins, streak, badge, avatar_frame, owned_items, created_at""",
                (name, bio[:160], avatar_url, mood[:30], banner[:160], user_id),
            )
            row = cur.fetchone()
            return {
                "id": row[0], "name": row[1], "bio": row[2] or "", "avatarUrl": row[3],
                "mood": row[4] or "", "banner": row[5] or "",
                "isAdmin": bool(row[8]), "isVerified": bool(row[9]),
                "coins": int(row[10] or 0), "streak": int(row[11] or 0),
                "badge": row[12] or "", "avatarFrame": row[13] or "",
                "ownedItems": parse_owned(row[14]), "createdAt": row[15].isoformat(),
                **presence_payload(row[6], row[7]),
            }


# ---------- Blocks & Reports ----------
def get_blocked_ids(user_id):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT blocked_id FROM wqmss_user_blocks WHERE blocker_id=%s", (user_id,))
                return [r[0] for r in cur.fetchall()]
    return [b["blockedId"] for b in DATA["blocks"] if b["blockerId"] == user_id]


def is_blocked_between(a, b):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM wqmss_user_blocks WHERE (blocker_id=%s AND blocked_id=%s) OR (blocker_id=%s AND blocked_id=%s)",
                    (a, b, b, a),
                )
                return cur.fetchone() is not None
    return any(
        (x["blockerId"] == a and x["blockedId"] == b) or (x["blockerId"] == b and x["blockedId"] == a)
        for x in DATA["blocks"]
    )


# ---------- Chats & Groups ----------
def db_get_or_create_chat(user_id, other_id):
    first, second = sorted((user_id, other_id))
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO wqmss_chats(user1_id, user2_id, kind) VALUES (%s,%s,'direct') "
                "ON CONFLICT (user1_id, user2_id) DO UPDATE SET id=wqmss_chats.id RETURNING id",
                (first, second),
            )
            return cur.fetchone()[0]


def db_create_group(owner_id, name, avatar_url, member_ids):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO wqmss_chats(kind, name, avatar_url, created_by, user1_id) VALUES ('group', %s, %s, %s, %s) RETURNING id",
                (name[:60], avatar_url, owner_id, owner_id),
            )
            chat_id = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO wqmss_chat_members(chat_id, user_id, role) VALUES (%s,%s,'owner') "
                "ON CONFLICT (chat_id,user_id) DO UPDATE SET role='owner'",
                (chat_id, owner_id),
            )
            for member_id in set(member_ids):
                if member_id != owner_id:
                    cur.execute(
                        "INSERT INTO wqmss_chat_members(chat_id,user_id,role) VALUES (%s,%s,'member') ON CONFLICT (chat_id,user_id) DO NOTHING",
                        (chat_id, member_id),
                    )
            return chat_id


def db_group_manage_member(chat_id, requester_id, member_id, action):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT role FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, requester_id))
            req_role = cur.fetchone()
            if not req_role or req_role[0] not in ("owner", "admin"):
                return False
            if action == "remove":
                if requester_id == member_id:
                    return False
                cur.execute("DELETE FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s AND role<>'owner'", (chat_id, member_id))
            else:
                cur.execute(
                    "INSERT INTO wqmss_chat_members(chat_id,user_id,role) VALUES (%s,%s,'member') ON CONFLICT (chat_id,user_id) DO NOTHING",
                    (chat_id, member_id),
                )
            return True


def db_conversations(user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT c.id, c.kind, c.name, c.avatar_url,
                       u.id, u.name, u.avatar_url, u.is_online, u.last_seen_at,
                       (SELECT CASE WHEN text<>'' THEN text WHEN image_url IS NOT NULL THEN '📎 Archivo' ELSE '' END
                        FROM wqmss_messages m WHERE m.chat_id=c.id ORDER BY m.id DESC LIMIT 1),
                       (SELECT COUNT(*) FROM wqmss_messages m
                        WHERE m.chat_id=c.id AND m.sender_id<>%s AND m.read_at IS NULL),
                       (SELECT MAX(m.id) FROM wqmss_messages m WHERE m.chat_id=c.id),
                       c.created_by
                FROM wqmss_chats c
                LEFT JOIN wqmss_users u
                  ON c.kind='direct'
                 AND u.id=CASE WHEN c.user1_id=%s THEN c.user2_id ELSE c.user1_id END
                WHERE (c.kind='direct' AND (c.user1_id=%s OR c.user2_id=%s))
                   OR (c.kind='group' AND EXISTS (
                       SELECT 1 FROM wqmss_chat_members cm WHERE cm.chat_id=c.id AND cm.user_id=%s
                   ))
                ORDER BY COALESCE((SELECT MAX(m.id) FROM wqmss_messages m WHERE m.chat_id=c.id), 0) DESC, c.id DESC
            """, (user_id, user_id, user_id, user_id, user_id))
            out = []
            for row in cur.fetchall():
                if row[1] == "group":
                    out.append({
                        "id": row[0], "kind": "group", "otherId": None,
                        "otherName": row[2] or "Grupo", "avatarUrl": row[3],
                        "lastMessage": row[9] or "", "unreadCount": int(row[10] or 0),
                        "ownerId": row[12], "isOnline": False, "lastSeenAt": None,
                    })
                else:
                    out.append({
                        "id": row[0], "kind": "direct", "otherId": row[4],
                        "otherName": row[5] or "Usuario", "avatarUrl": row[6],
                        "lastMessage": row[9] or "", "unreadCount": int(row[10] or 0),
                        **presence_payload(row[7], row[8]),
                    })
            return out


def active_typing_names(chat_id, exclude_user_id):
    now_ts = time.time()
    stale = [k for k, ts in TYPING_STATE.items() if now_ts - ts > TYPING_TTL_SECONDS]
    for k in stale:
        TYPING_STATE.pop(k, None)
    user_ids = [uid for (cid, uid), ts in TYPING_STATE.items() if cid == chat_id and uid != exclude_user_id and now_ts - ts <= TYPING_TTL_SECONDS]
    if not user_ids:
        return []
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT name FROM wqmss_users WHERE id=ANY(%s)", (user_ids,))
                return [r[0] for r in cur.fetchall()]
    return [u["name"] for u in DATA["users"] if u["id"] in user_ids]


def db_chat_messages(chat_id, user_id):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT kind, name, avatar_url, user1_id, user2_id, created_by FROM wqmss_chats WHERE id=%s", (chat_id,))
            row = cur.fetchone()
            if not row:
                return None
            kind = row[0]
            if kind == "direct":
                if user_id not in (row[3], row[4]):
                    return None
            else:
                cur.execute("SELECT role FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, user_id))
                if not cur.fetchone():
                    return None
            cur.execute(
                "UPDATE wqmss_messages SET delivered_at=COALESCE(delivered_at, now()), read_at=COALESCE(read_at, now()) "
                "WHERE chat_id=%s AND sender_id<>%s",
                (chat_id, user_id),
            )
            cur.execute("""
                SELECT id, sender_id, text, image_url, delivered_at, read_at, reply_to_id, reaction, edited_at, created_at
                FROM wqmss_messages WHERE chat_id=%s ORDER BY id
            """, (chat_id,))
            messages = [{
                "id": r[0], "senderId": r[1], "text": r[2], "imageUrl": r[3],
                "deliveredAt": r[4].isoformat() if r[4] else None,
                "readAt": r[5].isoformat() if r[5] else None,
                "replyToId": r[6], "reaction": r[7],
                "editedAt": r[8].isoformat() if r[8] else None,
                "createdAt": r[9].isoformat(),
            } for r in cur.fetchall()]
            if kind == "group":
                cur.execute("""
                    SELECT u.id, u.name, u.avatar_url, cm.role
                    FROM wqmss_chat_members cm
                    JOIN wqmss_users u ON u.id=cm.user_id
                    WHERE cm.chat_id=%s ORDER BY cm.joined_at
                """, (chat_id,))
                members = [{"id": r[0], "name": r[1], "avatarUrl": r[2], "role": r[3]} for r in cur.fetchall()]
                name_map = {m["id"]: m["name"] for m in members}
                for m in messages:
                    m["senderName"] = name_map.get(m["senderId"], "Usuario")
                return {
                    "kind": "group", "otherId": None, "otherName": row[1] or "Grupo",
                    "avatarUrl": row[2], "ownerId": row[5], "members": members,
                    "messages": messages, "typingUsers": active_typing_names(chat_id, user_id),
                    "isOnline": False, "lastSeenAt": None,
                }
            other_id = row[4] if row[3] == user_id else row[3]
            cur.execute("SELECT id, name, avatar_url, bio, mood, is_online, last_seen_at FROM wqmss_users WHERE id=%s", (other_id,))
            other = cur.fetchone()
            presence = presence_payload(other[5], other[6]) if other else {"isOnline": False, "lastSeenAt": None}
            return {
                "kind": "direct", "otherId": other[0] if other else None,
                "otherName": other[1] if other else "Usuario",
                "avatarUrl": other[2] if other else None,
                "messages": messages, "typingUsers": active_typing_names(chat_id, user_id),
                **presence,
            }


def db_add_message(chat_id, user_id, text, image_url=None, reply_to_id=None):
    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT kind, user1_id, user2_id FROM wqmss_chats WHERE id=%s", (chat_id,))
            row = cur.fetchone()
            if not row:
                return None, "Conversación no encontrada"
            recipient_id = None
            if row[0] == "direct":
                if user_id not in (row[1], row[2]):
                    return None, "Sin acceso a esta conversación"
                recipient_id = row[2] if row[1] == user_id else row[1]
                cur.execute(
                    "SELECT 1 FROM wqmss_user_blocks WHERE (blocker_id=%s AND blocked_id=%s) OR (blocker_id=%s AND blocked_id=%s)",
                    (user_id, recipient_id, recipient_id, user_id),
                )
                if cur.fetchone():
                    return None, "No puedes enviar mensajes porque hay un bloqueo."
            else:
                cur.execute("SELECT 1 FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, user_id))
                if not cur.fetchone():
                    return None, "Sin acceso a esta conversación"
            cur.execute(
                "INSERT INTO wqmss_messages(chat_id, sender_id, text, image_url, reply_to_id) "
                "VALUES (%s,%s,%s,%s,%s) RETURNING id, sender_id, text, image_url, reply_to_id, reaction, created_at",
                (chat_id, user_id, text[:500], image_url, reply_to_id),
            )
            r = cur.fetchone()
            delivered_at = None
            if recipient_id:
                cur.execute("SELECT is_online, last_seen_at FROM wqmss_users WHERE id=%s", (recipient_id,))
                rec = cur.fetchone()
                if rec and presence_payload(rec[0], rec[1])["isOnline"]:
                    cur.execute("UPDATE wqmss_messages SET delivered_at=now() WHERE id=%s RETURNING delivered_at", (r[0],))
                    delivered_at = cur.fetchone()[0].isoformat()
            return {
                "id": r[0], "chatId": chat_id, "senderId": r[1], "text": r[2],
                "imageUrl": r[3], "replyToId": r[4], "reaction": r[5],
                "deliveredAt": delivered_at, "readAt": None, "editedAt": None,
                "createdAt": r[6].isoformat(),
            }, None


# ---------- Shared Stories (24h) ----------
def get_active_stories():
    cutoff = now_utc() - timedelta(hours=24)
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT s.id, s.user_id, u.name, u.avatar_url, u.mood, s.text, s.image_url, s.created_at
                    FROM wqmss_stories s
                    JOIN wqmss_users u ON u.id=s.user_id
                    WHERE s.created_at > %s
                    ORDER BY s.id DESC LIMIT 40
                """, (cutoff,))
                return [{
                    "id": r[0], "userId": r[1], "userName": r[2], "avatarUrl": r[3],
                    "mood": r[4] or "", "text": r[5], "imageUrl": r[6], "createdAt": r[7].isoformat(),
                } for r in cur.fetchall()]
    out = []
    for s in sorted(DATA["stories"], key=lambda x: x["id"], reverse=True):
        dt = parse_iso(s.get("createdAt"))
        if not dt or dt <= cutoff:
            continue
        u = next((x for x in DATA["users"] if x["id"] == s["userId"]), None)
        out.append({
            "id": s["id"], "userId": s["userId"],
            "userName": u["name"] if u else "Usuario",
            "avatarUrl": u.get("avatarUrl") if u else None,
            "mood": u.get("mood", "") if u else "",
            "text": s["text"], "imageUrl": s.get("imageUrl"), "createdAt": s["createdAt"],
        })
    return out[:40]


# ---------- Shared TikTok & Uploaded Video Feed ----------
def get_feed_items(viewer_id):
    if DATABASE_URL and psycopg is not None:
        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT f.id, f.user_id, u.name, u.avatar_url, f.type, f.tt_user, f.video_id, f.url, f.media_url, f.caption, f.created_at
                    FROM wqmss_feed_items f
                    JOIN wqmss_users u ON u.id=f.user_id
                    ORDER BY f.id DESC LIMIT 30
                """)
                rows = cur.fetchall()
                item_ids = [r[0] for r in rows]
                likes_count = {}
                liked_by_me = set()
                comments_map = {}
                if item_ids:
                    cur.execute("SELECT item_id, COUNT(*) FROM wqmss_feed_likes WHERE item_id=ANY(%s) GROUP BY item_id", (item_ids,))
                    likes_count = {r[0]: int(r[1]) for r in cur.fetchall()}
                    cur.execute("SELECT item_id FROM wqmss_feed_likes WHERE item_id=ANY(%s) AND user_id=%s", (item_ids, viewer_id))
                    liked_by_me = {r[0] for r in cur.fetchall()}
                    cur.execute("""
                        SELECT c.id, c.item_id, c.user_id, u.name, c.text, c.created_at
                        FROM wqmss_feed_comments c
                        JOIN wqmss_users u ON u.id=c.user_id
                        WHERE c.item_id=ANY(%s) ORDER BY c.id
                    """, (item_ids,))
                    for r in cur.fetchall():
                        comments_map.setdefault(r[1], []).append({
                            "id": r[0], "userId": r[2], "userName": r[3],
                            "text": r[4], "createdAt": r[5].isoformat(),
                        })
                return [{
                    "id": r[0], "userId": r[1], "authorName": r[2], "authorAvatar": r[3],
                    "type": r[4], "user": r[5], "videoId": r[6], "url": r[7],
                    "mediaUrl": r[8], "caption": r[9], "createdAt": r[10].isoformat(),
                    "likesCount": likes_count.get(r[0], 0),
                    "likedByMe": r[0] in liked_by_me,
                    "comments": comments_map.get(r[0], []),
                } for r in rows]
    items = []
    user_map = {u["id"]: u for u in DATA["users"]}
    for f in sorted(DATA["feedItems"], key=lambda x: x["id"], reverse=True)[:30]:
        au = user_map.get(f["userId"], {})
        likes = [lk for lk in DATA["feedLikes"] if lk["itemId"] == f["id"]]
        comments = [{
            "id": c["id"], "userId": c["userId"],
            "userName": user_map.get(c["userId"], {}).get("name", "Usuario"),
            "text": c["text"], "createdAt": c["createdAt"],
        } for c in DATA["feedComments"] if c["itemId"] == f["id"]]
        items.append({
            "id": f["id"], "userId": f["userId"],
            "authorName": au.get("name", "Usuario"), "authorAvatar": au.get("avatarUrl"),
            "type": f["type"], "user": f["user"], "videoId": f.get("videoId", ""),
            "url": f["url"], "mediaUrl": f.get("mediaUrl"),
            "caption": f.get("caption", ""), "createdAt": f["createdAt"],
            "likesCount": len(likes),
            "likedByMe": any(lk["userId"] == viewer_id for lk in likes),
            "comments": comments,
        })
    return items


class Handler(BaseHTTPRequestHandler):
    server_version = "WQMSS/2.0"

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

    def get_bearer_token(self, body=None):
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        if isinstance(body, dict) and body.get("token"):
            return str(body["token"]).strip()
        return ""

    def require_user(self, body=None):
        token = self.get_bearer_token(body)
        uid = lookup_session_user_id(token)
        if not uid:
            self.send_json(401, {"error": "Sesión expirada. Inicia sesión de nuevo."})
            return None
        if is_user_banned(uid):
            revoke_session(token)
            self.send_json(403, {"error": "Tu cuenta ha sido suspendida por el administrador."})
            return None
        return uid

    def require_admin(self, body=None):
        key = self.headers.get("X-Admin-Key", "")
        if not key and isinstance(body, dict):
            key = str(body.get("key", ""))
        if key and secrets.compare_digest(str(key), str(ADMIN_KEY)):
            return True
        token = self.get_bearer_token(body)
        uid = lookup_session_user_id(token)
        if uid and is_user_admin(uid):
            return True
        self.send_json(401, {"error": "Acceso exclusivo para el Super Administrador."})
        return False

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
        if url.path in ("/icon-192.png", "/icon-512.png", "/icon-512-maskable.png", "/apple-touch-icon.png"):
            self.send_file(BASE_DIR / url.path.lstrip("/"), "image/png")
            return
        if url.path in ("/privacy", "/privacy.html"):
            self.send_file(BASE_DIR / "privacy.html", "text/html; charset=utf-8")
            return
        if url.path in ("/descargar", "/download", "/download.html"):
            self.send_file(BASE_DIR / "download.html", "text/html; charset=utf-8")
            return
        if url.path == "/wqmss.apk" and (BASE_DIR / "wqmss.apk").exists():
            self.send_file(BASE_DIR / "wqmss.apk", "application/vnd.android.package-archive")
            return
        if url.path == "/api/app-info":
            apk = APK_URL or ("/wqmss.apk" if (BASE_DIR / "wqmss.apk").exists() else "")
            pub, _ = get_vapid_keys()
            self.send_json(200, {"apkUrl": apk, "pushEnabled": bool(pub), "vapidPublicKey": pub or ""})
            return
        if url.path == "/api/push/public-key":
            pub, _ = get_vapid_keys()
            self.send_json(200, {"enabled": bool(pub), "publicKey": pub or ""})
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
            if not self.require_user():
                return
            with lock:
                users = db_users() if (DATABASE_URL and psycopg is not None) else [json_public_user(u) for u in DATA["users"]]
                self.send_json(200, users)
            return
        if url.path == "/api/presence":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            user_id = int(parse_qs(url.query).get("userId", [str(auth_uid)])[0])
            if DATABASE_URL and psycopg is not None:
                p = db_get_presence(user_id)
                if not p:
                    self.send_json(404, {"error": "Usuario no encontrado"})
                    return
                self.send_json(200, p)
            else:
                user = next((u for u in DATA["users"] if u["id"] == user_id), None)
                self.send_json(200, presence_payload(user.get("isOnline"), user.get("lastSeenAt")) if user else {"isOnline": False, "lastSeenAt": None})
            return
        if url.path == "/api/profile":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            user_id = int(parse_qs(url.query).get("userId", [str(auth_uid)])[0])
            if DATABASE_URL and psycopg is not None:
                profile = db_get_profile(user_id)
                if not profile:
                    self.send_json(404, {"error": "Perfil no encontrado"})
                    return
                if user_id != auth_uid:
                    profile.pop("email", None)
                self.send_json(200, profile)
            else:
                user = next((u for u in DATA["users"] if u["id"] == user_id), None)
                if not user:
                    self.send_json(404, {"error": "Perfil no encontrado"})
                    return
                out = json_public_user(user)
                if user_id == auth_uid:
                    out["email"] = user.get("email")
                self.send_json(200, out)
            return
        if url.path == "/api/blocks":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            with lock:
                self.send_json(200, {"blockedIds": get_blocked_ids(auth_uid)})
            return
        if url.path == "/api/stories":
            if not self.require_user():
                return
            with lock:
                self.send_json(200, {"stories": get_active_stories()})
            return
        if url.path == "/api/feed":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            with lock:
                self.send_json(200, {"items": get_feed_items(auth_uid)})
            return
        if url.path == "/api/conversations":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            with lock:
                if DATABASE_URL and psycopg is not None:
                    self.send_json(200, db_conversations(auth_uid))
                    return
                chats = [c for c in DATA["chats"] if auth_uid in c["members"]]
                result = []
                for chat in chats:
                    chat_msgs = [m for m in DATA["messages"] if m["chatId"] == chat["id"]]
                    last_msg = chat_msgs[-1] if chat_msgs else None
                    last_text = (last_msg.get("text") or ("📎 Archivo" if last_msg.get("imageUrl") else "")) if last_msg else ""
                    unread = sum(1 for m in chat_msgs if m["senderId"] != auth_uid and not m.get("readAt"))
                    if chat.get("kind") == "group":
                        result.append({
                            "id": chat["id"], "kind": "group", "otherId": None,
                            "otherName": chat.get("name", "Grupo"), "avatarUrl": chat.get("avatarUrl"),
                            "lastMessage": last_text, "unreadCount": unread,
                            "ownerId": chat.get("ownerId"), "isOnline": False, "lastSeenAt": None,
                            "_sort": last_msg["id"] if last_msg else 0,
                        })
                    else:
                        other_id = next((m for m in chat["members"] if m != auth_uid), None)
                        other = next((u for u in DATA["users"] if u["id"] == other_id), None)
                        result.append({
                            "id": chat["id"], "kind": "direct", "otherId": other_id,
                            "otherName": other["name"] if other else "Usuario",
                            "avatarUrl": other.get("avatarUrl") if other else None,
                            "lastMessage": last_text, "unreadCount": unread,
                            **presence_payload(other.get("isOnline") if other else False, other.get("lastSeenAt") if other else None),
                            "_sort": last_msg["id"] if last_msg else 0,
                        })
                result.sort(key=lambda item: (item["_sort"], item["id"]), reverse=True)
                for r in result:
                    r.pop("_sort", None)
                self.send_json(200, result)
            return
        if url.path == "/api/messages":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            chat_id = int(parse_qs(url.query).get("chatId", ["0"])[0])
            with lock:
                if DATABASE_URL and psycopg is not None:
                    chat = db_chat_messages(chat_id, auth_uid)
                    if not chat:
                        self.send_json(403, {"error": "Sin acceso a esta conversación"})
                        return
                    self.send_json(200, chat)
                    return
                chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                if not chat or auth_uid not in chat["members"]:
                    self.send_json(403, {"error": "Sin acceso a esta conversación"})
                    return
                messages = [m for m in DATA["messages"] if m["chatId"] == chat_id]
                now_iso = now_utc().isoformat()
                changed = False
                for m in messages:
                    if m["senderId"] != auth_uid:
                        if not m.get("deliveredAt"):
                            m["deliveredAt"] = now_iso
                            changed = True
                        if not m.get("readAt"):
                            m["readAt"] = now_iso
                            changed = True
                if changed:
                    save_data(DATA)
                if chat.get("kind") == "group":
                    user_map = {u["id"]: u for u in DATA["users"]}
                    members = [{
                        "id": mid,
                        "name": user_map.get(mid, {}).get("name", "Usuario"),
                        "avatarUrl": user_map.get(mid, {}).get("avatarUrl"),
                        "role": "owner" if mid == chat.get("ownerId") else "member",
                    } for mid in chat["members"]]
                    enriched = [{**m, "senderName": user_map.get(m["senderId"], {}).get("name", "Usuario")} for m in messages]
                    self.send_json(200, {
                        "kind": "group", "otherId": None, "otherName": chat.get("name", "Grupo"),
                        "avatarUrl": chat.get("avatarUrl"), "ownerId": chat.get("ownerId"),
                        "members": members, "messages": enriched,
                        "typingUsers": active_typing_names(chat_id, auth_uid),
                        "isOnline": False, "lastSeenAt": None,
                    })
                    return
                other_id = next((m for m in chat["members"] if m != auth_uid), None)
                other = next((u for u in DATA["users"] if u["id"] == other_id), None)
                self.send_json(200, {
                    "kind": "direct", "otherId": other_id,
                    "otherName": other["name"] if other else "Usuario",
                    "avatarUrl": other.get("avatarUrl") if other else None,
                    "messages": messages, "typingUsers": active_typing_names(chat_id, auth_uid),
                    **presence_payload(other.get("isOnline") if other else False, other.get("lastSeenAt") if other else None),
                })
            return
        if url.path == "/api/site-config":
            with lock:
                self.send_json(200, get_site_config())
            return
        if url.path == "/api/shop":
            auth_uid = self.require_user()
            if not auth_uid:
                return
            with lock:
                prof = db_get_profile(auth_uid) if (DATABASE_URL and psycopg is not None) else json_public_user(next((u for u in DATA["users"] if u["id"] == auth_uid), {}), include_private=True)
                self.send_json(200, {
                    "items": SHOP_ITEMS,
                    "coins": (prof or {}).get("coins", 0),
                    "streak": (prof or {}).get("streak", 0),
                    "lastCheckinDate": (prof or {}).get("lastCheckinDate", ""),
                    "lastSpinDate": (prof or {}).get("lastSpinDate", ""),
                    "todayUtc": now_utc().date().isoformat(),
                    "ownedItems": (prof or {}).get("ownedItems", []),
                    "badge": (prof or {}).get("badge", ""),
                    "avatarFrame": (prof or {}).get("avatarFrame", ""),
                    "banner": (prof or {}).get("banner", ""),
                })
            return
        if url.path == "/api/admin/stats":
            if not self.require_admin():
                return
            with lock:
                if DATABASE_URL and psycopg is not None:
                    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                        with conn.cursor() as cur:
                            def cnt(sql):
                                cur.execute(sql)
                                return int(cur.fetchone()[0])
                            cutoff = now_utc() - timedelta(hours=24)
                            cur.execute("SELECT COUNT(*) FROM wqmss_stories WHERE created_at > %s", (cutoff,))
                            st_cnt = int(cur.fetchone()[0])
                            self.send_json(200, {
                                "users": cnt("SELECT COUNT(*) FROM wqmss_users"),
                                "online": cnt("SELECT COUNT(*) FROM wqmss_users WHERE is_online=TRUE AND last_seen_at > now() - interval '90 seconds'"),
                                "banned": cnt("SELECT COUNT(*) FROM wqmss_users WHERE is_banned=TRUE"),
                                "messages": cnt("SELECT COUNT(*) FROM wqmss_messages"),
                                "groups": cnt("SELECT COUNT(*) FROM wqmss_chats WHERE kind='group'"),
                                "feed": cnt("SELECT COUNT(*) FROM wqmss_feed_items"),
                                "stories": st_cnt,
                                "reports": cnt("SELECT COUNT(*) FROM wqmss_reports"),
                            })
                            return
                self.send_json(200, {
                    "users": len(DATA["users"]),
                    "online": sum(1 for u in DATA["users"] if presence_payload(u.get("isOnline"), u.get("lastSeenAt"))["isOnline"]),
                    "banned": sum(1 for u in DATA["users"] if u.get("isBanned")),
                    "messages": len(DATA["messages"]),
                    "groups": sum(1 for c in DATA["chats"] if c.get("kind") == "group"),
                    "feed": len(DATA["feedItems"]),
                    "stories": len(get_active_stories()),
                    "reports": len(DATA["reports"]),
                })
            return
        if url.path == "/api/admin/users":
            if not self.require_admin():
                return
            with lock:
                users = db_users(include_private=True) if (DATABASE_URL and psycopg is not None) else [json_public_user(u, include_private=True) for u in DATA["users"]]
                self.send_json(200, {"users": users})
            return
        if url.path == "/api/admin/reports":
            if not self.require_admin():
                return
            with lock:
                if DATABASE_URL and psycopg is not None:
                    with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                        with conn.cursor() as cur:
                            cur.execute("""
                                SELECT r.id, r.reason, r.created_at, u1.name, u2.name
                                FROM wqmss_reports r
                                LEFT JOIN wqmss_users u1 ON u1.id=r.reporter_id
                                LEFT JOIN wqmss_users u2 ON u2.id=r.target_id
                                ORDER BY r.id DESC LIMIT 100
                            """)
                            reports = [{
                                "id": r[0], "reason": r[1], "createdAt": r[2].isoformat(),
                                "reporterName": r[3] or "Usuario", "targetName": r[4] or "Usuario",
                            } for r in cur.fetchall()]
                else:
                    umap = {u["id"]: u["name"] for u in DATA["users"]}
                    reports = [{
                        "id": r["id"], "reason": r["reason"], "createdAt": r["createdAt"],
                        "reporterName": umap.get(r["reporterId"], "Usuario"),
                        "targetName": umap.get(r["targetId"], "Usuario"),
                    } for r in sorted(DATA["reports"], key=lambda x: x["id"], reverse=True)]
                self.send_json(200, {"reports": reports})
            return
        self.send_error(404)

    def do_POST(self):
        url = urlparse(self.path)
        try:
            body = self.read_json()

            # ---- Public Auth Routes ----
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
                    recovery_code = secrets.token_urlsafe(12)
                    if DATABASE_URL and psycopg is not None:
                        if db_find_user_by_name(name):
                            self.send_json(409, {"error": "Ese nombre ya está registrado."})
                            return
                        if db_find_user_by_email(email):
                            self.send_json(409, {"error": "Ese correo ya está registrado."})
                            return
                        user = db_create_user(name, hash_password(password), email, hash_password(recovery_code))
                        if not user:
                            self.send_json(409, {"error": "No se pudo crear la cuenta."})
                            return
                        db_set_presence(user["id"], True)
                        self.send_json(200, {**user, "bio": "", "avatarUrl": None, "recoveryCode": recovery_code})
                        return
                    if any(u["name"].casefold() == name.casefold() for u in DATA["users"]):
                        self.send_json(409, {"error": "Ese nombre ya está registrado."})
                        return
                    if any(u.get("email", "").lower() == email for u in DATA["users"]):
                        self.send_json(409, {"error": "Ese correo ya está registrado."})
                        return
                    user = {
                        "id": DATA["nextUser"], "name": name, "email": email,
                        "passwordHash": hash_password(password),
                        "recoveryHash": hash_password(recovery_code),
                        "bio": "", "mood": "", "avatarUrl": None,
                        "createdAt": now_utc().isoformat(),
                    }
                    DATA["nextUser"] += 1
                    DATA["users"].append(user)
                    save_data(DATA)
                    self.send_json(200, {"id": user["id"], "name": name, "email": email, "recoveryCode": recovery_code})
                return

            if url.path == "/api/login":
                identifier = str(body.get("identifier", body.get("name", ""))).strip()
                password = str(body.get("password", ""))
                if not identifier or not password:
                    self.send_json(400, {"error": "Completa el usuario/correo y la contraseña."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        user = db_find_user_by_email(identifier) if "@" in identifier else db_find_user_by_name(identifier)
                        if not user or not verify_password(password, user["passwordHash"]):
                            self.send_json(401, {"error": "Usuario/correo o contraseña incorrectos."})
                            return
                        if user.get("isBanned"):
                            self.send_json(403, {"error": "Tu cuenta ha sido suspendida por el administrador."})
                            return
                        db_set_presence(user["id"], True)
                        token = create_session(user["id"])
                        out = {k: v for k, v in user.items() if k not in ("passwordHash", "recoveryHash")}
                        out["token"] = token
                        self.send_json(200, out)
                    else:
                        user = next((u for u in DATA["users"] if u["name"].casefold() == identifier.casefold() or u.get("email", "").casefold() == identifier.lower()), None)
                        if not user or not verify_password(password, user.get("passwordHash", "")):
                            self.send_json(401, {"error": "Usuario/correo o contraseña incorrectos."})
                            return
                        if user.get("isBanned"):
                            self.send_json(403, {"error": "Tu cuenta ha sido suspendida por el administrador."})
                            return
                        token = create_session(user["id"])
                        out = json_public_user(user, include_private=True)
                        out["token"] = token
                        self.send_json(200, out)
                return

            if url.path == "/api/logout":
                revoke_session(self.get_bearer_token(body))
                self.send_json(200, {"ok": True})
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
                    if DATABASE_URL and psycopg is not None:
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
                        DATA["sessions"] = {k: v for k, v in DATA["sessions"].items() if v.get("userId") != user["id"]}
                        save_data(DATA)
                        self.send_json(200, {"ok": True, "name": user["name"]})
                return

            if url.path == "/api/admin":
                if not self.require_admin(body):
                    return
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/admin/claim":
                key = self.headers.get("X-Admin-Key", "") or str(body.get("key", ""))
                if not key or not secrets.compare_digest(str(key), str(ADMIN_KEY)):
                    self.send_json(401, {"error": "Clave maestra incorrecta."})
                    return
                auth_uid = self.require_user(body)
                if not auth_uid:
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("UPDATE wqmss_users SET is_admin=TRUE, is_verified=TRUE WHERE id=%s", (auth_uid,))
                    else:
                        u = next((x for x in DATA["users"] if x["id"] == auth_uid), None)
                        if u:
                            u["isAdmin"] = True
                            u["isVerified"] = True
                            save_data(DATA)
                self.send_json(200, {"ok": True, "isAdmin": True, "isVerified": True})
                return

            if url.path == "/api/admin/user-action":
                if not self.require_admin(body):
                    return
                target_id = int(body["targetId"])
                action = str(body.get("action", ""))
                amount = int(body.get("amount", 0) or 0)
                with lock:
                    if action == "delete":
                        delete_user_cascade(target_id)
                        self.send_json(200, {"ok": True})
                        return
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                if action == "verify":
                                    cur.execute("UPDATE wqmss_users SET is_verified=TRUE WHERE id=%s", (target_id,))
                                elif action == "unverify":
                                    cur.execute("UPDATE wqmss_users SET is_verified=FALSE WHERE id=%s", (target_id,))
                                elif action == "make_admin":
                                    cur.execute("UPDATE wqmss_users SET is_admin=TRUE WHERE id=%s", (target_id,))
                                elif action == "remove_admin":
                                    cur.execute("UPDATE wqmss_users SET is_admin=FALSE WHERE id=%s", (target_id,))
                                elif action == "ban":
                                    cur.execute("UPDATE wqmss_users SET is_banned=TRUE, is_online=FALSE WHERE id=%s", (target_id,))
                                    cur.execute("DELETE FROM wqmss_sessions WHERE user_id=%s", (target_id,))
                                elif action == "unban":
                                    cur.execute("UPDATE wqmss_users SET is_banned=FALSE WHERE id=%s", (target_id,))
                                elif action == "add_coins":
                                    cur.execute("UPDATE wqmss_users SET coins=GREATEST(0, coins+%s) WHERE id=%s", (amount, target_id))
                                else:
                                    self.send_json(400, {"error": "Acción no válida."})
                                    return
                    else:
                        u = next((x for x in DATA["users"] if x["id"] == target_id), None)
                        if not u:
                            self.send_json(404, {"error": "Usuario no encontrado."})
                            return
                        if action == "verify": u["isVerified"] = True
                        elif action == "unverify": u["isVerified"] = False
                        elif action == "make_admin": u["isAdmin"] = True
                        elif action == "remove_admin": u["isAdmin"] = False
                        elif action == "ban":
                            u["isBanned"] = True; u["isOnline"] = False
                            DATA["sessions"] = {k: v for k, v in DATA["sessions"].items() if v.get("userId") != target_id}
                        elif action == "unban": u["isBanned"] = False
                        elif action == "add_coins": u["coins"] = max(0, int(u.get("coins", 0)) + amount)
                        else:
                            self.send_json(400, {"error": "Acción no válida."})
                            return
                        save_data(DATA)
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/admin/reset-users":
                if not self.require_admin(body):
                    return
                if str(body.get("confirm", "")).strip().upper() != "BORRAR":
                    self.send_json(400, {"error": "Escribe BORRAR para confirmar."})
                    return
                keep_uid = lookup_session_user_id(self.get_bearer_token(body))
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                if keep_uid:
                                    cur.execute("SELECT id FROM wqmss_users WHERE id<>%s AND is_admin=FALSE", (keep_uid,))
                                else:
                                    cur.execute("SELECT id FROM wqmss_users WHERE is_admin=FALSE")
                                ids = [r[0] for r in cur.fetchall()]
                        for uid in ids:
                            delete_user_cascade(uid)
                        self.send_json(200, {"ok": True, "deleted": len(ids)})
                        return
                    ids = [u["id"] for u in DATA["users"] if u["id"] != keep_uid and not u.get("isAdmin")]
                    for uid in ids:
                        delete_user_cascade(uid)
                    self.send_json(200, {"ok": True, "deleted": len(ids)})
                return

            if url.path == "/api/admin/report/delete":
                if not self.require_admin(body):
                    return
                rid = int(body["reportId"])
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("DELETE FROM wqmss_reports WHERE id=%s", (rid,))
                    else:
                        DATA["reports"] = [r for r in DATA["reports"] if r["id"] != rid]
                        save_data(DATA)
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/admin/feed/delete":
                if not self.require_admin(body):
                    return
                iid = int(body["itemId"])
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("DELETE FROM wqmss_feed_items WHERE id=%s", (iid,))
                    else:
                        DATA["feedItems"] = [x for x in DATA["feedItems"] if x["id"] != iid]
                        DATA["feedLikes"] = [lk for lk in DATA["feedLikes"] if lk["itemId"] != iid]
                        DATA["feedComments"] = [c for c in DATA["feedComments"] if c["itemId"] != iid]
                        save_data(DATA)
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/admin/story/delete":
                if not self.require_admin(body):
                    return
                sid = int(body["storyId"])
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("DELETE FROM wqmss_stories WHERE id=%s", (sid,))
                    else:
                        DATA["stories"] = [s for s in DATA["stories"] if s["id"] != sid]
                        save_data(DATA)
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/admin/settings":
                if not self.require_admin(body):
                    return
                with lock:
                    for k in SITE_CONFIG_KEYS:
                        if k in body:
                            val = str(body.get(k, "") or "").strip()[:500]
                            if k in ("supportUrl", "sponsorUrl") and val and not re.match(r"^https?://", val, re.I):
                                self.send_json(400, {"error": f"El enlace de {k} debe empezar con https:// o http://"})
                                return
                            _save_setting(f"site_{k}", val)
                    self.send_json(200, get_site_config())
                return

            # ---- Authenticated Routes ----
            auth_uid = self.require_user(body)
            if not auth_uid:
                return

            if url.path in ("/api/presence", "/api/presence/offline"):
                online = url.path == "/api/presence" and bool(body.get("online", True))
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        p = db_set_presence(auth_uid, online)
                        self.send_json(200, p or {"isOnline": False, "lastSeenAt": None})
                    else:
                        user = next((u for u in DATA["users"] if u["id"] == auth_uid), None)
                        if not user:
                            self.send_json(404, {"error": "Usuario no encontrado"})
                            return
                        user["isOnline"] = online
                        user["lastSeenAt"] = now_utc().isoformat()
                        save_data(DATA)
                        self.send_json(200, {"isOnline": online, "lastSeenAt": user["lastSeenAt"]})
                return

            if url.path == "/api/typing":
                chat_id = int(body["chatId"])
                if body.get("typing", True):
                    TYPING_STATE[(chat_id, auth_uid)] = time.time()
                else:
                    TYPING_STATE.pop((chat_id, auth_uid), None)
                self.send_json(200, {"ok": True})
                return

            if url.path in ("/api/groups", "/api/groups/create"):
                name = str(body.get("name", "")).strip()
                member_ids = [int(x) for x in body.get("memberIds", [])]
                avatar_url = str(body.get("avatarUrl", "")).strip()
                if len(name) < 2:
                    self.send_json(400, {"error": "Escribe un nombre para el grupo."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        chat_id = db_create_group(auth_uid, name, avatar_url or None, member_ids)
                        self.send_json(200, {"id": chat_id, "name": name})
                        return
                    chat_id = DATA["nextChat"]
                    DATA["nextChat"] += 1
                    members = list(dict.fromkeys([auth_uid] + member_ids))
                    DATA["chats"].append({
                        "id": chat_id, "kind": "group", "ownerId": auth_uid,
                        "members": members, "name": name[:60], "avatarUrl": avatar_url or None,
                    })
                    save_data(DATA)
                    self.send_json(200, {"id": chat_id, "name": name[:60]})
                return

            if url.path == "/api/groups/member":
                chat_id = int(body["chatId"])
                member_id = int(body["memberId"])
                action = "remove" if body.get("action") == "remove" else "add"
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        ok = db_group_manage_member(chat_id, auth_uid, member_id, action)
                        if not ok:
                            self.send_json(403, {"error": "Solo el creador o admin puede gestionar miembros."})
                            return
                        self.send_json(200, {"ok": True})
                        return
                    chat = next((c for c in DATA["chats"] if c["id"] == chat_id and c.get("kind") == "group"), None)
                    if not chat or auth_uid != chat.get("ownerId"):
                        self.send_json(403, {"error": "Solo el creador puede gestionar miembros."})
                        return
                    if action == "remove":
                        if member_id == auth_uid:
                            self.send_json(400, {"error": "No puedes eliminarte como creador."})
                            return
                        chat["members"] = [x for x in chat["members"] if x != member_id]
                    elif member_id not in chat["members"]:
                        chat["members"].append(member_id)
                    save_data(DATA)
                    self.send_json(200, {"ok": True})
                return

            if url.path == "/api/groups/update":
                chat_id = int(body["chatId"])
                name = str(body.get("name", "")).strip()[:60]
                if len(name) < 2:
                    self.send_json(400, {"error": "El nombre debe tener al menos 2 letras."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT role FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, auth_uid))
                                role = cur.fetchone()
                                if not role or role[0] not in ("owner", "admin"):
                                    self.send_json(403, {"error": "Sin permisos"})
                                    return
                                cur.execute("UPDATE wqmss_chats SET name=%s WHERE id=%s", (name, chat_id))
                        self.send_json(200, {"ok": True, "name": name})
                        return
                    chat = next((c for c in DATA["chats"] if c["id"] == chat_id and c.get("kind") == "group"), None)
                    if not chat or auth_uid != chat.get("ownerId"):
                        self.send_json(403, {"error": "Sin permisos"})
                        return
                    chat["name"] = name
                    save_data(DATA)
                    self.send_json(200, {"ok": True, "name": name})
                return

            if url.path == "/api/block":
                blocked_id = int(body["blockedId"])
                action = "unblock" if body.get("action") == "unblock" else "block"
                if blocked_id == auth_uid:
                    self.send_json(400, {"error": "No puedes bloquearte a ti mismo."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                if action == "unblock":
                                    cur.execute("DELETE FROM wqmss_user_blocks WHERE blocker_id=%s AND blocked_id=%s", (auth_uid, blocked_id))
                                else:
                                    cur.execute("INSERT INTO wqmss_user_blocks(blocker_id,blocked_id) VALUES (%s,%s) ON CONFLICT DO NOTHING", (auth_uid, blocked_id))
                    else:
                        DATA["blocks"] = [b for b in DATA["blocks"] if not (b["blockerId"] == auth_uid and b["blockedId"] == blocked_id)]
                        if action == "block":
                            DATA["blocks"].append({"blockerId": auth_uid, "blockedId": blocked_id, "createdAt": now_utc().isoformat()})
                        save_data(DATA)
                    self.send_json(200, {"ok": True, "blocked": action == "block"})
                return

            if url.path == "/api/report":
                target_id = int(body["targetId"])
                reason = str(body.get("reason", "")).strip()[:500]
                if not reason:
                    self.send_json(400, {"error": "Escribe el motivo."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("INSERT INTO wqmss_reports(reporter_id,target_id,reason) VALUES (%s,%s,%s)", (auth_uid, target_id, reason))
                    else:
                        DATA["reports"].append({
                            "id": DATA["nextReport"], "reporterId": auth_uid,
                            "targetId": target_id, "reason": reason, "createdAt": now_utc().isoformat(),
                        })
                        DATA["nextReport"] += 1
                        save_data(DATA)
                    self.send_json(200, {"ok": True})
                return

            if url.path == "/api/stories":
                text = str(body.get("text", "")).strip()[:160]
                image_url = str(body.get("imageUrl", "")).strip()
                if image_url and (not image_url.startswith("data:image/") or len(image_url) > 3500000):
                    self.send_json(400, {"error": "Imagen de estado no válida o muy grande."})
                    return
                if not text and not image_url:
                    self.send_json(400, {"error": "Escribe algo o sube una foto para tu estado."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("INSERT INTO wqmss_stories(user_id, text, image_url) VALUES (%s,%s,%s) RETURNING id, created_at", (auth_uid, text, image_url or None))
                                r = cur.fetchone()
                        self.send_json(200, {"id": r[0], "text": text, "imageUrl": image_url or None, "createdAt": r[1].isoformat()})
                    else:
                        story = {"id": DATA["nextStory"], "userId": auth_uid, "text": text, "imageUrl": image_url or None, "createdAt": now_utc().isoformat()}
                        DATA["nextStory"] += 1
                        DATA["stories"].append(story)
                        save_data(DATA)
                        self.send_json(200, story)
                return

            if url.path == "/api/feed/upload":
                media_url = str(body.get("mediaUrl", "")).strip()
                caption = str(body.get("caption", "")).strip()[:200]
                if not (media_url.startswith("data:video/") or media_url.startswith("data:image/")):
                    self.send_json(400, {"error": "Solo se permiten videos (MP4/WebM) o imágenes."})
                    return
                if len(media_url) > 6500000:
                    self.send_json(413, {"error": "El archivo supera el límite permitido (~4.5 MB)."})
                    return
                unique_url = f"upload://wqmss/{auth_uid}/{secrets.token_hex(8)}"
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    """INSERT INTO wqmss_feed_items(user_id, type, tt_user, video_id, url, media_url, caption)
                                       VALUES (%s,'upload','','',%s,%s,%s) RETURNING id, created_at""",
                                    (auth_uid, unique_url, media_url, caption),
                                )
                                r = cur.fetchone()
                        self.send_json(200, {"id": r[0], "type": "upload", "caption": caption, "createdAt": r[1].isoformat()})
                    else:
                        item = {
                            "id": DATA["nextFeedItem"], "userId": auth_uid, "type": "upload",
                            "user": "", "videoId": "", "url": unique_url, "mediaUrl": media_url,
                            "caption": caption, "createdAt": now_utc().isoformat(),
                        }
                        DATA["nextFeedItem"] += 1
                        DATA["feedItems"].append(item)
                        save_data(DATA)
                        self.send_json(200, item)
                return

            if url.path == "/api/push/subscribe":
                sub = body.get("subscription") or {}
                endpoint = str(sub.get("endpoint", "")).strip()
                keys = sub.get("keys") or {}
                p256dh = str(keys.get("p256dh", "")).strip()
                auth = str(keys.get("auth", "")).strip()
                if not endpoint or not p256dh or not auth:
                    self.send_json(400, {"error": "Suscripción push inválida."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    """INSERT INTO wqmss_push_subs(user_id, endpoint, p256dh, auth)
                                       VALUES (%s,%s,%s,%s)
                                       ON CONFLICT (endpoint) DO UPDATE SET user_id=EXCLUDED.user_id, p256dh=EXCLUDED.p256dh, auth=EXCLUDED.auth""",
                                    (auth_uid, endpoint, p256dh, auth),
                                )
                    else:
                        DATA["pushSubs"] = [s for s in DATA.get("pushSubs", []) if s.get("endpoint") != endpoint]
                        DATA["pushSubs"].append({"userId": auth_uid, "endpoint": endpoint, "p256dh": p256dh, "auth": auth})
                        save_data(DATA)
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/push/unsubscribe":
                endpoint = str(body.get("endpoint", "")).strip()
                if endpoint:
                    with lock:
                        remove_push_endpoint(endpoint)
                self.send_json(200, {"ok": True})
                return

            if url.path == "/api/coins/checkin":
                today = now_utc().date().isoformat()
                yesterday = (now_utc().date() - timedelta(days=1)).isoformat()
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT coins, streak, last_checkin_date FROM wqmss_users WHERE id=%s", (auth_uid,))
                                r = cur.fetchone()
                                if (r[2] or "") == today:
                                    self.send_json(400, {"error": "Ya reclamaste tu recompensa de hoy."})
                                    return
                                new_streak = (int(r[1] or 0) + 1) if (r[2] or "") == yesterday else 1
                                reward = min(50, 10 + (new_streak - 1) * 5)
                                new_coins = int(r[0] or 0) + reward
                                cur.execute("UPDATE wqmss_users SET coins=%s, streak=%s, last_checkin_date=%s WHERE id=%s", (new_coins, new_streak, today, auth_uid))
                        self.send_json(200, {"reward": reward, "coins": new_coins, "streak": new_streak, "lastCheckinDate": today})
                        return
                    u = next((x for x in DATA["users"] if x["id"] == auth_uid), None)
                    if not u:
                        self.send_json(404, {"error": "Usuario no encontrado"})
                        return
                    if u.get("lastCheckinDate", "") == today:
                        self.send_json(400, {"error": "Ya reclamaste tu recompensa de hoy."})
                        return
                    new_streak = (int(u.get("streak", 0)) + 1) if u.get("lastCheckinDate", "") == yesterday else 1
                    reward = min(50, 10 + (new_streak - 1) * 5)
                    u["coins"] = int(u.get("coins", 25)) + reward
                    u["streak"] = new_streak
                    u["lastCheckinDate"] = today
                    save_data(DATA)
                    self.send_json(200, {"reward": reward, "coins": u["coins"], "streak": new_streak, "lastCheckinDate": today})
                return

            if url.path == "/api/coins/spin":
                today = now_utc().date().isoformat()
                prizes = [5, 10, 10, 15, 15, 25, 40, 75]
                prize = secrets.choice(prizes)
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT coins, last_spin_date FROM wqmss_users WHERE id=%s", (auth_uid,))
                                r = cur.fetchone()
                                if (r[1] or "") == today:
                                    self.send_json(400, {"error": "Ya usaste tu giro gratis de hoy. Vuelve mañana."})
                                    return
                                new_coins = int(r[0] or 0) + prize
                                cur.execute("UPDATE wqmss_users SET coins=%s, last_spin_date=%s WHERE id=%s", (new_coins, today, auth_uid))
                        self.send_json(200, {"prize": prize, "coins": new_coins, "lastSpinDate": today})
                        return
                    u = next((x for x in DATA["users"] if x["id"] == auth_uid), None)
                    if not u:
                        self.send_json(404, {"error": "Usuario no encontrado"})
                        return
                    if u.get("lastSpinDate", "") == today:
                        self.send_json(400, {"error": "Ya usaste tu giro gratis de hoy. Vuelve mañana."})
                        return
                    u["coins"] = int(u.get("coins", 25)) + prize
                    u["lastSpinDate"] = today
                    save_data(DATA)
                    self.send_json(200, {"prize": prize, "coins": u["coins"], "lastSpinDate": today})
                return

            if url.path == "/api/shop/buy":
                item_id = str(body.get("itemId", ""))
                item = next((x for x in SHOP_ITEMS if x["id"] == item_id), None)
                if not item:
                    self.send_json(404, {"error": "Artículo no encontrado."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT coins, owned_items FROM wqmss_users WHERE id=%s", (auth_uid,))
                                r = cur.fetchone()
                                coins = int(r[0] or 0)
                                owned = parse_owned(r[1])
                                if item_id in owned:
                                    self.send_json(400, {"error": "Ya tienes este artículo."})
                                    return
                                if coins < item["price"]:
                                    self.send_json(400, {"error": f"Te faltan {item['price'] - coins} monedas."})
                                    return
                                coins -= item["price"]
                                owned.append(item_id)
                                col = {"badge": "badge", "frame": "avatar_frame", "banner": "banner"}[item["slot"]]
                                cur.execute(f"UPDATE wqmss_users SET coins=%s, owned_items=%s, {col}=%s WHERE id=%s", (coins, json.dumps(owned), item["value"], auth_uid))
                        self.send_json(200, {"ok": True, "coins": coins, "ownedItems": owned, "equipped": item})
                        return
                    u = next((x for x in DATA["users"] if x["id"] == auth_uid), None)
                    owned = parse_owned(u.get("ownedItems", []))
                    coins = int(u.get("coins", 25))
                    if item_id in owned:
                        self.send_json(400, {"error": "Ya tienes este artículo."})
                        return
                    if coins < item["price"]:
                        self.send_json(400, {"error": f"Te faltan {item['price'] - coins} monedas."})
                        return
                    u["coins"] = coins - item["price"]
                    owned.append(item_id)
                    u["ownedItems"] = owned
                    key = {"badge": "badge", "frame": "avatarFrame", "banner": "banner"}[item["slot"]]
                    u[key] = item["value"]
                    save_data(DATA)
                    self.send_json(200, {"ok": True, "coins": u["coins"], "ownedItems": owned, "equipped": item})
                return

            if url.path == "/api/shop/equip":
                item_id = str(body.get("itemId", ""))
                unequip_slot = str(body.get("unequipSlot", ""))
                if unequip_slot in ("badge", "frame"):
                    with lock:
                        col = "badge" if unequip_slot == "badge" else "avatar_frame"
                        if DATABASE_URL and psycopg is not None:
                            with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                                with conn.cursor() as cur:
                                    cur.execute(f"UPDATE wqmss_users SET {col}='' WHERE id=%s", (auth_uid,))
                        else:
                            u = next((x for x in DATA["users"] if x["id"] == auth_uid), None)
                            if u:
                                u["badge" if unequip_slot == "badge" else "avatarFrame"] = ""
                                save_data(DATA)
                    self.send_json(200, {"ok": True})
                    return
                item = next((x for x in SHOP_ITEMS if x["id"] == item_id), None)
                if not item:
                    self.send_json(404, {"error": "Artículo no encontrado."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT owned_items FROM wqmss_users WHERE id=%s", (auth_uid,))
                                owned = parse_owned(cur.fetchone()[0])
                                if item_id not in owned:
                                    self.send_json(403, {"error": "Primero debes comprar este artículo."})
                                    return
                                col = {"badge": "badge", "frame": "avatar_frame", "banner": "banner"}[item["slot"]]
                                cur.execute(f"UPDATE wqmss_users SET {col}=%s WHERE id=%s", (item["value"], auth_uid))
                    else:
                        u = next((x for x in DATA["users"] if x["id"] == auth_uid), None)
                        if item_id not in parse_owned(u.get("ownedItems", [])):
                            self.send_json(403, {"error": "Primero debes comprar este artículo."})
                            return
                        u[{"badge": "badge", "frame": "avatarFrame", "banner": "banner"}[item["slot"]]] = item["value"]
                        save_data(DATA)
                    self.send_json(200, {"ok": True, "equipped": item})
                return

            if url.path == "/api/account/delete":
                password = str(body.get("password", ""))
                if not password:
                    self.send_json(400, {"error": "Escribe tu contraseña para confirmar."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT password_hash FROM wqmss_users WHERE id=%s", (auth_uid,))
                                row = cur.fetchone()
                                if not row or not verify_password(password, row[0]):
                                    self.send_json(401, {"error": "Contraseña incorrecta."})
                                    return
                        delete_user_cascade(auth_uid)
                        self.send_json(200, {"ok": True})
                    else:
                        user = next((u for u in DATA["users"] if u["id"] == auth_uid), None)
                        if not user or not verify_password(password, user.get("passwordHash", "")):
                            self.send_json(401, {"error": "Contraseña incorrecta."})
                            return
                        delete_user_cascade(auth_uid)
                        self.send_json(200, {"ok": True})
                return

            if url.path == "/api/feed":
                raw_url = str(body.get("url", "")).strip()
                caption = str(body.get("caption", "")).strip()[:200]
                try:
                    info = resolve_tiktok_url(raw_url)
                except ValueError as err:
                    self.send_json(400, {"error": str(err)})
                    return
                except Exception:
                    self.send_json(502, {"error": "No se pudo resolver el enlace corto de TikTok."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    """INSERT INTO wqmss_feed_items(user_id, type, tt_user, video_id, url, caption)
                                       VALUES (%s,%s,%s,%s,%s,%s)
                                       ON CONFLICT (url) DO UPDATE SET caption=EXCLUDED.caption
                                       RETURNING id""",
                                    (auth_uid, info["type"], info["user"], info["id"], info["url"], caption),
                                )
                                item_id = cur.fetchone()[0]
                        self.send_json(200, {"id": item_id, **info, "caption": caption})
                    else:
                        existing = next((x for x in DATA["feedItems"] if x["url"] == info["url"]), None)
                        if existing:
                            existing["caption"] = caption or existing.get("caption", "")
                            save_data(DATA)
                            self.send_json(200, existing)
                            return
                        item = {
                            "id": DATA["nextFeedItem"], "userId": auth_uid,
                            "type": info["type"], "user": info["user"],
                            "videoId": info["id"], "url": info["url"],
                            "caption": caption, "createdAt": now_utc().isoformat(),
                        }
                        DATA["nextFeedItem"] += 1
                        DATA["feedItems"].append(item)
                        save_data(DATA)
                        self.send_json(200, item)
                return

            if url.path == "/api/feed/delete":
                item_id = int(body["itemId"])
                admin_ok = is_user_admin(auth_uid)
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                if admin_ok:
                                    cur.execute("DELETE FROM wqmss_feed_items WHERE id=%s RETURNING id", (item_id,))
                                else:
                                    cur.execute("DELETE FROM wqmss_feed_items WHERE id=%s AND user_id=%s RETURNING id", (item_id, auth_uid))
                                if not cur.fetchone():
                                    self.send_json(403, {"error": "Solo puedes borrar tus propios videos."})
                                    return
                    else:
                        before = len(DATA["feedItems"])
                        DATA["feedItems"] = [x for x in DATA["feedItems"] if not (x["id"] == item_id and (admin_ok or x["userId"] == auth_uid))]
                        if len(DATA["feedItems"]) == before:
                            self.send_json(403, {"error": "Solo puedes borrar tus propios videos."})
                            return
                        DATA["feedLikes"] = [lk for lk in DATA["feedLikes"] if lk["itemId"] != item_id]
                        DATA["feedComments"] = [c for c in DATA["feedComments"] if c["itemId"] != item_id]
                        save_data(DATA)
                    self.send_json(200, {"ok": True})
                return

            if url.path == "/api/feed/like":
                item_id = int(body["itemId"])
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT 1 FROM wqmss_feed_likes WHERE item_id=%s AND user_id=%s", (item_id, auth_uid))
                                if cur.fetchone():
                                    cur.execute("DELETE FROM wqmss_feed_likes WHERE item_id=%s AND user_id=%s", (item_id, auth_uid))
                                    liked = False
                                else:
                                    cur.execute("INSERT INTO wqmss_feed_likes(item_id, user_id) VALUES (%s,%s)", (item_id, auth_uid))
                                    liked = True
                        self.send_json(200, {"liked": liked})
                    else:
                        exists = any(lk["itemId"] == item_id and lk["userId"] == auth_uid for lk in DATA["feedLikes"])
                        if exists:
                            DATA["feedLikes"] = [lk for lk in DATA["feedLikes"] if not (lk["itemId"] == item_id and lk["userId"] == auth_uid)]
                            liked = False
                        else:
                            DATA["feedLikes"].append({"itemId": item_id, "userId": auth_uid})
                            liked = True
                        save_data(DATA)
                        self.send_json(200, {"liked": liked})
                return

            if url.path == "/api/feed/comment":
                item_id = int(body["itemId"])
                text = str(body.get("text", "")).strip()[:300]
                if not text:
                    self.send_json(400, {"error": "Escribe un comentario."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    "INSERT INTO wqmss_feed_comments(item_id, user_id, text) VALUES (%s,%s,%s) RETURNING id, created_at",
                                    (item_id, auth_uid, text),
                                )
                                r = cur.fetchone()
                        self.send_json(200, {"id": r[0], "text": text, "createdAt": r[1].isoformat()})
                    else:
                        c = {
                            "id": DATA["nextFeedComment"], "itemId": item_id,
                            "userId": auth_uid, "text": text, "createdAt": now_utc().isoformat(),
                        }
                        DATA["nextFeedComment"] += 1
                        DATA["feedComments"].append(c)
                        save_data(DATA)
                        self.send_json(200, c)
                return

            if url.path == "/api/profile":
                name = str(body.get("name", "")).strip()
                bio = str(body.get("bio", "")).strip()
                mood = str(body.get("mood", "")).strip()
                banner = str(body.get("banner", "")).strip()[:160]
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
                    if DATABASE_URL and psycopg is not None:
                        profile = db_update_profile(auth_uid, name, bio, avatar_url or None, mood, banner)
                        if not profile:
                            self.send_json(409, {"error": "Ese nombre ya está en uso"})
                            return
                        self.send_json(200, profile)
                    else:
                        user = next((u for u in DATA["users"] if u["id"] == auth_uid), None)
                        if not user:
                            self.send_json(404, {"error": "Perfil no encontrado"})
                            return
                        if any(u["id"] != auth_uid and u["name"].casefold() == name.casefold() for u in DATA["users"]):
                            self.send_json(409, {"error": "Ese nombre ya está en uso"})
                            return
                        user.update({"name": name, "bio": bio[:160], "mood": mood[:30], "banner": banner, "avatarUrl": avatar_url or None})
                        save_data(DATA)
                        self.send_json(200, json_public_user(user))
                return

            if url.path == "/api/chats":
                other_id = int(body["otherId"])
                if other_id == auth_uid:
                    self.send_json(400, {"error": "No puedes abrir un chat contigo mismo."})
                    return
                with lock:
                    if is_blocked_between(auth_uid, other_id):
                        self.send_json(403, {"error": "No puedes iniciar un chat con este usuario debido a un bloqueo."})
                        return
                    if DATABASE_URL and psycopg is not None:
                        self.send_json(200, {"id": db_get_or_create_chat(auth_uid, other_id)})
                        return
                    chat = next((c for c in DATA["chats"] if c.get("kind", "direct") == "direct" and set(c["members"]) == {auth_uid, other_id}), None)
                    if not chat:
                        chat = {"id": DATA["nextChat"], "kind": "direct", "members": [auth_uid, other_id]}
                        DATA["nextChat"] += 1
                        DATA["chats"].append(chat)
                        save_data(DATA)
                    self.send_json(200, {"id": chat["id"]})
                return

            if url.path == "/api/messages/edit":
                msg_id = int(body["messageId"])
                text = str(body.get("text", "")).strip()[:500]
                if not text:
                    self.send_json(400, {"error": "El mensaje no puede quedar vacío."})
                    return
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute(
                                    "UPDATE wqmss_messages SET text=%s, edited_at=now() WHERE id=%s AND sender_id=%s RETURNING id, edited_at",
                                    (text, msg_id, auth_uid),
                                )
                                r = cur.fetchone()
                                if not r:
                                    self.send_json(403, {"error": "No puedes editar este mensaje."})
                                    return
                        self.send_json(200, {"ok": True, "editedAt": r[1].isoformat()})
                    else:
                        msg = next((m for m in DATA["messages"] if m["id"] == msg_id and m["senderId"] == auth_uid), None)
                        if not msg:
                            self.send_json(403, {"error": "No puedes editar este mensaje."})
                            return
                        msg["text"] = text
                        msg["editedAt"] = now_utc().isoformat()
                        save_data(DATA)
                        self.send_json(200, {"ok": True, "editedAt": msg["editedAt"]})
                return

            if url.path == "/api/messages/delete":
                msg_id = int(body["messageId"])
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                            with conn.cursor() as cur:
                                cur.execute("SELECT id FROM wqmss_messages WHERE id=%s AND sender_id=%s", (msg_id, auth_uid))
                                if not cur.fetchone():
                                    self.send_json(403, {"error": "No puedes borrar este mensaje."})
                                    return
                                cur.execute("UPDATE wqmss_messages SET reply_to_id=NULL WHERE reply_to_id=%s", (msg_id,))
                                cur.execute("DELETE FROM wqmss_messages WHERE id=%s", (msg_id,))
                        self.send_json(200, {"ok": True})
                    else:
                        before = len(DATA["messages"])
                        DATA["messages"] = [m for m in DATA["messages"] if not (m["id"] == msg_id and m["senderId"] == auth_uid)]
                        if len(DATA["messages"]) == before:
                            self.send_json(403, {"error": "No puedes borrar este mensaje."})
                            return
                        for m in DATA["messages"]:
                            if m.get("replyToId") == msg_id:
                                m["replyToId"] = None
                        save_data(DATA)
                        self.send_json(200, {"ok": True})
                return

            if url.path == "/api/messages":
                chat_id = int(body["chatId"])
                text = str(body.get("text", "")).strip()
                image_url = str(body.get("imageUrl", "")).strip()
                reply_to_id = body.get("replyToId")
                reaction = str(body.get("reaction") or "").strip()[:16]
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
                    with lock:
                        if DATABASE_URL and psycopg is not None:
                            with psycopg.connect(DATABASE_URL, sslmode="require") as conn:
                                with conn.cursor() as cur:
                                    cur.execute("SELECT kind, user1_id, user2_id FROM wqmss_chats WHERE id=%s", (chat_id,))
                                    crow = cur.fetchone()
                                    if not crow:
                                        self.send_json(404, {"error": "Chat no encontrado"})
                                        return
                                    if crow[0] == "direct" and auth_uid not in (crow[1], crow[2]):
                                        self.send_json(403, {"error": "Sin acceso"})
                                        return
                                    if crow[0] == "group":
                                        cur.execute("SELECT 1 FROM wqmss_chat_members WHERE chat_id=%s AND user_id=%s", (chat_id, auth_uid))
                                        if not cur.fetchone():
                                            self.send_json(403, {"error": "Sin acceso"})
                                            return
                                    cur.execute("UPDATE wqmss_messages SET reaction=%s WHERE id=%s AND chat_id=%s RETURNING id", (reaction or "❤️", react_to_id, chat_id))
                                    if not cur.fetchone():
                                        self.send_json(404, {"error": "Mensaje no encontrado"})
                                        return
                            self.send_json(200, {"ok": True})
                            return
                        chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                        if chat and auth_uid in chat["members"]:
                            msg = next((m for m in DATA["messages"] if m["id"] == react_to_id and m["chatId"] == chat_id), None)
                            if msg:
                                msg["reaction"] = reaction or "❤️"
                                save_data(DATA)
                                self.send_json(200, {"ok": True})
                                return
                        self.send_json(404, {"error": "Mensaje no encontrado"})
                        return

                if not text and not image_url:
                    self.send_json(400, {"error": "El mensaje está vacío"})
                    return
                if image_url and not (image_url.startswith("data:image/") or image_url.startswith("data:video/") or image_url.startswith("data:audio/")):
                    self.send_json(400, {"error": "Formato de archivo no válido"})
                    return
                if len(image_url) > 3500000:
                    self.send_json(413, {"error": "El archivo supera el límite permitido"})
                    return
                TYPING_STATE.pop((chat_id, auth_uid), None)
                with lock:
                    if DATABASE_URL and psycopg is not None:
                        msg, err = db_add_message(chat_id, auth_uid, text, image_url or None, reply_to_id)
                        if err:
                            self.send_json(403, {"error": err})
                            return
                        sender_prof = db_get_profile(auth_uid)
                        dispatch_push_for_chat(chat_id, auth_uid, (sender_prof or {}).get("name", "WQMSS"), text)
                        self.send_json(200, msg)
                        return
                    chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                    if not chat or auth_uid not in chat["members"]:
                        self.send_json(403, {"error": "Sin acceso a esta conversación"})
                        return
                    recipient_id = None
                    if chat.get("kind", "direct") == "direct":
                        recipient_id = next((m for m in chat["members"] if m != auth_uid), None)
                        if recipient_id and is_blocked_between(auth_uid, recipient_id):
                            self.send_json(403, {"error": "No puedes enviar mensajes debido a un bloqueo."})
                            return
                    recipient = next((u for u in DATA["users"] if u["id"] == recipient_id), None) if recipient_id else None
                    delivered = now_utc().isoformat() if (recipient and presence_payload(recipient.get("isOnline"), recipient.get("lastSeenAt"))["isOnline"]) else None
                    msg = {
                        "id": DATA["nextMessage"], "chatId": chat_id, "senderId": auth_uid,
                        "text": text[:500], "imageUrl": image_url or None,
                        "replyToId": reply_to_id, "reaction": None,
                        "deliveredAt": delivered, "readAt": None, "editedAt": None,
                        "createdAt": now_utc().isoformat(),
                    }
                    DATA["nextMessage"] += 1
                    DATA["messages"].append(msg)
                    save_data(DATA)
                    sender_u = next((u for u in DATA["users"] if u["id"] == auth_uid), None)
                    dispatch_push_for_chat(chat_id, auth_uid, (sender_u or {}).get("name", "WQMSS"), text)
                    self.send_json(200, msg)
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
