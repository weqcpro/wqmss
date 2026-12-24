import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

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
        if url.path == "/api/users":
            with lock:
                self.send_json(200, [{"id": u["id"], "name": u["name"]} for u in DATA["users"]])
            return
        if url.path == "/api/conversations":
            user_id = int(parse_qs(url.query).get("userId", ["0"])[0])
            with lock:
                chats = [c for c in DATA["chats"] if user_id in c["members"]]
                result = []
                for chat in chats:
                    other_id = next((member for member in chat["members"] if member != user_id), None)
                    other = next((u for u in DATA["users"] if u["id"] == other_id), None)
                    chat_messages = [m for m in DATA["messages"] if m["chatId"] == chat["id"]]
                    last = chat_messages[-1]["text"] if chat_messages else ""
                    result.append({"id": chat["id"], "otherName": other["name"] if other else "Usuario", "lastMessage": last})
                result.sort(key=lambda item: item["lastMessage"], reverse=True)
                self.send_json(200, result)
            return
        if url.path == "/api/messages":
            params = parse_qs(url.query)
            chat_id = int(params.get("chatId", ["0"])[0])
            user_id = int(params.get("userId", ["0"])[0])
            with lock:
                chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                if not chat or user_id not in chat["members"]:
                    self.send_json(403, {"error": "Sin acceso a esta conversación"})
                    return
                other_id = next((member for member in chat["members"] if member != user_id), None)
                other = next((u for u in DATA["users"] if u["id"] == other_id), None)
                messages = [m for m in DATA["messages"] if m["chatId"] == chat_id]
                self.send_json(200, {"otherName": other["name"] if other else "Usuario", "messages": messages})
            return
        if url.path == "/api/admin/users":
            key = parse_qs(url.query).get("key", [""])[0]
            if key != ADMIN_KEY:
                self.send_json(401, {"error": "Clave incorrecta"})
                return
            with lock:
                users = [{"id": u["id"], "name": u["name"], "createdAt": u["createdAt"]} for u in DATA["users"]]
                self.send_json(200, {"users": users})
            return
        self.send_error(404)

    def do_POST(self):
        url = urlparse(self.path)
        try:
            body = self.read_json()
            if url.path == "/api/register":
                name = str(body.get("name", "")).strip()
                if len(name) < 2:
                    self.send_json(400, {"error": "Escribe al menos 2 letras."})
                    return
                with lock:
                    existing = next((u for u in DATA["users"] if u["name"].casefold() == name.casefold()), None)
                    if existing:
                        user = existing
                    else:
                        user = {"id": DATA["nextUser"], "name": name, "createdAt": datetime.now(timezone.utc).isoformat()}
                        DATA["nextUser"] += 1
                        DATA["users"].append(user)
                        save_data(DATA)
                    self.send_json(200, {"id": user["id"], "name": user["name"]})
                return
            if url.path == "/api/chats":
                user_id = int(body["userId"])
                other_id = int(body["otherId"])
                with lock:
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
                if not text:
                    self.send_json(400, {"error": "El mensaje está vacío"})
                    return
                with lock:
                    chat = next((c for c in DATA["chats"] if c["id"] == chat_id), None)
                    if not chat or user_id not in chat["members"]:
                        self.send_json(403, {"error": "Sin acceso a esta conversación"})
                        return
                    message = {"id": DATA["nextMessage"], "chatId": chat_id, "senderId": user_id, "text": text[:500], "createdAt": datetime.now(timezone.utc).isoformat()}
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
