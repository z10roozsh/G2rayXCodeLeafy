"""Opt-in, read-only loopback export. Port visibility is managed separately."""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import BoundedSemaphore, Lock

MAX_BYTES = 256 * 1024
TOKEN = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,48}[a-z0-9]")


def read_key(path):
    try:
        with path.open("rb") as f:
            value = f.read(66).strip().decode("ascii")
        return value if TOKEN.fullmatch(value) else None
    except (OSError, UnicodeError):
        return None


def rotate_key(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(secrets.token_hex(32).encode())
        os.replace(tmp.name, path)
    except BaseException:
        Path(tmp.name).unlink(missing_ok=True)
        raise


def load_bundle(path, name, sync_port):
    with path.open("rb") as f:
        if not 0 < os.fstat(f.fileno()).st_size <= MAX_BYTES:
            raise ValueError("invalid export size")
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("oversized export")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("schema_version") != 2 or data.get("codespace_name") != name:
        raise ValueError("wrong export")
    configs = data.get("configs")
    if not isinstance(configs, list) or not 1 <= len(configs) <= 128 or not all(
        isinstance(c, str) and c.startswith("vless://") for c in configs
    ):
        raise ValueError("invalid configs")
    # Suppress changing timestamps, quota and unrelated metadata in conditional reads.
    payload = {"schema_version": 2, "codespace_name": name, "configs": configs}
    if "ws_port" in data:
        port = data["ws_port"]
        if type(port) is not int or not 1024 <= port <= 65535 or port == sync_port:
            raise ValueError("invalid WS port")
        payload["ws_port"] = port
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    if len(body) > MAX_BYTES:
        raise ValueError("oversized response")
    return body


class ExportHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", etag=None):
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        if etag:
            self.send_header("ETag", etag)
        if status == 429:
            self.send_header("Retry-After", "60")
        if body:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path != "/v1/sync":
            return self.reply(404)
        key = read_key(self.server.key_file)
        if not key:
            return self.reply(503)
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode("latin1"), ("Bearer " + key).encode()):
            return self.reply(self.server.failed_auth_status())
        try:
            raw = load_bundle(self.server.bundle, self.server.space, self.server.server_port)
        except (OSError, ValueError, RecursionError):
            return self.reply(503)
        etag = '"' + hashlib.sha256(raw).hexdigest() + '"'
        if self.headers.get("If-None-Match") == etag:
            return self.reply(304, etag=etag)
        self.reply(200, raw, etag)

    def do_HEAD(self):
        # Prove possession without sending the pairing key to an unknown listener.
        nonce = self.headers.get("X-Sync-Challenge", "")
        key = read_key(self.server.key_file)
        if self.path != "/ready" or not key or not TOKEN.fullmatch(nonce):
            return self.reply(404)
        self.send_response(204)
        self.send_header("X-Sync-Proof", proof(key, nonce, self.server.space))
        self.end_headers()


def proof(key, nonce, name):
    return hmac.new(key.encode(), f"ready:{name}:{nonce}".encode(), hashlib.sha256).hexdigest()


class ExportServer(ThreadingHTTPServer):
    def __init__(self, port, key_file, bundle, name):
        self.key_file, self.bundle, self.space = key_file, bundle, name
        self.failed = deque(maxlen=10)
        self.failure_lock = Lock()
        self.slots = BoundedSemaphore(4)
        super().__init__(("127.0.0.1", port), ExportHandler)

    def failed_auth_status(self):
        # One budget across workers, independent of forwarding headers.
        with self.failure_lock:
            now = time.monotonic()
            while self.failed and now - self.failed[0] >= 60:
                self.failed.popleft()
            if len(self.failed) >= self.failed.maxlen:
                return 429
            self.failed.append(now)
            return 401

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Disconnects must not put URLs or request data on disk.
        pass


def healthy(args, key):
    conn = http.client.HTTPConnection("127.0.0.1", args.port, timeout=0.6)
    try:
        challenge = secrets.token_hex(32)
        conn.request("HEAD", "/ready", headers={"X-Sync-Challenge": challenge})
        result = conn.getresponse()
        return result.status == 204 and result.getheader("X-Sync-Proof") == proof(key, challenge, args.name)
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["enable", "resume", "serve", "pair", "rotate", "disable", "status", "check-export"])
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if args.action == "disable":
        args.key_file.unlink(missing_ok=True)
        print("Sync revoked. Remove any public forwarding rule separately.")
        return
    if not NAME.fullmatch(args.name) or not 1024 <= args.port <= 65535:
        parser.error("Invalid workspace name or port.")
    if args.action in ("pair", "check-export"):
        try:
            load_bundle(args.bundle, args.name, args.port)
        except (OSError, ValueError, RecursionError):
            sys.exit("Refresh the schema-2 config export first.")
        if args.action == "check-export":
            return
    if args.action == "serve":
        with ExportServer(args.port, args.key_file, args.bundle, args.name) as server:
            server.timeout = 2
            while read_key(args.key_file):
                server.handle_request()
        return
    if args.action == "rotate" or (args.action == "enable" and not args.key_file.exists()):
        rotate_key(args.key_file)
    key = read_key(args.key_file)
    if not key:
        sys.exit("Sync is not paired. Enable it first.")
    if not healthy(args, key):
        if args.action in ("status", "pair"):
            sys.exit("Sync is not ready.")
        child = subprocess.Popen([sys.executable, "-I", "-B", __file__, "serve", *sys.argv[2:]],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        deadline = time.monotonic() + 3
        while child.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
            if healthy(args, key):
                break
        else:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=2)
            sys.exit("Sync failed to bind or verify. Check the port and pairing key.")
    if args.action == "pair":
        if not sys.stdout.isatty():
            sys.exit("Pairing output requires a private interactive terminal.")
        raw = json.dumps(dict(v=1, codespace=args.name, port=args.port, token=key)).encode()
        uri = "g2ray://pair/" + base64.urlsafe_b64encode(raw).decode().rstrip("=")
        print("Private pairing code. Do not share or publish.\n" + uri, flush=True)
        try:
            subprocess.run(["qrencode", "-t", "UTF8", "-m", "2"], input=uri.encode(), check=True)
        except (OSError, subprocess.CalledProcessError):
            print("QR unavailable. Use the pairing code above.")
    else:
        print(f"Verified local sync on 127.0.0.1:{args.port}. Port visibility was not changed.")


if __name__ == "__main__":
    main()
