#!/usr/bin/env python3
"""Host-local IP actions. The only API transport is a Unix domain socket."""

import argparse
import ipaddress
import json
import os
import socket
import socketserver
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler
from pathlib import Path


TABLE = "catecash_actions"
MAX_BODY = 4096
MAX_TTL = 30 * 24 * 3600
MAX_RANGE_ADDRESSES = 65536
HETZNER_API = "https://api.hetzner.cloud/v1"


class HetznerError(Exception):
    def __init__(self, status):
        self.status = status
        super().__init__(f"Hetzner API returned HTTP {status}")


class HetznerUnavailable(Exception):
    pass


class HetznerCloud:
    def __init__(self, token_file, opener=urllib.request.urlopen):
        self.token_file = Path(token_file)
        self.opener = opener

    def request(self, method, path):
        try:
            token = self.token_file.read_text().strip()
        except OSError as exc:
            raise HetznerUnavailable("Hetzner API token file is unavailable") from exc
        if not token:
            raise HetznerUnavailable("Hetzner API token file is empty")
        request = urllib.request.Request(
            HETZNER_API + path,
            data=b"{}" if method == "POST" else None,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method=method,
        )
        try:
            with self.opener(request, timeout=10) as response:
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise HetznerError(exc.code) from None

    def servers(self):
        servers = []
        page = 1
        while True:
            result = self.request("GET", f"/servers?page={page}&per_page=50")
            servers.extend({
                "id": server["id"], "name": server["name"], "status": server["status"],
                "ipv4": (server.get("public_net", {}).get("ipv4") or {}).get("ip"),
            } for server in result["servers"])
            next_page = result.get("meta", {}).get("pagination", {}).get("next_page")
            if not next_page:
                return sorted(servers, key=lambda server: server["name"])
            page = next_page

    def reboot(self, payload):
        if (not isinstance(payload, dict) or set(payload) != {"server_id", "name"}
                or type(payload["server_id"]) is not int or payload["server_id"] < 1
                or not isinstance(payload["name"], str) or not payload["name"]):
            raise ValueError("body must contain a positive integer server_id and nonempty name")
        server_id = payload["server_id"]
        server = self.request("GET", f"/servers/{server_id}")["server"]
        if server["name"] != payload["name"]:
            raise ValueError("server name does not match the selected ID")
        result = self.request("POST", f"/servers/{server_id}/actions/reboot")
        action = result["action"]
        return {"server_id": server_id, "name": server["name"],
                "action_id": action["id"], "status": action["status"]}


def parse_target(value):
    if not isinstance(value, str):
        raise ValueError("ip must be a string")
    try:
        if "-" in value:
            start_text, end_text = value.split("-", 1)
            start, end = ipaddress.ip_address(start_text), ipaddress.ip_address(end_text)
            if start.version != end.version or start > end:
                raise ValueError("range endpoints must be ordered and use the same IP version")
            if int(end) - int(start) + 1 > MAX_RANGE_ADDRESSES:
                raise ValueError("range exceeds 65536 addresses")
            networks = list(ipaddress.summarize_address_range(start, end))
            canonical = f"{start}-{end}"
        elif "/" in value:
            network = ipaddress.ip_network(value, strict=False)
            if network.num_addresses > MAX_RANGE_ADDRESSES:
                raise ValueError("range exceeds 65536 addresses")
            networks = [network]
            canonical = str(network)
        else:
            address = ipaddress.ip_address(value)
            networks = [ipaddress.ip_network(f"{address}/{address.max_prefixlen}")]
            canonical = str(address)
    except ipaddress.AddressValueError as exc:
        raise ValueError("invalid IP address or range") from exc
    except ipaddress.NetmaskValueError as exc:
        raise ValueError("invalid CIDR prefix") from exc
    if any(not network.is_global for network in networks):
        raise ValueError("only public unicast IP addresses may be blocked")
    return canonical, networks


def merged_networks(targets):
    v4, v6 = [], []
    for target in targets:
        _, networks = parse_target(target)
        for network in networks:
            (v4 if network.version == 4 else v6).append(network)
    return list(ipaddress.collapse_addresses(v4)) + list(ipaddress.collapse_addresses(v6))


class NftBackend:
    def __init__(self, runner=subprocess.run):
        self.runner = runner

    def call(self, *args):
        self.runner(["nft", *args], check=True, capture_output=True, text=True)

    def batch(self, lines):
        self.runner(["nft", "-f", "-"], input="\n".join(lines) + "\n",
                    check=True, capture_output=True, text=True)

    def initialize(self):
        result = self.runner(
            ["nft", "list", "table", "inet", TABLE],
            check=False, capture_output=True, text=True,
        )
        if result.returncode != 0:
            # One nft transaction avoids a half-created table on startup.
            self.batch([
                f"add table inet {TABLE}",
                f"add set inet {TABLE} blocked_v4 {{ type ipv4_addr; flags interval; }}",
                f"add set inet {TABLE} blocked_v6 {{ type ipv6_addr; flags interval; }}",
                # Before DNAT, this also covers traffic forwarded to a container.
                f"add chain inet {TABLE} prerouting {{ type filter hook prerouting priority -300; policy accept; }}",
                f"add rule inet {TABLE} prerouting ip saddr @blocked_v4 drop",
                f"add rule inet {TABLE} prerouting ip6 saddr @blocked_v6 drop",
            ])
        else:
            # Refuse to take over an existing table with unexpected contents.
            existing = result.stdout
            for marker in ("set blocked_v4", "set blocked_v6", "chain prerouting",
                           "ip saddr @blocked_v4 drop", "ip6 saddr @blocked_v6 drop"):
                if marker not in existing:
                    raise RuntimeError("existing nft table is not this service's table")

            if existing.count("flags interval") < 2:
                # Atomic migration from the original single-IP-only sets.
                self.batch([
                    f"delete table inet {TABLE}",
                    f"add table inet {TABLE}",
                    f"add set inet {TABLE} blocked_v4 {{ type ipv4_addr; flags interval; }}",
                    f"add set inet {TABLE} blocked_v6 {{ type ipv6_addr; flags interval; }}",
                    f"add chain inet {TABLE} prerouting {{ type filter hook prerouting priority -300; policy accept; }}",
                    f"add rule inet {TABLE} prerouting ip saddr @blocked_v4 drop",
                    f"add rule inet {TABLE} prerouting ip6 saddr @blocked_v6 drop",
                ])

    def replace(self, targets):
        lines = [f"flush set inet {TABLE} blocked_v4", f"flush set inet {TABLE} blocked_v6"]
        for network in merged_networks(targets):
            name = "blocked_v4" if network.version == 4 else "blocked_v6"
            lines.append(f"add element inet {TABLE} {name} {{ {network} }}")
        self.batch(lines)


class Actions:
    def __init__(self, db_path, backend, host_name, clock=time.time):
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS blocks (ip TEXT PRIMARY KEY, expires_at REAL, reason TEXT NOT NULL)")
        self.db.commit()
        self.backend = backend
        self.host_name = host_name
        self.clock = clock
        self.lock = threading.RLock()
        with self.lock:
            self._expire_db()
            self.backend.initialize()
            self.backend.replace(row[0] for row in self.db.execute("SELECT ip FROM blocks ORDER BY ip"))

    def _expire_db(self):
        self.db.execute("DELETE FROM blocks WHERE expires_at IS NOT NULL AND expires_at <= ?", (self.clock(),))
        self.db.commit()

    def expire(self):
        with self.lock:
            expired = [row[0] for row in self.db.execute(
                "SELECT ip FROM blocks WHERE expires_at IS NOT NULL AND expires_at <= ?", (self.clock(),))]
            for ip in expired:
                self.db.execute("DELETE FROM blocks WHERE ip = ?", (ip,))
            if expired:
                try:
                    self.backend.replace(row[0] for row in self.db.execute("SELECT ip FROM blocks ORDER BY ip"))
                except Exception:
                    self.db.rollback()
                    raise
                self.db.commit()

    def list(self):
        self.expire()
        with self.lock:
            return {"host": self.host_name, "blocks": [
                {"ip": ip, "expires_at": expiry, "reason": reason}
                for ip, expiry, reason in self.db.execute("SELECT ip, expires_at, reason FROM blocks ORDER BY ip")
            ]}

    def apply(self, action, payload):
        if not isinstance(payload, dict) or set(payload) - {"ip", "seconds", "reason"}:
            raise ValueError("body must contain only ip, seconds, and reason")
        ip, _ = parse_target(payload.get("ip"))
        if action not in ("block", "temp-block", "unblock"):
            raise ValueError("unknown action")
        seconds = payload.get("seconds")
        if action == "temp-block":
            if type(seconds) is not int or not 1 <= seconds <= MAX_TTL:
                raise ValueError("seconds must be an integer from 1 to 2592000")
        elif seconds is not None:
            raise ValueError("seconds is only valid for temp-block")
        reason = payload.get("reason", "operator action")
        if not isinstance(reason, str) or not 1 <= len(reason) <= 200:
            raise ValueError("reason must be 1 to 200 characters")
        with self.lock:
            self.expire()
            existing = self.db.execute("SELECT expires_at FROM blocks WHERE ip = ?", (ip,)).fetchone()
            if action == "unblock":
                if existing:
                    self.db.execute("DELETE FROM blocks WHERE ip = ?", (ip,))
                    try:
                        self.backend.replace(row[0] for row in self.db.execute("SELECT ip FROM blocks ORDER BY ip"))
                    except Exception:
                        self.db.rollback()
                        raise
                    self.db.commit()
                return {"host": self.host_name, "ip": ip, "status": "unblocked", "changed": bool(existing)}
            expires_at = self.clock() + seconds if action == "temp-block" else None
            self.db.execute("INSERT INTO blocks (ip, expires_at, reason) VALUES (?, ?, ?) "
                            "ON CONFLICT(ip) DO UPDATE SET expires_at=excluded.expires_at, reason=excluded.reason",
                            (ip, expires_at, reason))
            try:
                self.backend.replace(row[0] for row in self.db.execute("SELECT ip FROM blocks ORDER BY ip"))
            except Exception:
                self.db.rollback()
                raise
            self.db.commit()
            return {"host": self.host_name, "ip": ip, "status": "blocked", "expires_at": expires_at}


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/v1/servers":
            try:
                return self.reply(200, {"servers": self.server.hetzner.servers()})
            except (OSError, ValueError, HetznerError, HetznerUnavailable) as exc:
                return self.hetzner_error(exc)
        if self.path != "/v1/blocks":
            return self.reply(404, {"error": "not found"})
        try:
            self.reply(200, self.server.actions.list())
        except (OSError, subprocess.CalledProcessError) as exc:
            self.reply(500, {"error": "firewall operation failed", "detail": str(exc)})

    def do_POST(self):
        action = self.path.removeprefix("/v1/")
        if self.path not in ("/v1/block", "/v1/temp-block", "/v1/unblock", "/v1/reboot"):
            return self.reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > MAX_BODY:
                raise ValueError("invalid body length")
            payload = json.loads(self.rfile.read(length))
            if action == "reboot":
                return self.reply(202, self.server.hetzner.reboot(payload))
            self.reply(200, self.server.actions.apply(action, payload))
        except (ValueError, json.JSONDecodeError) as exc:
            self.reply(400, {"error": str(exc)})
        except (OSError, subprocess.CalledProcessError, HetznerUnavailable) as exc:
            if action == "reboot":
                return self.hetzner_error(exc)
            self.reply(500, {"error": "firewall operation failed", "detail": str(exc)})
        except HetznerError as exc:
            self.hetzner_error(exc)

    def hetzner_error(self, exc):
        if isinstance(exc, HetznerError):
            return self.reply(502, {"error": "Hetzner API request failed", "upstream_status": exc.status})
        return self.reply(503, {"error": "Hetzner API is unavailable"})

    def reply(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("action-server: " + fmt % args, flush=True)


def serve(args):
    host_name = Path(args.host_name_file).read_text().strip()
    if not host_name or "/" in host_name:
        raise ValueError("invalid host name")
    if args.expected_host and args.expected_host != host_name:
        raise ValueError(f"host mismatch: expected {args.expected_host}, found {host_name}")
    actions = Actions(args.db, NftBackend(), host_name)
    socket_path = Path(args.socket)
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    if socket_path.exists():
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            try:
                probe.connect(str(socket_path))
            except OSError:
                pass
            else:
                raise RuntimeError("another action server is already listening")
        socket_path.unlink()
    with UnixServer(str(socket_path), Handler) as server:
        server.actions = actions
        server.hetzner = HetznerCloud(args.hetzner_token_file)
        os.chmod(socket_path, 0o600)
        def reap():
            while True:
                time.sleep(1)
                try:
                    actions.expire()
                except (OSError, subprocess.CalledProcessError) as exc:
                    print(f"expiry failed: {exc}", flush=True)
        threading.Thread(target=reap, daemon=True).start()
        print(f"action-server ready host={host_name} socket={socket_path}", flush=True)
        try:
            server.serve_forever()
        finally:
            socket_path.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="/data/actions.sqlite3")
    parser.add_argument("--socket", default="/run/catecash-actions/action.sock")
    parser.add_argument("--host-name-file", default="/host/etc/hostname")
    parser.add_argument("--expected-host", default=os.environ.get("EXPECTED_HOST", ""))
    parser.add_argument("--hetzner-token-file", default="/run/secrets/hetzner_api_key")
    serve(parser.parse_args())
