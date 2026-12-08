#!/usr/bin/env python3
"""
CopyToDesk Zero-Dependency Python 3.10+ Signaling + TCP Relay + Cross-Platform Web Viewer (v0.4.0 P1)
Protocol-identical to `signaling-relay.mjs`:
  - TCP Relay (--relay-port 19901):
      Host Control:  REGISTER <deviceId> <name> [LAN=...] [KEY=<proof>]\n
                       -> OK REGISTERED <deviceId>\n
                       -> ERR ALREADY_OWNED\n  (anti-hijack device ownership binding!)
                     <- INCOMING <sessionId>\n
                     PING\n -> PONG\n
      Host Data:     ACCEPT <sessionId>\n  ->  OK TUNNEL <viewerIp>\n  (transparent E2EE CTD1 pipe)
      Client/Viewer: LOOKUP <deviceId>\n   ->  OK LAN <ip1:port,...>\n
                     CONNECT <deviceId>\n  ->  OK TUNNEL\n  (transparent E2EE CTD1 pipe)
"""
import argparse
import asyncio
import base64
import datetime
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import struct
import sys
import time
import urllib.parse
from collections import deque

MAGIC = 0x31445443  # "CTD1" LE

hosts = {}            # device_id -> dict(deviceId, name, writer, registeredAt, remoteAddr)
pending_sessions = {} # session_id -> dict(reader, writer, device_id, fut)
stats = {"totalTunnels": 0, "totalBytesRelayed": 0, "hijackBlocks": 0, "rateLimitBlocks": 0}
ip_windows = {}       # ip -> deque of monotonic timestamps
RATE_LIMIT_WINDOW_SEC = 10.0
RATE_LIMIT_MAX_REQS = 50


def allow_peer_ip(peer) -> bool:
    if not peer:
        return True
    ip = str(peer[0])
    if ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return True
    now = time.monotonic()
    q = ip_windows.get(ip)
    if q is None:
        if len(ip_windows) > 4096:
            stale = [k for k, v in ip_windows.items() if not v or (now - v[-1]) > RATE_LIMIT_WINDOW_SEC]
            for k in stale:
                ip_windows.pop(k, None)
        q = deque()
        ip_windows[ip] = q
    while q and (now - q[0]) > RATE_LIMIT_WINDOW_SEC:
        q.popleft()
    if len(q) >= RATE_LIMIT_MAX_REQS:
        stats["rateLimitBlocks"] += 1
        return False
    q.append(now)
    return True
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UI_DIR = os.path.join(BASE_DIR, "ui")
OWNERS_FILE = os.path.join(BASE_DIR, "device_owners.json")
ADMIN_KEY = os.environ.get("CTD_ADMIN_KEY", "").strip()
ALLOW_PUBLIC_LIST = False


def load_device_owners() -> dict:
    if os.path.exists(OWNERS_FILE):
        try:
            with open(OWNERS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    out = {}
                    for k, v in data.items():
                        ks = str(k)
                        if isinstance(v, dict) and v.get("v") == 2 and isinstance(v.get("hmacKey"), str):
                            out[ks] = {"v": 2, "hmacKey": v["hmacKey"].lower()}
                        elif isinstance(v, str) and v:
                            out[ks] = v
                    return out
        except Exception as e:
            print(f"[Relay] Warn loading device_owners.json: {e}", flush=True)
    return {}


def save_device_owners(owners: dict):
    tmp = OWNERS_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(owners, f, indent=2, ensure_ascii=False)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, OWNERS_FILE)
    except Exception as e:
        print(f"[Relay] Warn saving device_owners.json: {e}", flush=True)


device_owners = load_device_owners()
TUNNEL_IDLE_TIMEOUT = 300.0
MAX_OWNED_DEVICES = 50000
MAX_LINE_BYTES = 4096
MAX_HTTP_HEADERS = 64
MAX_WS_FRAME_BYTES = 4 * 1024 * 1024
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")


def is_valid_device_id(dev_id: str) -> bool:
    return bool(DEVICE_ID_RE.fullmatch(dev_id or ""))


async def read_line_bounded(reader: asyncio.StreamReader, timeout_sec: float) -> bytes:
    raw = await asyncio.wait_for(reader.readline(), timeout=timeout_sec)
    if len(raw) > MAX_LINE_BYTES:
        raise ValueError("Line exceeds MAX_LINE_BYTES")
    return raw


def set_nodelay(writer):
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


async def pipe_one_way(src_reader, dst_writer):
    try:
        while True:
            data = await asyncio.wait_for(src_reader.read(65536), timeout=TUNNEL_IDLE_TIMEOUT)
            if not data:
                break
            stats["totalBytesRelayed"] += len(data)
            dst_writer.write(data)
            await dst_writer.drain()
    except Exception:
        pass
    finally:
        try:
            dst_writer.close()
        except Exception:
            pass


async def bridge(r1, w1, r2, w2):
    stats["totalTunnels"] += 1
    set_nodelay(w1)
    set_nodelay(w2)
    t1 = asyncio.create_task(pipe_one_way(r1, w2))
    t2 = asyncio.create_task(pipe_one_way(r2, w1))
    await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
    for t in (t1, t2):
        t.cancel()
    for w in (w1, w2):
        try:
            w.close()
        except Exception:
            pass


async def handle_relay_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    set_nodelay(writer)
    try:
        if not allow_peer_ip(writer.get_extra_info("peername")):
            writer.write(b"ERR RATE_LIMITED\n")
            await writer.drain()
            writer.close()
            return
        raw_line = await read_line_bounded(reader, 8.0)
        if not raw_line:
            writer.close()
            return
        line = raw_line.decode("utf-8", errors="replace").strip()
        parts = line.split()
        if not parts:
            writer.write(b"ERR EMPTY\n")
            await writer.drain()
            writer.close()
            return
        cmd = parts[0].upper()

        if cmd == "LOOKUP" and len(parts) >= 2:
            device_id = parts[1]
            if not is_valid_device_id(device_id):
                writer.write(b"ERR INVALID_ID\n")
                await writer.drain()
                writer.close()
                return
            host_info = hosts.get(device_id)
            if not host_info or host_info["writer"].is_closing():
                writer.write(b"ERR OFFLINE\n")
            else:
                lan_csv = ",".join(host_info.get("lanAddrs", []))
                writer.write(f"OK LAN {lan_csv}\n".encode("utf-8"))
            await writer.drain()
            writer.close()
            return

        if cmd in ("REGISTER", "REGISTER2") and len(parts) >= 2:
            device_id = parts[1]
            if not is_valid_device_id(device_id):
                writer.write(b"ERR INVALID_ID\n")
                await writer.drain()
                writer.close()
                return
            lan_addrs = []
            key_proof = ""
            name_parts = []
            for tok in parts[2:]:
                up = tok.upper()
                if up.startswith("LAN="):
                    lan_addrs = [x.strip()[:64] for x in tok[4:].split(",") if x.strip()][:8]
                elif up.startswith("KEY="):
                    key_proof = tok[4:].strip()[:128]
                else:
                    name_parts.append(tok)
            name = (" ".join(name_parts) if name_parts else "Host")[:64]

            existing_owner = device_owners.get(device_id)
            if existing_owner is None and len(device_owners) >= MAX_OWNED_DEVICES:
                writer.write(b"ERR CAPACITY\n")
                await writer.drain()
                writer.close()
                return

            if cmd == "REGISTER2":
                # v1.1.0 Challenge-Response device ownership proof (zero static key replay on reconnect)
                nonce = secrets.token_hex(16)
                if isinstance(existing_owner, dict) and existing_owner.get("v") == 2 and existing_owner.get("hmacKey"):
                    mode = "OWNED"
                elif isinstance(existing_owner, str) and existing_owner:
                    mode = "MIGRATE"
                else:
                    mode = "NEW"
                writer.write(f"CHALLENGE {nonce} {mode}\n".encode("utf-8"))
                await writer.drain()
                try:
                    resp_raw = await read_line_bounded(reader, 8.0)
                except Exception:
                    writer.close()
                    return
                if not resp_raw:
                    writer.close()
                    return
                rparts = resp_raw.decode("utf-8", errors="replace").strip().split()
                rcmd = rparts[0].upper() if rparts else ""
                challenge_msg = f"CTD-OWN-v2:{device_id}:{nonce}".encode("utf-8")

                def verify_hmac_hex(key_hex_str, mac_hex_str):
                    try:
                        kb = bytes.fromhex(key_hex_str)
                        if len(kb) < 16 or len(kb) > 64:
                            return False
                        expected = hmac.new(kb, challenge_msg, hashlib.sha256).hexdigest()
                        return secrets.compare_digest(expected, mac_hex_str.lower())
                    except Exception:
                        return False

                ok_auth = False
                if mode == "OWNED" and rcmd == "AUTH" and len(rparts) >= 2:
                    ok_auth = verify_hmac_hex(existing_owner["hmacKey"], rparts[1])
                elif mode == "NEW" and rcmd == "BIND" and len(rparts) >= 3:
                    new_key_hex, mac_hex = rparts[1], rparts[2]
                    if verify_hmac_hex(new_key_hex, mac_hex):
                        device_owners[device_id] = {"v": 2, "hmacKey": new_key_hex.lower()}
                        save_device_owners(device_owners)
                        print(f"[Relay] Bound new v2 device ownership: deviceId={device_id}", flush=True)
                        ok_auth = True
                elif mode == "MIGRATE" and rcmd == "MIGRATE" and len(rparts) >= 4:
                    legacy_key, new_key_hex, mac_hex = rparts[1], rparts[2], rparts[3]
                    legacy_hash = hashlib.sha256(legacy_key.encode("utf-8")).hexdigest()
                    if secrets.compare_digest(existing_owner, legacy_hash) and verify_hmac_hex(new_key_hex, mac_hex):
                        device_owners[device_id] = {"v": 2, "hmacKey": new_key_hex.lower()}
                        save_device_owners(device_owners)
                        print(f"[Relay] Migrated device ownership to v2: deviceId={device_id}", flush=True)
                        ok_auth = True

                if not ok_auth:
                    stats["hijackBlocks"] += 1
                    print(f"[Relay] BLOCKED REGISTER2 hijack/auth failure on deviceId={device_id} mode={mode}", flush=True)
                    writer.write(b"ERR ALREADY_OWNED\n")
                    await writer.drain()
                    writer.close()
                    return
            else:
                # Legacy REGISTER (v1.0.x compatibility)
                key_hash = hashlib.sha256(key_proof.encode("utf-8")).hexdigest() if key_proof else ""
                if isinstance(existing_owner, dict):
                    # Owned by v2 challenge-response: reject static legacy REGISTER hijack
                    stats["hijackBlocks"] += 1
                    print(f"[Relay] BLOCKED legacy REGISTER on v2-owned deviceId={device_id}", flush=True)
                    writer.write(b"ERR ALREADY_OWNED\n")
                    await writer.drain()
                    writer.close()
                    return
                elif isinstance(existing_owner, str) and existing_owner:
                    if not key_hash or not secrets.compare_digest(existing_owner, key_hash):
                        stats["hijackBlocks"] += 1
                        print(f"[Relay] BLOCKED hijack attempt on owned deviceId={device_id}", flush=True)
                        writer.write(b"ERR ALREADY_OWNED\n")
                        await writer.drain()
                        writer.close()
                        return
                elif key_hash:
                    device_owners[device_id] = key_hash
                    save_device_owners(device_owners)
                    print(f"[Relay] Bound new device ownership: deviceId={device_id}", flush=True)

            old = hosts.get(device_id)
            if old:
                try:
                    old["writer"].close()
                except Exception:
                    pass
            peer = writer.get_extra_info("peername")
            now_iso = datetime.datetime.utcnow().isoformat() + "Z"
            info = {
                "deviceId": device_id,
                "name": name,
                "lanAddrs": lan_addrs,
                "owned": device_id in device_owners,
                "writer": writer,
                "registeredAt": now_iso,
                "lastSeenAt": now_iso,
                "remoteAddr": str(peer[0]) if peer else "",
            }
            hosts[device_id] = info
            writer.write(f"OK REGISTERED {device_id}\n".encode("utf-8"))
            await writer.drain()
            print(
                f"[Relay] Host registered: deviceId={device_id} name={name} lan={lan_addrs} owned={info['owned']}",
                flush=True,
            )
            try:
                while True:
                    hb_raw = await read_line_bounded(reader, 70.0)
                    if not hb_raw:
                        break
                    hb_cmd = hb_raw.decode("utf-8", errors="replace").strip().upper()
                    info["lastSeenAt"] = datetime.datetime.utcnow().isoformat() + "Z"
                    if hb_cmd == "PING":
                        writer.write(b"PONG\n")
                        await writer.drain()
            except Exception:
                pass
            finally:
                if hosts.get(device_id) is info:
                    del hosts[device_id]
                    print(f"[Relay] Host offline: deviceId={device_id}", flush=True)
                try:
                    writer.close()
                except Exception:
                    pass
            return

        if cmd == "PING":
            writer.write(b"PONG\n")
            await writer.drain()
            writer.close()
            return

        if cmd == "CONNECT" and len(parts) >= 2:
            device_id = parts[1]
            if not is_valid_device_id(device_id):
                writer.write(b"ERR INVALID_ID\n")
                await writer.drain()
                writer.close()
                return
            host_info = hosts.get(device_id)
            if not host_info or host_info["writer"].is_closing():
                writer.write(b"ERR OFFLINE\n")
                await writer.drain()
                writer.close()
                return
            session_id = secrets.token_hex(6)
            fut = asyncio.get_running_loop().create_future()
            done_ev = asyncio.Event()
            pending_sessions[session_id] = {
                "reader": reader,
                "writer": writer,
                "deviceId": device_id,
                "fut": fut,
                "done": done_ev,
            }
            try:
                host_info["writer"].write(f"INCOMING {session_id}\n".encode("utf-8"))
                await host_info["writer"].drain()
            except Exception:
                pending_sessions.pop(session_id, None)
                writer.write(b"ERR HOST_UNREACHABLE\n")
                await writer.drain()
                writer.close()
                return
            try:
                host_r, host_w = await asyncio.wait_for(fut, timeout=8.0)
            except asyncio.TimeoutError:
                pending_sessions.pop(session_id, None)
                writer.write(b"ERR TIMEOUT\n")
                await writer.drain()
                writer.close()
                return
            try:
                writer.write(b"OK TUNNEL\n")
                peer = writer.get_extra_info("peername")
                viewer_ip = str(peer[0]) if peer else "unknown"
                host_w.write(f"OK TUNNEL {viewer_ip}\n".encode("utf-8"))
                await writer.drain()
                await host_w.drain()
                print(f"[Relay] Tunnel established: session={session_id} device={device_id}", flush=True)
                await bridge(reader, writer, host_r, host_w)
            finally:
                done_ev.set()
            return

        if cmd == "ACCEPT" and len(parts) >= 2:
            session_id = parts[1]
            pending = pending_sessions.pop(session_id, None)
            if not pending or pending["fut"].done():
                writer.write(b"ERR NO_SESSION\n")
                await writer.drain()
                writer.close()
                return
            pending["fut"].set_result((reader, writer))
            await pending["done"].wait()
            return

        writer.write(b"ERR UNKNOWN_CMD\n")
        await writer.drain()
        writer.close()
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


WEB_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; media-src 'self' blob:; "
    "connect-src 'self' https://api.github.com ws: wss: http: https:; "
    "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)
STATIC_CACHE = {}  # filename -> (mtime_ns, size, raw_bytes, gzip_bytes, etag)


def http_response(status_line, content_type, body: bytes, extra_headers=None):
    hdrs = [
        f"HTTP/1.1 {status_line}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "X-Content-Type-Options: nosniff",
        "X-Frame-Options: DENY",
        "Referrer-Policy: no-referrer",
        "Connection: close",
    ]
    if content_type.startswith("text/html"):
        hdrs.append(f"Content-Security-Policy: {WEB_CSP}")
    if extra_headers:
        for k, v in extra_headers.items():
            hdrs.append(f"{k}: {v}")
    return ("\r\n".join(hdrs) + "\r\n\r\n").encode("utf-8") + body


def build_static_response(filename: str, content_type: str, accept_enc: str, inm: str, fallback: bytes = b"") -> bytes:
    p = os.path.join(UI_DIR, filename)
    try:
        st = os.stat(p)
        cached = STATIC_CACHE.get(filename)
        if not cached or cached[0] != st.st_mtime_ns or cached[1] != st.st_size:
            with open(p, "rb") as f:
                raw = f.read()
            gz = gzip.compress(raw, compresslevel=6)
            etag = f'W/"{st.st_size:x}-{st.st_mtime_ns:x}"'
            cached = (st.st_mtime_ns, st.st_size, raw, gz, etag)
            STATIC_CACHE[filename] = cached
        _, _, raw, gz, etag = cached
    except OSError:
        return http_response("200 OK", content_type, fallback)

    headers = {"ETag": etag, "Cache-Control": "no-cache", "Vary": "Accept-Encoding"}
    if inm and etag in inm:
        return http_response("304 Not Modified", content_type, b"", headers)
    if "gzip" in accept_enc.lower() and len(gz) < len(raw):
        headers["Content-Encoding"] = "gzip"
        return http_response("200 OK", content_type, gz, headers)
    return http_response("200 OK", content_type, raw, headers)


def is_allowed_ws_origin(origin_hdr: str, host_hdr: str) -> bool:
    if not origin_hdr:
        return True
    try:
        parsed = urllib.parse.urlparse(origin_hdr)
        orig_host = (parsed.hostname or "").lower()
        req_host = host_hdr.split(":", 1)[0].strip().lower()
        if not orig_host or not req_host:
            return False
        if orig_host == req_host:
            return True
        loopbacks = {"127.0.0.1", "localhost", "::1"}
        return orig_host in loopbacks and req_host in loopbacks
    except Exception:
        return False


def ws_encode_frame(opcode: int, payload: bytes) -> bytes:
    b0 = 0x80 | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        return bytes([b0, n]) + payload
    if n < 65536:
        return struct.pack("!BBH", b0, 126, n) + payload
    return struct.pack("!BBQ", b0, 127, n) + payload


async def ws_send_close(writer: asyncio.StreamWriter, code: int, reason: str):
    try:
        body = struct.pack("!H", code) + reason.encode("utf-8")[:96]
        writer.write(ws_encode_frame(0x8, body))
        await writer.drain()
    except Exception:
        pass


def ws_unmask(data: bytes, mask4: bytes) -> bytes:
    if not data:
        return b""
    n = len(data)
    rep = (mask4 * ((n + 3) // 4))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(rep, "big")).to_bytes(n, "big")


async def ws_read_frame(reader: asyncio.StreamReader):
    hdr = await asyncio.wait_for(reader.readexactly(2), timeout=TUNNEL_IDLE_TIMEOUT)
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    if not masked:
        return None
    plen = b1 & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=10.0))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", await asyncio.wait_for(reader.readexactly(8), timeout=10.0))[0]
    if plen > MAX_WS_FRAME_BYTES:
        raise ValueError("WebSocket frame exceeds MAX_WS_FRAME_BYTES")
    mask4 = await asyncio.wait_for(reader.readexactly(4), timeout=10.0)
    raw = await asyncio.wait_for(reader.readexactly(plen), timeout=30.0) if plen > 0 else b""
    return opcode, ws_unmask(raw, mask4)


async def pipe_ws_to_tcp(ws_reader: asyncio.StreamReader, ws_writer: asyncio.StreamWriter, tcp_writer: asyncio.StreamWriter):
    try:
        while True:
            item = await ws_read_frame(ws_reader)
            if item is None:
                break
            opcode, data = item
            if opcode == 0x8:  # Close
                break
            if opcode == 0x9:  # Ping -> Pong
                ws_writer.write(ws_encode_frame(0xA, data[:125]))
                await ws_writer.drain()
                continue
            if opcode in (0x2, 0x0) and data:
                stats["totalBytesRelayed"] += len(data)
                tcp_writer.write(data)
                await tcp_writer.drain()
    except Exception:
        pass
    finally:
        try:
            tcp_writer.close()
        except Exception:
            pass


async def pipe_tcp_to_ws(tcp_reader: asyncio.StreamReader, ws_writer: asyncio.StreamWriter):
    try:
        while True:
            chunk = await asyncio.wait_for(tcp_reader.read(65536), timeout=TUNNEL_IDLE_TIMEOUT)
            if not chunk:
                break
            stats["totalBytesRelayed"] += len(chunk)
            ws_writer.write(ws_encode_frame(0x2, chunk))
            await ws_writer.drain()
    except Exception:
        pass
    finally:
        await ws_send_close(ws_writer, 1000, "HOST_CLOSED")
        try:
            ws_writer.close()
        except Exception:
            pass


async def bridge_ws_tcp(ws_r, ws_w, tcp_r, tcp_w):
    stats["totalTunnels"] += 1
    set_nodelay(ws_w)
    set_nodelay(tcp_w)
    t1 = asyncio.create_task(pipe_ws_to_tcp(ws_r, ws_w, tcp_w))
    t2 = asyncio.create_task(pipe_tcp_to_ws(tcp_r, ws_w))
    await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
    for t in (t1, t2):
        t.cancel()
    for w in (ws_w, tcp_w):
        try:
            w.close()
        except Exception:
            pass


async def handle_ws_tunnel(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, device_id: str, ws_key: str):
    accept_val = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    upgrade_resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
    ).encode("ascii")
    writer.write(upgrade_resp)
    await writer.drain()

    if not is_valid_device_id(device_id):
        await ws_send_close(writer, 4400, "INVALID_ID")
        return
    host_info = hosts.get(device_id)
    if not host_info or host_info["writer"].is_closing():
        await ws_send_close(writer, 4404, "DEVICE_OFFLINE")
        return

    session_id = secrets.token_hex(6)
    fut = asyncio.get_running_loop().create_future()
    done_ev = asyncio.Event()
    pending_sessions[session_id] = {
        "reader": reader,
        "writer": writer,
        "deviceId": device_id,
        "fut": fut,
        "done": done_ev,
    }
    try:
        host_info["writer"].write(f"INCOMING {session_id}\n".encode("utf-8"))
        await host_info["writer"].drain()
    except Exception:
        pending_sessions.pop(session_id, None)
        await ws_send_close(writer, 4502, "HOST_UNREACHABLE")
        return

    try:
        host_r, host_w = await asyncio.wait_for(fut, timeout=8.0)
    except asyncio.TimeoutError:
        pending_sessions.pop(session_id, None)
        await ws_send_close(writer, 4504, "TIMEOUT")
        return

    try:
        peer = writer.get_extra_info("peername")
        viewer_ip = str(peer[0]) if peer else "unknown"
        host_w.write(f"OK TUNNEL {viewer_ip}\n".encode("utf-8"))
        await host_w.drain()
        writer.write(ws_encode_frame(0x1, b'{"ready":true}'))
        await writer.drain()
        print(f"[Relay] WebSocket E2EE Tunnel established: session={session_id} device={device_id}", flush=True)
        await bridge_ws_tcp(reader, writer, host_r, host_w)
    finally:
        done_ev.set()


async def handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, relay_port: int):
    try:
        if not allow_peer_ip(writer.get_extra_info("peername")):
            writer.write(http_response("429 Too Many Requests", "application/json", b'{"ok":false,"error":"rate_limited"}'))
            await writer.drain()
            writer.close()
            return
        req_line = await read_line_bounded(reader, 5.0)
        if not req_line:
            writer.close()
            return
        parts = req_line.decode("utf-8", errors="replace").strip().split()
        if len(parts) < 2:
            writer.close()
            return
        method = parts[0]
        path, _, query_str = parts[1].partition("?")
        content_len = 0
        req_admin_key = ""
        upgrade_hdr = ""
        ws_key = ""
        host_hdr = ""
        origin_hdr = ""
        accept_enc = ""
        inm_hdr = ""
        hdr_count = 0
        while True:
            hline = await read_line_bounded(reader, 5.0)
            if not hline or hline in (b"\r\n", b"\n"):
                break
            hdr_count += 1
            if hdr_count > MAX_HTTP_HEADERS:
                writer.write(http_response("431 Request Header Fields Too Large", "text/plain", b"Too Many Headers"))
                await writer.drain()
                return
            s = hline.decode("latin1")
            low = s.lower()
            if low.startswith("content-length:"):
                content_len = int(s.split(":", 1)[1].strip())
            elif low.startswith("x-admin-key:"):
                req_admin_key = s.split(":", 1)[1].strip()
            elif low.startswith("upgrade:"):
                upgrade_hdr = s.split(":", 1)[1].strip()
            elif low.startswith("sec-websocket-key:"):
                ws_key = s.split(":", 1)[1].strip()
            elif low.startswith("host:"):
                host_hdr = s.split(":", 1)[1].strip()
            elif low.startswith("origin:"):
                origin_hdr = s.split(":", 1)[1].strip()
            elif low.startswith("accept-encoding:"):
                accept_enc = s.split(":", 1)[1].strip()
            elif low.startswith("if-none-match:"):
                inm_hdr = s.split(":", 1)[1].strip()
        if content_len < 0 or content_len > 65536:
            writer.write(http_response("413 Payload Too Large", "text/plain", b"Payload Too Large"))
            await writer.drain()
            return
        if content_len > 0:
            await asyncio.wait_for(reader.readexactly(content_len), timeout=10.0)

        if method == "GET" and path == "/ws/tunnel":
            if upgrade_hdr.lower() != "websocket" or not (16 <= len(ws_key) <= 64):
                writer.write(http_response("400 Bad Request", "text/plain", b"Expected WebSocket Upgrade"))
                await writer.drain()
                return
            if not is_allowed_ws_origin(origin_hdr, host_hdr):
                writer.write(http_response("403 Forbidden", "text/plain", b"Cross-Origin WebSocket Blocked"))
                await writer.drain()
                return
            qs = urllib.parse.parse_qs(query_str)
            dev_id = (qs.get("deviceId") or [""])[0].strip()
            await handle_ws_tunnel(reader, writer, dev_id, ws_key)
            return

        if method == "GET" and path == "/":
            writer.write(build_static_response("index.html", "text/html; charset=utf-8", accept_enc, inm_hdr, b"<h1>CopyToDesk Relay Online</h1>"))
        elif method == "GET" and path == "/web-e2ee.js":
            writer.write(build_static_response("web-e2ee.js", "application/javascript; charset=utf-8", accept_enc, inm_hdr, b""))
        elif method == "GET" and path == "/app.js":
            writer.write(build_static_response("app.js", "application/javascript; charset=utf-8", accept_enc, inm_hdr, b""))
        elif method == "GET" and path == "/api/lookup":
            qs = urllib.parse.parse_qs(query_str)
            dev_id = (qs.get("deviceId") or [""])[0].strip()
            if not is_valid_device_id(dev_id):
                writer.write(http_response("400 Bad Request", "application/json", b'{"ok":false,"online":false}'))
            else:
                h = hosts.get(dev_id)
                online = bool(h and not h["writer"].is_closing())
                writer.write(http_response("200 OK", "application/json", json.dumps({"ok": True, "online": online}).encode("utf-8")))
        elif method == "GET" and path == "/api/devices":
            can_list = ALLOW_PUBLIC_LIST or (bool(ADMIN_KEY) and secrets.compare_digest(req_admin_key, ADMIN_KEY))
            if not can_list:
                payload = {"devices": [], "privacyProtected": True, "onlineCount": len(hosts)}
                writer.write(http_response("200 OK", "application/json", json.dumps(payload).encode("utf-8")))
            else:
                devs = [
                    {
                        "deviceId": h["deviceId"],
                        "name": h["name"],
                        "owned": h.get("owned", False),
                        "lanAddrs": h.get("lanAddrs", []),
                        "registeredAt": h["registeredAt"],
                        "lastSeenAt": h.get("lastSeenAt", h["registeredAt"]),
                    }
                    for h in hosts.values()
                ]
                writer.write(http_response("200 OK", "application/json", json.dumps({"devices": devs, "privacyProtected": False}).encode("utf-8")))
        elif method == "GET" and path == "/api/health":
            out = {"status": "ok", "version": "1.5.0", "wsTunnel": True, "privacyProtected": not ALLOW_PUBLIC_LIST, "onlineHosts": len(hosts), "ownedDevices": len(device_owners), **stats}
            writer.write(http_response("200 OK", "application/json", json.dumps(out).encode("utf-8")))
        elif method == "POST" and path.startswith("/api/"):
            # Legacy plaintext HTTP /api/* proxy stays retired: Browser Web Client v1.4.0+ uses /ws/tunnel E2EE v2.
            msg = {"ok": False, "error": "use_ws_e2ee_tunnel", "message": "明文 HTTP API 已停用；v1.4.0+ 浏览器客户端已升级为 /ws/tunnel 零信任端到端加密隧道。"}
            writer.write(http_response("410 Gone", "application/json; charset=utf-8", json.dumps(msg, ensure_ascii=False).encode("utf-8")))
        else:
            writer.write(http_response("404 Not Found", "text/plain", b"Not Found"))
        await writer.drain()
    except Exception as e:
        try:
            writer.write(http_response("500 Internal Server Error", "text/plain; charset=utf-8", str(e).encode("utf-8")))
            await writer.drain()
        except Exception:
            pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def main():
    global ALLOW_PUBLIC_LIST
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--http-port", type=int, default=19900)
    ap.add_argument("--relay-port", type=int, default=19901)
    ap.add_argument("--allow-public-list", action="store_true")
    args = ap.parse_args()
    ALLOW_PUBLIC_LIST = bool(args.allow_public_list)

    relay_srv = await asyncio.start_server(handle_relay_client, args.bind, args.relay_port)
    http_srv = await asyncio.start_server(lambda r, w: handle_http(r, w, args.relay_port), args.bind, args.http_port)
    print(f"[SignalingRelay-Py v1.5.0] TCP Relay listening on {args.bind}:{args.relay_port} (privacy={not ALLOW_PUBLIC_LIST})", flush=True)
    print(f"[SignalingRelay-Py v1.5.0] Zero-Trust Web E2EE Viewer & WS Tunnel listening on http://{args.bind}:{args.http_port}", flush=True)
    async with relay_srv, http_srv:
        await asyncio.gather(relay_srv.serve_forever(), http_srv.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
