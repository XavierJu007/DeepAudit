#!/usr/bin/env python3
"""Isolated multi-protocol OAST canary listener for ShadowLens v31.0.

Pure Python 3.12 stdlib server designed to run as non-root ``sandbox`` inside
an ``internal=True``, ``read_only=True``, ``cap_drop=["ALL"]`` Docker network.

Supported unprivileged protocols (> 1024):
- DNS (UDP + TCP, default :5353) — minimal RFC 1035 parser with compression-loop guard
- HTTP (default :8888) — health, token-filtered events, benign canary XXE DTD, catch-all
- LDAP/JNDI (default :1389) — bounds-checked ASN.1 BER BindRequest + SearchRequest
- RMI (default :1099) — JRMI magic handshake + ProtocolAck + trailing payload preview
- Raw TCP / SMTP (default :2525) — ESMTP banner, 250 OK replies, bounded preview capture
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hmac
import json
import os
import re
import signal
import socket
import struct
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

TOKEN_RE = re.compile(r"oast-[0-9a-f]{12,32}", re.IGNORECASE)
DTD_PATH_RE = re.compile(r"^/dtd/(oast-[0-9a-f]{12,32})\.dtd$", re.IGNORECASE)

MAX_DNS_PACKET_BYTES = 4096
MAX_DNS_JUMPS = 16
MAX_HTTP_BODY_BYTES = 4096
MAX_HTTP_HEADERS_PREVIEW = 16
MAX_LDAP_MSG_BYTES = 65536
MAX_RMI_PREVIEW_BYTES = 2048
MAX_SMTP_BYTES = 4096
MAX_SMTP_LINES = 16
MAX_FIELD_LEN = 512
MAX_QUERY_LEN = 1024
MAX_PREVIEW_LEN = 1024
DEFAULT_MAX_CONCURRENT_CONNS = 32
HTTP_SOCKET_TIMEOUT_S = 5.0
HTTP_BODY_DEADLINE_S = 5.0
TCP_CONN_DEADLINE_S = 5.0
RMI_CONN_DEADLINE_S = 3.0

_SMTP_OK_VERBS = frozenset({"EHLO", "HELO", "MAIL", "RCPT", "RSET", "NOOP"})


def extract_token(*candidates: str | bytes | None) -> str | None:
    """Return the first normalized ``oast-<12..32 hex>`` token found, if any."""
    for item in candidates:
        if item is None:
            continue
        text = item.decode("latin1") if isinstance(item, (bytes, bytearray)) else str(item)
        match = TOKEN_RE.search(text)
        if match:
            return match.group(0).lower()
    return None


def _is_valid_ipv4(value: str) -> bool:
    try:
        socket.inet_aton(value)
        return True
    except OSError:
        return False


def _detect_advertise_ip() -> str:
    try:
        candidate = socket.gethostbyname(socket.gethostname())
        if _is_valid_ipv4(candidate):
            return candidate
    except OSError:
        pass
    return "127.0.0.1"


def _set_remaining_timeout(conn: socket.socket, deadline: float, cap: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("connection deadline exceeded")
    conn.settimeout(min(cap, remaining))


def _recv_exact(
    conn: socket.socket,
    size: int,
    *,
    deadline: float | None = None,
    per_recv_timeout: float = 2.0,
) -> bytes:
    """Read exactly ``size`` bytes from ``conn`` or return fewer on EOF."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        if deadline is not None:
            _set_remaining_timeout(conn, deadline, per_recv_timeout)
        chunk = conn.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _format_peer(addr: Any) -> str:
    if isinstance(addr, tuple) and len(addr) >= 2:
        return f"{addr[0]}:{addr[1]}"
    return str(addr)


class EventStore:
    """Thread-safe bounded ring buffer of recorded OAST callback events."""

    def __init__(self, max_events: int = 2048) -> None:
        self._max_events = max(1, int(max_events))
        self._events: collections.deque[dict[str, Any]] = collections.deque(
            maxlen=self._max_events
        )
        self._lock = threading.Lock()

    def record(self, event: dict[str, Any]) -> dict[str, Any]:
        entry = dict(event)
        entry.setdefault("ts", time.time())
        tok = entry.get("token")
        if isinstance(tok, str) and tok:
            entry["token"] = tok.lower()
        with self._lock:
            self._events.append(entry)
        return entry

    def query(self, token: str | None = None) -> list[dict[str, Any]]:
        norm = token.lower().strip() if isinstance(token, str) and token.strip() else None
        with self._lock:
            if norm is None:
                return [dict(ev) for ev in self._events]
            return [dict(ev) for ev in self._events if ev.get("token") == norm]


# ---------------------------------------------------------------------------
# DNS (RFC 1035 minimal parser & response builder)
# ---------------------------------------------------------------------------


def parse_dns_name(
    packet: bytes, offset: int, *, max_jumps: int = MAX_DNS_JUMPS
) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with strict bounds and loop guards."""
    pkt_len = len(packet)
    if offset < 0 or offset >= pkt_len:
        raise ValueError("dns name offset out of range")

    labels: list[str] = []
    pos = offset
    end_offset = -1
    total_wire_len = 0
    jumps = 0
    visited: set[int] = set()

    while True:
        if pos >= pkt_len:
            raise ValueError("truncated dns name")
        if pos in visited:
            raise ValueError("dns compression pointer loop")
        visited.add(pos)

        length = packet[pos]
        if length == 0:
            if end_offset == -1:
                end_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= pkt_len:
                raise ValueError("truncated dns compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            jumps += 1
            if jumps > max_jumps or ptr >= pkt_len or ptr in visited:
                raise ValueError("dns compression pointer loop or invalid target")
            if end_offset == -1:
                end_offset = pos + 2
            pos = ptr
            continue
        if (length & 0xC0) != 0:
            raise ValueError("unsupported dns label type")

        pos += 1
        if pos + length > pkt_len:
            raise ValueError("truncated dns label")
        total_wire_len += length + 1
        if total_wire_len > 255:
            raise ValueError("dns name exceeds RFC 1035 maximum length")
        labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
        pos += length

    return ".".join(labels), end_offset


def handle_dns_packet(
    packet: bytes,
    *,
    domain: str,
    advertise_ip: str,
    peer: str,
    transport: str,
    store: EventStore,
) -> bytes | None:
    """Parse a single DNS query packet, record matching events, and build response bytes."""
    if len(packet) < 12 or len(packet) > MAX_DNS_PACKET_BYTES:
        return None
    txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", packet, 0)
    # Ignore DNS responses (QR=1) and empty question packets.
    if (flags & 0x8000) != 0 or qdcount == 0:
        return None

    try:
        qname, after_name = parse_dns_name(packet, 12)
        if after_name + 4 > len(packet):
            return None
        qtype, _qclass = struct.unpack_from("!HH", packet, after_name)
    except ValueError:
        return None

    question = packet[12 : after_name + 4]
    qname_lower = qname.rstrip(".").lower()
    domain_lower = domain.rstrip(".").lower()
    rd_flag = flags & 0x0100

    matches = qname_lower == domain_lower or qname_lower.endswith("." + domain_lower)
    if not matches:
        # Respond REFUSED (RCODE=5) without polluting the event ring buffer.
        resp_flags = 0x8005 | rd_flag
        header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
        return header + question

    store.record(
        {
            "protocol": "dns",
            "transport": transport,
            "token": extract_token(qname_lower),
            "qname": qname_lower[:MAX_FIELD_LEN],
            "qtype": int(qtype),
            "peer": peer,
        }
    )

    if qtype in (1, 255) and _is_valid_ipv4(advertise_ip):
        resp_flags = 0x8400 | rd_flag  # QR=1, AA=1, NOERROR
        header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
        answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 10, 4) + socket.inet_aton(advertise_ip)
        return header + question + answer

    resp_flags = 0x8400 | rd_flag
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + question


# ---------------------------------------------------------------------------
# LDAP / JNDI (minimal bounds-checked ASN.1 BER decoder & encoder)
# ---------------------------------------------------------------------------


def ber_read_tlv(buf: bytes, offset: int, end: int | None = None) -> tuple[int, bytes, int]:
    """Decode one ASN.1 BER TLV strictly bounded by ``end``."""
    limit = len(buf) if end is None else end
    if offset < 0 or limit > len(buf) or offset >= limit:
        raise ValueError("truncated BER TLV")
    tag = buf[offset]
    pos = offset + 1
    if (tag & 0x1F) == 0x1F:
        raise ValueError("extended BER tag unsupported")
    if pos >= limit:
        raise ValueError("truncated BER length")

    first = buf[pos]
    pos += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ValueError("indefinite BER length unsupported")
    elif first == 0xFF:
        raise ValueError("reserved BER length byte")
    else:
        num_octets = first & 0x7F
        if num_octets > 4 or pos + num_octets > limit:
            raise ValueError("invalid or truncated BER length octets")
        length = int.from_bytes(buf[pos : pos + num_octets], "big")
        pos += num_octets

    if length > MAX_LDAP_MSG_BYTES or pos + length > limit:
        raise ValueError("oversized or truncated BER value")
    return tag, buf[pos : pos + length], pos + length


def ber_encode_length(length: int) -> bytes:
    if length < 0:
        raise ValueError("negative BER length")
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def ber_encode_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + ber_encode_length(len(value)) + value


def ber_encode_int(value: int, tag: int = 0x02) -> bytes:
    if value == 0:
        return ber_encode_tlv(tag, b"\x00")
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big", signed=True)
    while len(raw) > 1 and (
        (raw[0] == 0x00 and (raw[1] & 0x80) == 0)
        or (raw[0] == 0xFF and (raw[1] & 0x80) != 0)
    ):
        raw = raw[1:]
    return ber_encode_tlv(tag, raw)


def build_ldap_result(message_id: int, app_tag: int, result_code: int = 0) -> bytes:
    """Encode an LDAP BindResponse (0x61) or SearchResultDone (0x65)."""
    body = (
        ber_encode_int(result_code, tag=0x0A)
        + ber_encode_tlv(0x04, b"")
        + ber_encode_tlv(0x04, b"")
    )
    return ber_encode_tlv(0x30, ber_encode_int(message_id) + ber_encode_tlv(app_tag, body))


def parse_ldap_message(data: bytes) -> tuple[int, int, bytes]:
    """Parse ``LDAPMessage`` and return ``(message_id, op_tag, op_value)``."""
    if len(data) > MAX_LDAP_MSG_BYTES:
        raise ValueError("LDAP message exceeds max size")
    msg_tag, msg_val, _ = ber_read_tlv(data, 0, len(data))
    if msg_tag != 0x30:
        raise ValueError("LDAPMessage must be SEQUENCE")
    id_tag, id_bytes, next_off = ber_read_tlv(msg_val, 0, len(msg_val))
    if id_tag != 0x02 or not (1 <= len(id_bytes) <= 8):
        raise ValueError("invalid LDAP messageID")
    message_id = int.from_bytes(id_bytes, "big", signed=True)
    op_tag, op_val, _ = ber_read_tlv(msg_val, next_off, len(msg_val))
    return message_id, op_tag, op_val


def handle_ldap_request(data: bytes, *, peer: str, store: EventStore) -> bytes | None:
    """Process a single LDAP BER message and return the response bytes, or None to close."""
    message_id, op_tag, op_val = parse_ldap_message(data)
    if op_tag == 0x60:  # BindRequest
        try:
            ver_tag, _ver_bytes, after_ver = ber_read_tlv(op_val, 0, len(op_val))
            if ver_tag == 0x02 and after_ver < len(op_val):
                dn_tag, dn_bytes, _ = ber_read_tlv(op_val, after_ver, len(op_val))
                if dn_tag == 0x04:
                    bind_dn = dn_bytes.decode("utf-8", errors="replace")[:MAX_FIELD_LEN]
                    tok = extract_token(bind_dn)
                    if tok:
                        store.record(
                            {
                                "protocol": "ldap",
                                "operation": "bind",
                                "token": tok,
                                "base_dn": bind_dn,
                                "peer": peer,
                            }
                        )
        except ValueError:
            pass
        return build_ldap_result(message_id, 0x61, 0)

    if op_tag == 0x63:  # SearchRequest
        dn_tag, dn_bytes, _ = ber_read_tlv(op_val, 0, len(op_val))
        if dn_tag != 0x04:
            raise ValueError("SearchRequest baseObject must be OCTET STRING")
        base_dn = dn_bytes.decode("utf-8", errors="replace")[:MAX_FIELD_LEN]
        store.record(
            {
                "protocol": "ldap",
                "token": extract_token(base_dn),
                "base_dn": base_dn,
                "peer": peer,
            }
        )
        return build_ldap_result(message_id, 0x65, 0)

    if op_tag == 0x42:  # UnbindRequest
        return None
    return None


def _recv_ldap_message(
    conn: socket.socket, *, deadline: float | None = None
) -> bytes | None:
    first = _recv_exact(conn, 2, deadline=deadline)
    if len(first) < 2:
        return None
    tag, length_byte = first[0], first[1]
    if tag != 0x30 or length_byte == 0x80 or length_byte == 0xFF:
        raise ValueError("invalid LDAP frame header")

    if length_byte < 0x80:
        header = first
        length = length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets > 4:
            raise ValueError("oversized LDAP length header")
        len_bytes = _recv_exact(conn, num_octets, deadline=deadline)
        if len(len_bytes) < num_octets:
            raise ValueError("truncated LDAP length header")
        header = first + len_bytes
        length = int.from_bytes(len_bytes, "big")

    if length > MAX_LDAP_MSG_BYTES:
        raise ValueError("LDAP message too large")
    body = _recv_exact(conn, length, deadline=deadline)
    if len(body) < length:
        raise ValueError("truncated LDAP message body")
    return header + body


# ---------------------------------------------------------------------------
# RMI (JRMI handshake) & Raw TCP / SMTP
# ---------------------------------------------------------------------------


def build_rmi_protocol_ack(peer_ip: str, peer_port: int) -> bytes:
    """Encode Java RMI ``ProtocolAck`` (0x4e + uint16 ip len + ip + uint32 port)."""
    ip_bytes = peer_ip.encode("ascii", errors="replace")[:255]
    return b"\x4e" + struct.pack("!H", len(ip_bytes)) + ip_bytes + struct.pack("!I", peer_port)


def _handle_rmi_conn(conn: socket.socket, addr: Any, store: EventStore) -> None:
    peer = _format_peer(addr)
    peer_ip = addr[0] if isinstance(addr, tuple) and addr else "127.0.0.1"
    peer_port = int(addr[1]) if isinstance(addr, tuple) and len(addr) >= 2 else 0
    deadline = time.monotonic() + RMI_CONN_DEADLINE_S
    try:
        head = _recv_exact(conn, 7, deadline=deadline, per_recv_timeout=2.0)
        if len(head) < 4 or head[:4] != b"JRMI":
            return
        _set_remaining_timeout(conn, deadline, 1.0)
        conn.sendall(build_rmi_protocol_ack(peer_ip, peer_port))

        trailing = b""
        chunks: list[bytes] = []
        total = 0
        while total < MAX_RMI_PREVIEW_BYTES:
            try:
                _set_remaining_timeout(conn, deadline, 0.5)
                chunk = conn.recv(min(512, MAX_RMI_PREVIEW_BYTES - total))
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        trailing = b"".join(chunks)
        combined = head + trailing
        store.record(
            {
                "protocol": "rmi",
                "token": extract_token(trailing),
                "preview_hex": combined[:128].hex(),
                "peer": peer,
            }
        )
    except (TimeoutError, OSError):
        return
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _handle_smtp_conn(conn: socket.socket, addr: Any, domain: str, store: EventStore) -> None:
    peer = _format_peer(addr)
    collected = bytearray()
    deadline = time.monotonic() + TCP_CONN_DEADLINE_S
    try:
        _set_remaining_timeout(conn, deadline, 1.5)
        conn.sendall(f"220 {domain} ESMTP\r\n".encode("ascii", errors="replace"))
        buf = b""
        in_data = False
        lines_seen = 0

        while len(collected) < MAX_SMTP_BYTES and lines_seen < MAX_SMTP_LINES:
            if b"\n" not in buf:
                try:
                    _set_remaining_timeout(conn, deadline, 1.5)
                    chunk = conn.recv(min(1024, MAX_SMTP_BYTES - len(collected)))
                except (TimeoutError, OSError):
                    if buf:
                        collected.extend(buf)
                    break
                if not chunk:
                    if buf:
                        collected.extend(buf)
                    break
                buf += chunk
                if b"\n" not in buf and len(collected) + len(buf) < MAX_SMTP_BYTES:
                    continue

            if b"\n" in buf:
                raw_line, buf = buf.split(b"\n", 1)
                raw_line += b"\n"
            else:
                raw_line, buf = buf, b""

            remaining = MAX_SMTP_BYTES - len(collected)
            collected.extend(raw_line[:remaining])
            lines_seen += 1
            text_line = raw_line.decode("latin1").strip()

            _set_remaining_timeout(conn, deadline, 1.5)
            if in_data:
                if text_line == ".":
                    in_data = False
                    conn.sendall(b"250 OK\r\n")
                continue

            verb = text_line.split(" ", 1)[0].upper() if text_line else ""
            if verb in _SMTP_OK_VERBS:
                conn.sendall(b"250 OK\r\n")
            elif verb == "DATA":
                in_data = True
                conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif verb == "QUIT":
                conn.sendall(b"221 Bye\r\n")
                break
    except (TimeoutError, OSError):
        pass
    finally:
        if collected:
            preview = collected.decode("utf-8", errors="replace")[:MAX_PREVIEW_LEN]
            store.record(
                {
                    "protocol": "tcp_smtp",
                    "token": extract_token(preview),
                    "preview": preview,
                    "peer": peer,
                }
            )
        try:
            conn.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------


def _make_http_handler(
    *,
    store: EventStore,
    advertise_ip_getter: Callable[[], str],
    http_port_getter: Callable[[], int],
    events_token: str,
) -> type[BaseHTTPRequestHandler]:
    class _OastHTTPHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = HTTP_SOCKET_TIMEOUT_S

        def setup(self) -> None:
            super().setup()
            self.close_connection = True

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
            self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _read_bounded_body(self) -> bytes:
            raw_cl = self.headers.get("Content-Length")
            if not raw_cl:
                return b""
            try:
                content_length = max(0, int(raw_cl))
            except (TypeError, ValueError):
                return b""
            to_read = min(content_length, MAX_HTTP_BODY_BYTES)
            if to_read == 0:
                return b""
            deadline = time.monotonic() + HTTP_BODY_DEADLINE_S
            chunks: list[bytes] = []
            remaining = to_read
            while remaining > 0:
                try:
                    _set_remaining_timeout(self.connection, deadline, HTTP_SOCKET_TIMEOUT_S)
                    chunk = self.rfile.read1(remaining)
                except (TimeoutError, OSError):
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            return b"".join(chunks)

        def _handle(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            peer = _format_peer(self.client_address)

            if path == "/__oast/health" and self.command in ("GET", "HEAD"):
                self._send_bytes(200, "application/json", b'{"status":"ok"}')
                return

            if path == "/__oast/events" and self.command == "GET":
                if events_token:
                    supplied = self.headers.get("X-OAST-Control-Token", "")
                    if not hmac.compare_digest(supplied, events_token):
                        self._send_bytes(
                            401, "application/json", b'{"error":"unauthorized"}'
                        )
                        return
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
                token_filter = qs.get("token", [None])[0]
                events = store.query(token_filter)
                payload = json.dumps(events, ensure_ascii=True).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
                return

            if path.startswith("/dtd/") and self.command in ("GET", "HEAD"):
                match = DTD_PATH_RE.match(path)
                if not match:
                    self._send_bytes(400, "text/plain", b"invalid dtd token")
                    return
                token = match.group(1).lower()
                adv_ip = advertise_ip_getter()
                http_port = http_port_getter()
                # Safe canary DTD: references only this server's own HTTP marker URL.
                dtd_body = (
                    f'<!ENTITY % exfil SYSTEM "http://{adv_ip}:{http_port}/xxe/{token}?ok=1">\n'
                    "%exfil;\n"
                ).encode("utf-8")
                store.record(
                    {
                        "protocol": "http",
                        "token": token,
                        "path": path[:MAX_FIELD_LEN],
                        "query": parsed.query[:MAX_QUERY_LEN],
                        "method": self.command,
                        "peer": peer,
                        "dtd_served": True,
                    }
                )
                self._send_bytes(200, "application/xml-dtd", dtd_body)
                return

            body = self._read_bounded_body()
            headers_preview: dict[str, str] = {}
            for idx, (k, v) in enumerate(self.headers.items()):
                if idx >= MAX_HTTP_HEADERS_PREVIEW:
                    break
                headers_preview[str(k)[:64]] = str(v)[:128]
            token = extract_token(
                path,
                parsed.query,
                self.headers.get("Host"),
                self.headers.get("X-OAST-Token"),
                self.headers.get("User-Agent"),
                body,
            )
            store.record(
                {
                    "protocol": "http",
                    "token": token,
                    "path": path[:MAX_FIELD_LEN],
                    "query": parsed.query[:MAX_QUERY_LEN],
                    "method": self.command,
                    "headers_preview": headers_preview,
                    "peer": peer,
                }
            )
            self._send_bytes(200, "text/plain", b"SHADOWLENS_OAST_OK")

        do_GET = _handle
        do_HEAD = _handle
        do_POST = _handle
        do_PUT = _handle
        do_PATCH = _handle
        do_DELETE = _handle
        do_OPTIONS = _handle

    return _OastHTTPHandler


# ---------------------------------------------------------------------------
# Multi-protocol orchestrator
# ---------------------------------------------------------------------------


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        conn_sem: threading.BoundedSemaphore,
        executor: concurrent.futures.ThreadPoolExecutor,
    ) -> None:
        self._conn_sem = conn_sem
        self._executor = executor
        super().__init__(server_address, handler_cls)

    def _bounded_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            self.process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._conn_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            self._executor.submit(self._bounded_request_thread, request, client_address)
        except RuntimeError:
            self._conn_sem.release()
            self.shutdown_request(request)


class OastServer:
    """Runs all 5 OAST protocol listeners concurrently on a bounded worker pool."""

    def __init__(
        self,
        *,
        bind: str = "0.0.0.0",
        domain: str = "oast.shadowlens.internal",
        advertise_ip: str = "",
        dns_port: int = 5353,
        http_port: int = 8888,
        ldap_port: int = 1389,
        rmi_port: int = 1099,
        tcp_port: int = 2525,
        events_token: str = "",
        max_events: int = 2048,
        max_concurrent_conns: int = DEFAULT_MAX_CONCURRENT_CONNS,
    ) -> None:
        self.bind = bind
        self.domain = domain.rstrip(".").lower()
        self.advertise_ip = advertise_ip.strip() or _detect_advertise_ip()
        self._req_dns_port = int(dns_port)
        self._req_http_port = int(http_port)
        self._req_ldap_port = int(ldap_port)
        self._req_rmi_port = int(rmi_port)
        self._req_tcp_port = int(tcp_port)
        self.events_token = events_token
        self.store = EventStore(max_events=max_events)
        self._max_concurrent_conns = max(1, int(max_concurrent_conns))
        self._conn_sem = threading.BoundedSemaphore(self._max_concurrent_conns)
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None

        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._sockets: list[socket.socket] = []
        self._http_server: _ReusableThreadingHTTPServer | None = None

        self.dns_udp_port = 0
        self.dns_tcp_port = 0
        self.http_port = 0
        self.ldap_port = 0
        self.rmi_port = 0
        self.tcp_port = 0

    def _bind_tcp(self, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind, port))
        sock.listen(64)
        sock.settimeout(0.5)
        self._sockets.append(sock)
        return sock

    def _run_bounded_conn(
        self,
        handler: Callable[[socket.socket, Any], None],
        conn: socket.socket,
        addr: Any,
    ) -> None:
        try:
            handler(conn, addr)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self._conn_sem.release()

    def _accept_loop(
        self,
        sock: socket.socket,
        handler: Callable[[socket.socket, Any], None],
    ) -> None:
        while not self._stop_event.is_set():
            try:
                conn, addr = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            executor = self._executor
            if executor is None or not self._conn_sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                executor.submit(self._run_bounded_conn, handler, conn, addr)
            except RuntimeError:
                self._conn_sem.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def _dns_udp_loop(self, sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                data, addr = sock.recvfrom(MAX_DNS_PACKET_BYTES)
            except TimeoutError:
                continue
            except OSError:
                break
            resp = handle_dns_packet(
                data,
                domain=self.domain,
                advertise_ip=self.advertise_ip,
                peer=_format_peer(addr),
                transport="udp",
                store=self.store,
            )
            if resp:
                try:
                    sock.sendto(resp, addr)
                except OSError:
                    continue

    def _handle_dns_tcp_conn(self, conn: socket.socket, addr: Any) -> None:
        peer = _format_peer(addr)
        deadline = time.monotonic() + RMI_CONN_DEADLINE_S
        try:
            len_hdr = _recv_exact(conn, 2, deadline=deadline)
            if len(len_hdr) < 2:
                return
            (msg_len,) = struct.unpack("!H", len_hdr)
            if msg_len == 0 or msg_len > MAX_DNS_PACKET_BYTES:
                return
            payload = _recv_exact(conn, msg_len, deadline=deadline)
            if len(payload) < msg_len:
                return
            resp = handle_dns_packet(
                payload,
                domain=self.domain,
                advertise_ip=self.advertise_ip,
                peer=peer,
                transport="tcp",
                store=self.store,
            )
            if resp:
                _set_remaining_timeout(conn, deadline, 1.0)
                conn.sendall(struct.pack("!H", len(resp)) + resp)
        except (TimeoutError, OSError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_ldap_conn(self, conn: socket.socket, addr: Any) -> None:
        peer = _format_peer(addr)
        deadline = time.monotonic() + TCP_CONN_DEADLINE_S
        try:
            for _ in range(8):
                msg = _recv_ldap_message(conn, deadline=deadline)
                if msg is None:
                    break
                resp = handle_ldap_request(msg, peer=peer, store=self.store)
                if resp is None:
                    break
                _set_remaining_timeout(conn, deadline, 1.5)
                conn.sendall(resp)
        except (ValueError, TimeoutError, OSError):
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def start(self) -> None:
        try:
            self._executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=self._max_concurrent_conns,
                thread_name_prefix="oast-worker",
            )
            dns_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            dns_udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            dns_udp.bind((self.bind, self._req_dns_port))
            dns_udp.settimeout(0.5)
            self._sockets.append(dns_udp)
            self.dns_udp_port = int(dns_udp.getsockname()[1])

            dns_tcp_target = self._req_dns_port if self._req_dns_port != 0 else 0
            dns_tcp = self._bind_tcp(dns_tcp_target)
            self.dns_tcp_port = int(dns_tcp.getsockname()[1])

            ldap_sock = self._bind_tcp(self._req_ldap_port)
            self.ldap_port = int(ldap_sock.getsockname()[1])

            rmi_sock = self._bind_tcp(self._req_rmi_port)
            self.rmi_port = int(rmi_sock.getsockname()[1])

            tcp_sock = self._bind_tcp(self._req_tcp_port)
            self.tcp_port = int(tcp_sock.getsockname()[1])

            handler_cls = _make_http_handler(
                store=self.store,
                advertise_ip_getter=lambda: self.advertise_ip,
                http_port_getter=lambda: self.http_port,
                events_token=self.events_token,
            )
            self._http_server = _ReusableThreadingHTTPServer(
                (self.bind, self._req_http_port),
                handler_cls,
                conn_sem=self._conn_sem,
                executor=self._executor,
            )
            self.http_port = int(self._http_server.server_address[1])

            workers: list[tuple[str, Callable[..., None], tuple[Any, ...]]] = [
                ("oast-dns-udp", self._dns_udp_loop, (dns_udp,)),
                ("oast-dns-tcp", self._accept_loop, (dns_tcp, self._handle_dns_tcp_conn)),
                ("oast-ldap", self._accept_loop, (ldap_sock, self._handle_ldap_conn)),
                (
                    "oast-rmi",
                    self._accept_loop,
                    (rmi_sock, lambda c, a: _handle_rmi_conn(c, a, self.store)),
                ),
                (
                    "oast-smtp",
                    self._accept_loop,
                    (tcp_sock, lambda c, a: _handle_smtp_conn(c, a, self.domain, self.store)),
                ),
                ("oast-http", self._http_server.serve_forever, ()),
            ]
            for name, target, args in workers:
                t = threading.Thread(target=target, args=args, name=name, daemon=True)
                t.start()
                self._threads.append(t)
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        self._stop_event.set()
        if self._http_server is not None:
            try:
                self._http_server.shutdown()
            except Exception:
                pass
            try:
                self._http_server.server_close()
            except Exception:
                pass
            self._http_server = None
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()
        for t in self._threads:
            t.join(timeout=1.5)
        self._threads.clear()
        if self._executor is not None:
            self._executor.shutdown(wait=False, cancel_futures=True)
            self._executor = None

    def wait_forever(self) -> None:
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=0.5)


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ShadowLens isolated multi-protocol OAST server")
    parser.add_argument("--bind", default=os.environ.get("OAST_BIND", "0.0.0.0"))
    parser.add_argument(
        "--domain", default=os.environ.get("OAST_DOMAIN", "oast.shadowlens.internal")
    )
    parser.add_argument("--advertise-ip", default=os.environ.get("OAST_ADVERTISE_IP", ""))
    parser.add_argument(
        "--dns-port", type=int, default=int(os.environ.get("OAST_DNS_PORT", "5353"))
    )
    parser.add_argument(
        "--http-port", type=int, default=int(os.environ.get("OAST_HTTP_PORT", "8888"))
    )
    parser.add_argument(
        "--ldap-port", type=int, default=int(os.environ.get("OAST_LDAP_PORT", "1389"))
    )
    parser.add_argument(
        "--rmi-port", type=int, default=int(os.environ.get("OAST_RMI_PORT", "1099"))
    )
    parser.add_argument(
        "--tcp-port", type=int, default=int(os.environ.get("OAST_TCP_PORT", "2525"))
    )
    parser.add_argument("--events-token", default=os.environ.get("OAST_EVENTS_TOKEN", ""))
    parser.add_argument(
        "--max-events", type=int, default=int(os.environ.get("OAST_MAX_EVENTS", "2048"))
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    server = OastServer(
        bind=args.bind,
        domain=args.domain,
        advertise_ip=args.advertise_ip,
        dns_port=args.dns_port,
        http_port=args.http_port,
        ldap_port=args.ldap_port,
        rmi_port=args.rmi_port,
        tcp_port=args.tcp_port,
        events_token=args.events_token,
        max_events=args.max_events,
    )

    def _on_signal(_signum: int, _frame: Any) -> None:
        server._stop_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    server.start()
    sys.stdout.write(
        json.dumps(
            {
                "status": "listening",
                "advertise_ip": server.advertise_ip,
                "domain": server.domain,
                "dns_udp_port": server.dns_udp_port,
                "dns_tcp_port": server.dns_tcp_port,
                "http_port": server.http_port,
                "ldap_port": server.ldap_port,
                "rmi_port": server.rmi_port,
                "tcp_port": server.tcp_port,
            }
        )
        + "\n"
    )
    sys.stdout.flush()
    try:
        server.wait_forever()
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
