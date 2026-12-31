"""Unit and real-Docker internal-network integration tests for ShadowLens v31.0 OAST verifier."""

from __future__ import annotations

import importlib.util
import json
import re
import socket
import struct
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.services.audit_engine.oast_canary_server import (
    NOT_VERIFIED,
    TIER_A_LIVE_VERIFIED,
    OastProofArtifact,
    OastSession,
    send_probe_from_isolated_container,
    verify_blind_finding_with_oast,
)
from app.services.audit_engine.sandbox.client import create_docker_client

_OAST_SCRIPT_PATH = Path(__file__).resolve().parents[2] / "docker" / "sandbox" / "oast_server.py"


def _load_oast_module() -> Any:
    spec = importlib.util.spec_from_file_location("shadowlens_oast_server", _OAST_SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


oast_mod = _load_oast_module()


def _build_dns_query(qname: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    encoded = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in qname.strip(".").split(".")
    )
    return header + encoded + b"\x00" + struct.pack("!HH", qtype, 1)


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _build_ldap_bind(msg_id: int = 1, bind_dn: str = "") -> bytes:
    op = _ber_tlv(
        0x60,
        _ber_tlv(0x02, b"\x03") + _ber_tlv(0x04, bind_dn.encode("utf-8")) + _ber_tlv(0x80, b""),
    )
    return _ber_tlv(0x30, _ber_tlv(0x02, bytes([msg_id])) + op)


def _build_ldap_search(msg_id: int = 2, base_dn: str = "") -> bytes:
    op = _ber_tlv(
        0x63,
        _ber_tlv(0x04, base_dn.encode("utf-8"))
        + _ber_tlv(0x0A, b"\x00")
        + _ber_tlv(0x0A, b"\x00")
        + _ber_tlv(0x02, b"\x00")
        + _ber_tlv(0x02, b"\x00")
        + _ber_tlv(0x01, b"\x00")
        + _ber_tlv(0x87, b"objectClass")
        + _ber_tlv(0x30, b""),
    )
    return _ber_tlv(0x30, _ber_tlv(0x02, bytes([msg_id])) + op)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def _http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return int(resp.status), dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), dict(exc.headers.items()), exc.read()


# ---------------------------------------------------------------------------
# In-process unit tests for all 5 protocols & safety guards
# ---------------------------------------------------------------------------


def test_event_store_ring_buffer_and_strict_token_filter() -> None:
    store = oast_mod.EventStore(max_events=3)
    tok_a = "oast-0000000000000001"
    tok_b = "oast-0000000000000002"
    tok_c = "oast-0000000000000003"
    tok_d = "oast-0000000000000004"
    for tok in (tok_a, tok_b, tok_c, tok_d):
        store.record({"protocol": "http", "token": tok.upper()})

    assert len(store.query()) == 3
    assert store.query(tok_a) == []
    assert [e["token"] for e in store.query(tok_d)] == [tok_d]
    # Substring/prefix must never match.
    assert store.query("oast-000000000000") == []


def test_dns_compression_loop_and_truncated_packets() -> None:
    # Direct self-pointer at offset 12 -> 12
    self_loop = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xC0\x0C" + b"\x00\x01\x00\x01"
    with pytest.raises(ValueError):
        oast_mod.parse_dns_name(self_loop, 12)

    # 2-node cycle: 12 -> 14, 14 -> 12
    two_cycle = (
        struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0)
        + b"\xC0\x0E"
        + b"\xC0\x0C"
        + b"\x00\x01\x00\x01"
    )
    with pytest.raises(ValueError):
        oast_mod.parse_dns_name(two_cycle, 12)

    store = oast_mod.EventStore()
    assert (
        oast_mod.handle_dns_packet(
            self_loop,
            domain="oast.shadowlens.internal",
            advertise_ip="10.0.0.5",
            peer="1.2.3.4:1234",
            transport="udp",
            store=store,
        )
        is None
    )
    assert (
        oast_mod.handle_dns_packet(
            b"\x01\x02\x03",
            domain="oast.shadowlens.internal",
            advertise_ip="10.0.0.5",
            peer="1.2.3.4:1234",
            transport="udp",
            store=store,
        )
        is None
    )
    assert store.query() == []

    # Unrelated domain responds REFUSED (RCODE=5) and records no event.
    unrelated = _build_dns_query("example.org")
    resp = oast_mod.handle_dns_packet(
        unrelated,
        domain="oast.shadowlens.internal",
        advertise_ip="10.0.0.5",
        peer="1.2.3.4:1234",
        transport="udp",
        store=store,
    )
    assert resp is not None
    _txid, flags, _qd, ancount, _ns, _ar = struct.unpack_from("!HHHHHH", resp, 0)
    assert (flags & 0x000F) == 5
    assert ancount == 0
    assert store.query() == []


def test_ldap_ber_truncated_and_oversized_guards() -> None:
    for bad in (
        b"",
        b"\x30",
        b"\x30\x80\x00\x00",  # indefinite length
        b"\x30\xFF\x00\x00",  # reserved length byte
        b"\x30\x85\x00\x00\x00\x00\x01",  # >4 length octets
        b"\x30\x10\x02\x01\x01",  # truncated value
        b"\x30\x82\xFF\xFF" + b"\x00" * 16,  # length exceeds buffer
    ):
        with pytest.raises(ValueError):
            oast_mod.ber_read_tlv(bad, 0)


def test_inprocess_all_five_protocols_and_wrong_token_rejection() -> None:
    secret = "ctrl-secret-12345"
    server = oast_mod.OastServer(
        bind="127.0.0.1",
        domain="oast.shadowlens.internal",
        advertise_ip="127.0.0.1",
        dns_port=0,
        http_port=0,
        ldap_port=0,
        rmi_port=0,
        tcp_port=0,
        events_token=secret,
    )
    server.start()
    try:
        tok = "oast-1122334455667788"
        wrong_tok = "oast-deadbeefcafebabe"
        http_base = f"http://127.0.0.1:{server.http_port}"

        # Health endpoint
        status, _, body = _http_req(f"{http_base}/__oast/health")
        assert status == 200
        assert json.loads(body) == {"status": "ok"}

        # Events auth enforcement
        status, _, _ = _http_req(f"{http_base}/__oast/events?token={tok}")
        assert status == 401
        status, _, _ = _http_req(
            f"{http_base}/__oast/events?token={tok}",
            headers={"X-OAST-Control-Token": "wrong"},
        )
        assert status == 401

        # 1a. DNS UDP (mixed-case token)
        udp_q = _build_dns_query(f"{tok.upper()}.oast.shadowlens.internal", qtype=1, txid=0x4242)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(udp_q, ("127.0.0.1", server.dns_udp_port))
            udp_resp, _ = s.recvfrom(4096)
        txid, flags, _qd, ancount, _ns, _ar = struct.unpack_from("!HHHHHH", udp_resp, 0)
        assert txid == 0x4242
        assert (flags & 0x000F) == 0
        assert ancount == 1
        assert socket.inet_ntoa(udp_resp[-4:]) == "127.0.0.1"

        # 1b. DNS TCP
        tcp_q = _build_dns_query(f"{tok}.oast.shadowlens.internal", qtype=1, txid=0x5151)
        with socket.create_connection(("127.0.0.1", server.dns_tcp_port), timeout=2.0) as s:
            s.sendall(struct.pack("!H", len(tcp_q)) + tcp_q)
            (resp_len,) = struct.unpack("!H", _recv_exact(s, 2))
            tcp_resp = _recv_exact(s, resp_len)
        txid, flags, _qd, ancount, _ns, _ar = struct.unpack_from("!HHHHHH", tcp_resp, 0)
        assert txid == 0x5151
        assert ancount == 1

        # 2. HTTP SSRF + XXE DTD + HEAD + bad DTD rejection
        status, _, body = _http_req(f"{http_base}/ssrf/{tok}?x=1")
        assert status == 200
        assert body == b"SHADOWLENS_OAST_OK"

        status, _, body = _http_req(f"{http_base}/dtd/{tok}.dtd")
        assert status == 200
        dtd_text = body.decode("utf-8")
        assert "file://" not in dtd_text.lower()
        assert f"/xxe/{tok}?ok=1" in dtd_text

        status, _, _ = _http_req(f"{http_base}/dtd/not-a-valid-token.dtd")
        assert status == 400

        status, _, body = _http_req(f"{http_base}/ssrf/{wrong_tok}", method="HEAD")
        assert status == 200
        assert body == b""

        # 3. LDAP Bind + Search
        with socket.create_connection(("127.0.0.1", server.ldap_port), timeout=2.0) as s:
            s.sendall(_build_ldap_bind(msg_id=1, bind_dn=""))
            bind_resp = s.recv(1024)
            msg_id, op_tag, op_val = oast_mod.parse_ldap_message(bind_resp)
            assert msg_id == 1
            assert op_tag == 0x61
            rc_tag, rc_bytes, _ = oast_mod.ber_read_tlv(op_val, 0)
            assert rc_tag == 0x0A and rc_bytes == b"\x00"

            s.sendall(_build_ldap_search(msg_id=2, base_dn=f"cn={tok},dc=shadowlens"))
            search_resp = s.recv(1024)
            msg_id, op_tag, op_val = oast_mod.parse_ldap_message(search_resp)
            assert msg_id == 2
            assert op_tag == 0x65
            rc_tag, rc_bytes, _ = oast_mod.ber_read_tlv(op_val, 0)
            assert rc_tag == 0x0A and rc_bytes == b"\x00"

        # 4. RMI JRMI handshake + non-JRMI rejection
        with socket.create_connection(("127.0.0.1", server.rmi_port), timeout=2.0) as s:
            s.settimeout(2.0)
            s.sendall(b"JRMI\x00\x02\x4b")
            ack = _recv_exact(s, 1)
            assert ack == b"\x4e"
            (ip_len,) = struct.unpack("!H", _recv_exact(s, 2))
            ip_s = _recv_exact(s, ip_len).decode("ascii")
            (peer_port,) = struct.unpack("!I", _recv_exact(s, 4))
            assert ip_s == "127.0.0.1"
            assert peer_port > 0
            s.sendall(f"lookup:{tok}".encode("ascii"))

        with socket.create_connection(("127.0.0.1", server.rmi_port), timeout=2.0) as s:
            s.settimeout(1.0)
            s.sendall(b"NOPE123")
            assert s.recv(16) == b""

        # 5. Raw TCP / SMTP
        with socket.create_connection(("127.0.0.1", server.tcp_port), timeout=2.0) as s:
            s.settimeout(2.0)
            banner = s.recv(256).decode("ascii")
            assert banner.startswith("220 oast.shadowlens.internal ESMTP")
            s.sendall(b"EHLO probe.local\r\n")
            assert s.recv(256).startswith(b"250 OK")
            s.sendall(b"MAIL FROM:<probe@local>\r\n")
            assert s.recv(256).startswith(b"250 OK")
            s.sendall(f"RCPT TO:<{tok}@oast.shadowlens.internal>\r\n".encode("ascii"))
            assert s.recv(256).startswith(b"250 OK")
            s.sendall(b"DATA\r\n")
            assert s.recv(256).startswith(b"354 ")
            s.sendall(b"hello\r\n.\r\n")
            assert s.recv(256).startswith(b"250 OK")
            s.sendall(b"QUIT\r\n")
            assert s.recv(256).startswith(b"221 ")

        # Fetch recorded events for tok (strictly excludes wrong_tok!)
        status, _, body = _http_req(
            f"{http_base}/__oast/events?token={tok}",
            headers={"X-OAST-Control-Token": secret},
        )
        assert status == 200
        events = json.loads(body)
        assert all(ev["token"] == tok for ev in events)
        protocols = {ev["protocol"] for ev in events}
        assert protocols == {"dns", "http", "ldap", "rmi", "tcp_smtp"}
        assert any(ev.get("transport") == "udp" for ev in events if ev["protocol"] == "dns")
        assert any(ev.get("transport") == "tcp" for ev in events if ev["protocol"] == "dns")
        assert any(ev.get("dtd_served") is True for ev in events if ev["protocol"] == "http")

        # Never-triggered token returns empty array even though other tokens hit all 5 protocols.
        status, _, body = _http_req(
            f"{http_base}/__oast/events?token=oast-9999999999999999",
            headers={"X-OAST-Control-Token": secret},
        )
        assert status == 200
        assert json.loads(body) == []
    finally:
        server.stop()


def test_oast_session_rejects_non_internal_network_and_bad_inputs() -> None:
    fake_net = MagicMock()
    fake_net.attrs = {"Internal": False}
    fake_client = MagicMock()
    fake_client.networks.get.return_value = fake_net

    session = OastSession(
        network_name="bridge",
        docker_client_factory=lambda: fake_client,
    )
    with pytest.raises(RuntimeError, match="non-internal"):
        session.start()
    fake_client.containers.create.assert_not_called()

    with pytest.raises(ValueError, match="Unsupported blind vuln_kind"):
        verify_blind_finding_with_oast("sqli", lambda _urls: None)

    art = OastProofArtifact(
        verified=True,
        tier=TIER_A_LIVE_VERIFIED,
        vuln_kind="blind_ssrf",
        token="oast-0123456789abcdef",
        protocols_observed=["http"],
        events=[{"protocol": "http"}],
        hit_count=1,
        elapsed_ms=12.5,
        network_isolated=True,
    )
    assert art.to_dict()["tier"] == TIER_A_LIVE_VERIFIED
    assert art.to_dict()["network_isolated"] is True

    fake_session = SimpleNamespace(_server_ip="172.20.0.2", domain="oast.shadowlens.internal")
    with pytest.raises(ValueError, match="Invalid OAST token"):
        OastSession.payload_urls(fake_session, "bad-token")  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Real-Docker internal=True live integration tests
# ---------------------------------------------------------------------------


def _docker_managed_counts() -> tuple[int, int]:
    client = create_docker_client(timeout=10)
    try:
        containers = client.containers.list(
            all=True, filters={"label": "shadowlens.managed=true"}
        )
        networks = client.networks.list(filters={"label": "shadowlens.managed=true"})
        return len(containers), len(networks)
    finally:
        client.close()


@pytest.fixture(scope="module")
def live_oast_session() -> Any:
    before_c, before_n = _docker_managed_counts()
    assert (before_c, before_n) == (0, 0), (
        f"Expected clean Docker state before live OAST tests, got {before_c}/{before_n}"
    )
    session = OastSession()
    session.start()
    try:
        yield session
    finally:
        session.stop()
        after_c, after_n = _docker_managed_counts()
        assert (after_c, after_n) == (0, 0), (
            f"Leaked managed Docker resources: containers={after_c}, networks={after_n}"
        )


def test_live_oast_container_hardening_invariants(live_oast_session: OastSession) -> None:
    client = create_docker_client(timeout=10)
    try:
        container = live_oast_session._container
        container.reload()
        host_cfg = container.attrs["HostConfig"]
        assert host_cfg["ReadonlyRootfs"] is True
        assert host_cfg["CapDrop"] == ["ALL"]
        assert "no-new-privileges:true" in (host_cfg.get("SecurityOpt") or [])
        assert not (container.attrs.get("NetworkSettings", {}).get("Ports") or {})

        net = client.networks.get(live_oast_session.network_name)
        net.reload()
        assert net.attrs["Internal"] is True
    finally:
        client.close()


def test_live_blind_ssrf_verified(live_oast_session: OastSession) -> None:
    def _trigger(urls: dict[str, Any]) -> None:
        script = (
            "import urllib.request; "
            f"body = urllib.request.urlopen({urls['http_url']!r}, timeout=3).read(); "
            "assert body == b'SHADOWLENS_OAST_OK'"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    art = verify_blind_finding_with_oast(
        "blind_ssrf", _trigger, session=live_oast_session, timeout_s=4.0
    )
    assert art.verified is True
    assert art.tier == TIER_A_LIVE_VERIFIED
    assert art.protocols_observed == ["http"]
    assert art.network_isolated is True
    assert art.hit_count >= 1


def test_live_blind_dns_verified(live_oast_session: OastSession) -> None:
    def _trigger(urls: dict[str, Any]) -> None:
        script = (
            "import socket, struct; "
            f"qname = {urls['dns_host']!r}; "
            f"target = ({urls['server_ip']!r}, {int(urls['dns_port'])}); "
            "labels = b''.join(bytes([len(p)]) + p.encode() for p in qname.split('.')) + b'\\x00'; "
            "pkt = struct.pack('!HHHHHH', 0x3344, 0x0100, 1, 0, 0, 0) + labels + struct.pack('!HH', 1, 1); "
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); "
            "s.sendto(pkt, target); resp, _ = s.recvfrom(4096); s.close(); "
            "assert struct.unpack_from('!H', resp, 6)[0] == 1; "
            f"assert socket.inet_ntoa(resp[-4:]) == {urls['server_ip']!r}"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    art = verify_blind_finding_with_oast(
        "blind_rce", _trigger, session=live_oast_session, timeout_s=4.0
    )
    assert art.verified is True
    assert art.tier == TIER_A_LIVE_VERIFIED
    assert art.protocols_observed == ["dns"]
    assert art.events[0]["qname"] == f"{art.token}.oast.shadowlens.internal"


def test_live_blind_xxe_dtd_and_callback_verified(live_oast_session: OastSession) -> None:
    def _trigger(urls: dict[str, Any]) -> None:
        script = (
            "import re, urllib.request; "
            f"dtd = urllib.request.urlopen({urls['xxe_dtd_url']!r}, timeout=3).read().decode('utf-8'); "
            "assert 'file://' not in dtd.lower(); "
            "m = re.search(r'SYSTEM \"(http://[^\"]+)\"', dtd); "
            "assert m is not None, dtd; "
            "body = urllib.request.urlopen(m.group(1), timeout=3).read(); "
            "assert body == b'SHADOWLENS_OAST_OK'"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    art = verify_blind_finding_with_oast(
        "blind_xxe", _trigger, session=live_oast_session, timeout_s=4.0, min_events=2
    )
    assert art.verified is True
    assert art.tier == TIER_A_LIVE_VERIFIED
    assert art.protocols_observed == ["http"]
    assert art.hit_count == 2
    assert any(ev.get("dtd_served") is True for ev in art.events)
    assert any(ev.get("path") == f"/xxe/{art.token}" for ev in art.events)


def test_live_blind_ldap_jndi_verified(live_oast_session: OastSession) -> None:
    def _trigger(urls: dict[str, Any]) -> None:
        bind_hex = _build_ldap_bind(1, "").hex()
        search_hex = _build_ldap_search(2, f"uid={urls['token']},ou=users").hex()
        script = (
            "import socket; "
            f"s = socket.create_connection(({urls['server_ip']!r}, {int(urls['ldap_port'])}), timeout=3); "
            f"s.sendall(bytes.fromhex({bind_hex!r})); "
            "r1 = s.recv(1024); assert r1 and 0x61 in r1; "
            f"s.sendall(bytes.fromhex({search_hex!r})); "
            "r2 = s.recv(1024); assert r2 and 0x65 in r2; "
            "s.close()"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    art = verify_blind_finding_with_oast(
        "blind_jndi", _trigger, session=live_oast_session, timeout_s=4.0
    )
    assert art.verified is True
    assert art.tier == TIER_A_LIVE_VERIFIED
    assert art.protocols_observed == ["ldap"]
    assert art.token in art.events[0]["base_dn"]


def test_live_blind_rmi_and_smtp_verified(live_oast_session: OastSession) -> None:
    def _trigger_rmi(urls: dict[str, Any]) -> None:
        script = (
            "import socket, struct; "
            f"s = socket.create_connection(({urls['server_ip']!r}, {int(urls['rmi_port'])}), timeout=3); "
            "s.sendall(b'JRMI\\x00\\x02\\x4b'); "
            "ack = s.recv(1); assert ack == b'\\x4e'; "
            "n = struct.unpack('!H', s.recv(2))[0]; "
            "s.recv(n + 4); "
            f"s.sendall(b'probe:{urls['token']}'); "
            "s.close()"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    rmi_art = verify_blind_finding_with_oast(
        "blind_rmi", _trigger_rmi, session=live_oast_session, timeout_s=4.0
    )
    assert rmi_art.verified is True
    assert rmi_art.tier == TIER_A_LIVE_VERIFIED
    assert rmi_art.protocols_observed == ["rmi"]

    def _trigger_smtp(urls: dict[str, Any]) -> None:
        script = (
            "import socket; "
            f"s = socket.create_connection(({urls['server_ip']!r}, {int(urls['tcp_port'])}), timeout=3); "
            "assert s.recv(256).startswith(b'220 '); "
            "s.sendall(b'EHLO probe.internal\\r\\n'); assert s.recv(256).startswith(b'250 '); "
            f"s.sendall(b'RCPT TO:<{urls['token']}@oast.shadowlens.internal>\\r\\n'); "
            "assert s.recv(256).startswith(b'250 '); "
            "s.sendall(b'QUIT\\r\\n'); assert s.recv(256).startswith(b'221 '); "
            "s.close()"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    smtp_art = verify_blind_finding_with_oast(
        "blind_smtp", _trigger_smtp, session=live_oast_session, timeout_s=4.0
    )
    assert smtp_art.verified is True
    assert smtp_art.tier == TIER_A_LIVE_VERIFIED
    assert smtp_art.protocols_observed == ["tcp_smtp"]


def test_live_negative_controls_no_trigger_and_wrong_token(
    live_oast_session: OastSession,
) -> None:
    no_trigger = verify_blind_finding_with_oast(
        "blind_ssrf", lambda _urls: None, session=live_oast_session, timeout_s=0.6
    )
    assert no_trigger.verified is False
    assert no_trigger.tier == NOT_VERIFIED
    assert no_trigger.hit_count == 0

    def _wrong_token_trigger(urls: dict[str, Any]) -> None:
        wrong_url = re.sub(r"oast-[0-9a-f]+", "oast-0000000000000000", urls["http_url"])
        script = (
            "import urllib.request; "
            f"urllib.request.urlopen({wrong_url!r}, timeout=3).read()"
        )
        rc, _out, err = send_probe_from_isolated_container(live_oast_session, script)
        assert rc == 0, err

    wrong = verify_blind_finding_with_oast(
        "blind_ssrf", _wrong_token_trigger, session=live_oast_session, timeout_s=0.8
    )
    assert wrong.verified is False
    assert wrong.tier == NOT_VERIFIED
    assert wrong.hit_count == 0
    assert wrong.protocols_observed == []


def test_live_auto_managed_session_cleanup() -> None:
    before = _docker_managed_counts()
    art = verify_blind_finding_with_oast("blind_ldap", lambda _urls: None, timeout_s=0.4)
    assert art.verified is False
    assert art.tier == NOT_VERIFIED
    assert art.network_isolated is True
    assert _docker_managed_counts() == before
