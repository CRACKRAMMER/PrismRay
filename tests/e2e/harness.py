# SPDX-License-Identifier: MPL-2.0
"""Reusable E2E test harness: ephemeral TLS PKI, mock SOCKS5 proxy nodes, HTTP Range server, and real PrismRayStack."""

from __future__ import annotations

import hashlib
import http.cookiejar
import http.server
import json
import os
import pathlib
import select
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable


REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PROBE_DOMAIN = "probe.prismray.test"
PROBE_URL = f"https://{PROBE_DOMAIN}/generate_204"
DOWNLOAD_DOMAIN = "download.prismray.test"
CUSTOM_DOMAIN = "custom.prismray.test"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def resolve_server_binary() -> pathlib.Path:
    env = os.environ.get("PRISMRAY_TEST_BINARY", "").strip()
    if env:
        p = pathlib.Path(env).resolve()
        if p.is_file():
            return p
        raise FileNotFoundError(f"PRISMRAY_TEST_BINARY not found: {p}")
    for candidate in (
        REPO_ROOT / "target" / "release" / "prismray-server",
        REPO_ROOT / "target" / "debug" / "prismray-server",
    ):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "prismray-server binary not found; build with `cargo build --release --locked -p prismray-server` "
        "or set PRISMRAY_TEST_BINARY"
    )


def resolve_singbox_binary() -> pathlib.Path:
    for key in ("PRISMRAY_SINGBOX_BINARY", "SINGBOX_TEST_BINARY"):
        val = os.environ.get(key, "").strip()
        if val:
            p = pathlib.Path(val).resolve()
            if p.is_file():
                return p
            raise FileNotFoundError(f"{key} not found: {p}")
    default_bin = pathlib.Path("/tmp/prismray-singbox-check")
    if default_bin.is_file():
        return default_bin
    raise FileNotFoundError(
        "Unified sing-box binary not found at /tmp/prismray-singbox-check; set PRISMRAY_SINGBOX_BINARY"
    )


class TestPKI:
    """Generates an ephemeral self-signed CA+leaf certificate for probe.prismray.test."""

    def __init__(self, directory: pathlib.Path) -> None:
        self.cert_path = directory / "test-probe-ca.pem"
        self.key_path = directory / "test-probe-key.pem"
        openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("openssl binary required for E2E TLS probe certificate generation")
        cmd = [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(self.key_path),
            "-out",
            str(self.cert_path),
            "-days",
            "2",
            "-subj",
            f"/CN={PROBE_DOMAIN}",
            "-addext",
            f"subjectAltName=DNS:{PROBE_DOMAIN}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
            "-addext",
            "extendedKeyUsage=serverAuth",
        ]
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.server_ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_ssl_ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))

        # Local TLS 204 responder so both SOCKS5 and TLS-in-TLS HTTPS proxy tunnels relay cleanly.
        class _Probe204Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: ARG002
                pass

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        self.https_204_port = find_free_port()
        self._probe_httpd = _ThreadingHTTPServer(("127.0.0.1", self.https_204_port), _Probe204Handler)
        self._probe_httpd.socket = self.server_ssl_ctx.wrap_socket(
            self._probe_httpd.socket, server_side=True
        )
        self._probe_thread = threading.Thread(target=self._probe_httpd.serve_forever, daemon=True)
        self._probe_thread.start()

    def close(self) -> None:
        self._probe_httpd.shutdown()
        self._probe_httpd.server_close()
        self._probe_thread.join(timeout=3)


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class RangeDownloadServer:
    """Deterministic local HTTP server supporting Range requests and identity echo."""

    def __init__(self, name: str = "origin", payload_size: int = 1024 * 1024) -> None:
        self.name = name
        # Deterministic pseudo-random-like byte pattern (fast to generate, non-repeating chunks)
        block = hashlib.sha256(f"prismray-e2e-{name}".encode()).digest()
        chunks = []
        counter = 0
        total = 0
        while total < payload_size:
            h = hashlib.sha256(block + struct.pack(">I", counter)).digest()
            chunks.append(h)
            total += len(h)
            counter += 1
        self.payload = b"".join(chunks)[:payload_size]
        self.sha256 = hashlib.sha256(self.payload).hexdigest()
        self.port = find_free_port()
        self._lock = threading.Lock()
        self.request_count = 0

        server_ref = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: ARG002
                pass

            def do_GET(self) -> None:  # noqa: N802
                with server_ref._lock:
                    server_ref.request_count += 1
                if self.path == "/204":
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                if self.path.startswith("/keepalive"):
                    body = json.dumps(
                        {
                            "server": server_ref.name,
                            "path": self.path,
                            "host": self.headers.get("Host", ""),
                            "seq": server_ref.request_count,
                        }
                    ).encode()
                    self.close_connection = False
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(body)
                    self.wfile.flush()
                    return
                if self.path.startswith("/whoami"):
                    body = json.dumps(
                        {
                            "server": server_ref.name,
                            "path": self.path,
                            "host": self.headers.get("Host", ""),
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/file"):
                    data = server_ref.payload
                    total_len = len(data)
                    range_hdr = self.headers.get("Range")
                    if range_hdr and range_hdr.startswith("bytes="):
                        spec = range_hdr[len("bytes=") :].split(",", 1)[0].strip()
                        start_s, _, end_s = spec.partition("-")
                        start = int(start_s) if start_s else 0
                        end = int(end_s) if end_s else total_len - 1
                        end = min(end, total_len - 1)
                        if start < 0 or start > end or start >= total_len:
                            self.send_response(416)
                            self.send_header("Content-Range", f"bytes */{total_len}")
                            self.send_header("Content-Length", "0")
                            self.send_header("Connection", "close")
                            self.end_headers()
                            return
                        chunk = data[start : end + 1]
                        self.send_response(206)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Accept-Ranges", "bytes")
                        self.send_header("Content-Range", f"bytes {start}-{end}/{total_len}")
                        self.send_header("Content-Length", str(len(chunk)))
                        self.send_header("X-PrismRay-Server", server_ref.name)
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(chunk)
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total_len))
                    self.send_header("X-PrismRay-Server", server_ref.name)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

        self._httpd = _ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        part = sock.recv(remaining)
        if not part:
            raise EOFError("unexpected EOF on socket")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


class MockProxyNode:
    """Programmable local SOCKS5 or HTTPS proxy node with live fault injection and per-host telemetry."""

    def __init__(
        self,
        node_id: str,
        *,
        pki: TestPKI,
        host_map: dict[str, tuple[str, int]] | None = None,
        mode: str = "healthy",
        delay_ms: int = 0,
        tls_proxy: bool = False,
    ) -> None:
        self.node_id = node_id
        self.pki = pki
        self.host_map: dict[str, tuple[str, int]] = dict(host_map or {})
        self.tls_proxy = tls_proxy
        self._lock = threading.Lock()
        self._mode = mode
        self._delay_ms = delay_ms
        self._fail_after_bytes = 0
        self._stop_event = threading.Event()
        self._active_sockets: set[socket.socket] = set()

        self.total_connects = 0
        self.successful_connects = 0
        self.probe_connects = 0
        self.probe_completed = 0
        self.host_connects: dict[str, int] = {}
        self.bytes_relayed = 0

        self._listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen_sock.bind(("127.0.0.1", 0))
        self.port = int(self._listen_sock.getsockname()[1])
        self._listen_sock.listen(128)
        self._listen_sock.settimeout(0.2)
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def set_mode(self, mode: str, *, delay_ms: int = 0, fail_after_bytes: int = 0) -> None:
        with self._lock:
            self._mode = mode
            self._delay_ms = delay_ms
            self._fail_after_bytes = fail_after_bytes

    def get_mode(self) -> tuple[str, int, int]:
        with self._lock:
            return self._mode, self._delay_ms, self._fail_after_bytes

    def reset_stats(self) -> None:
        with self._lock:
            self.total_connects = 0
            self.successful_connects = 0
            self.probe_connects = 0
            self.probe_completed = 0
            self.host_connects.clear()
            self.bytes_relayed = 0

    def snapshot_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "total_connects": self.total_connects,
                "successful_connects": self.successful_connects,
                "probe_connects": self.probe_connects,
                "probe_completed": self.probe_completed,
                "host_connects": dict(self.host_connects),
                "bytes_relayed": self.bytes_relayed,
            }

    def as_prismray_node(self, name: str | None = None) -> dict[str, Any]:
        if self.tls_proxy:
            return {
                "id": self.node_id,
                "name": name or self.node_id,
                "protocol": "http",
                "address": "127.0.0.1",
                "port": self.port,
                "security": "tls",
                "sni": PROBE_DOMAIN,
                "allow_insecure": True,
                "network": "tcp",
            }
        return {
            "id": self.node_id,
            "name": name or self.node_id,
            "protocol": "socks",
            "address": "127.0.0.1",
            "port": self.port,
            "network": "tcp",
        }

    def _track(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_sockets.add(sock)

    def _untrack(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_sockets.discard(sock)

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                client, _ = self._listen_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()

    def _send_rst(self, sock: socket.socket) -> None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def _handle_client(self, client: socket.socket) -> None:
        self._track(client)
        upstream: socket.socket | None = None
        try:
            with self._lock:
                self.total_connects += 1
            mode, delay_ms, fail_after_bytes = self.get_mode()

            if mode == "reset":
                self._send_rst(client)
                return

            if mode == "blackhole":
                # Hold socket open silently without completing SOCKS5 handshake so sing-box hits timeout.
                self._stop_event.wait(timeout=30.0)
                return

            if delay_ms > 0:
                if self._stop_event.wait(timeout=delay_ms / 1000.0):
                    return

            client.settimeout(10.0)
            active_conn: socket.socket = client
            if self.tls_proxy:
                active_conn = self.pki.server_ssl_ctx.wrap_socket(client, server_side=True)
                active_conn.settimeout(10.0)
                req_buf = b""
                while b"\r\n\r\n" not in req_buf and len(req_buf) < 16384:
                    part = active_conn.recv(4096)
                    if not part:
                        return
                    req_buf += part
                sep = req_buf.find(b"\r\n\r\n")
                if sep < 0:
                    return
                first_line = req_buf[:sep].split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
                parts = first_line.split(" ")
                if len(parts) < 2 or parts[0].upper() != "CONNECT":
                    active_conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                    return
                authority = parts[1].strip()
                if ":" in authority:
                    dst_host, p_str = authority.rsplit(":", 1)
                    dst_port = int(p_str)
                else:
                    dst_host, dst_port = authority, 443
                host_lower = dst_host.lower().strip("[]").rstrip(".")
                buffered_after_connect = req_buf[sep + 4 :]

                mode, _, fail_after_bytes = self.get_mode()
                if mode == "blackhole":
                    self._stop_event.wait(timeout=30.0)
                    return
                if mode == "reset":
                    self._send_rst(active_conn)
                    return

                if host_lower == PROBE_DOMAIN and dst_port == 443:
                    with self._lock:
                        self.probe_connects += 1
                    target = ("127.0.0.1", self.pki.https_204_port)
                elif host_lower in self.host_map:
                    target = self.host_map[host_lower]
                else:
                    active_conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    return
                upstream = socket.create_connection(target, timeout=5.0)
                self._track(upstream)
                with self._lock:
                    self.successful_connects += 1
                    if host_lower != PROBE_DOMAIN:
                        self.host_connects[host_lower] = self.host_connects.get(host_lower, 0) + 1
                active_conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if buffered_after_connect:
                    upstream.sendall(buffered_after_connect)

                # Relay using blocking threads for TLS socket safety
                def pump(src: socket.socket, dst: socket.socket, to_client: bool) -> None:
                    sent = 0
                    try:
                        while not self._stop_event.is_set():
                            try:
                                data = src.recv(32768)
                            except socket.timeout:
                                continue
                            except OSError:
                                break
                            if not data:
                                break
                            if to_client and mode == "drop_mid_transfer" and fail_after_bytes > 0:
                                allow = max(0, fail_after_bytes - sent)
                                if allow > 0:
                                    dst.sendall(data[:allow])
                                    sent += min(len(data), allow)
                                self._send_rst(dst)
                                break
                            dst.sendall(data)
                            with self._lock:
                                self.bytes_relayed += len(data)
                            if to_client:
                                sent += len(data)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                active_conn.settimeout(0.5)
                upstream.settimeout(0.5)
                t_up = threading.Thread(target=pump, args=(active_conn, upstream, False), daemon=True)
                t_up.start()
                pump(upstream, active_conn, True)
                t_up.join(timeout=2.0)
                if host_lower == PROBE_DOMAIN and dst_port == 443:
                    with self._lock:
                        self.probe_completed += 1
                try:
                    active_conn.close()
                except OSError:
                    pass
                return

            # SOCKS5 greeting
            header = _recv_exact(client, 2)
            if header[0] != 0x05:
                return
            nmethods = header[1]
            _recv_exact(client, nmethods)
            client.sendall(b"\x05\x00")

            # SOCKS5 CONNECT request
            req_hdr = _recv_exact(client, 4)
            if req_hdr[0] != 0x05 or req_hdr[1] != 0x01:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = req_hdr[3]
            if atyp == 0x01:
                dst_host = socket.inet_ntoa(_recv_exact(client, 4))
            elif atyp == 0x03:
                dlen = _recv_exact(client, 1)[0]
                dst_host = _recv_exact(client, dlen).decode("utf-8", errors="replace")
            elif atyp == 0x04:
                dst_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
            else:
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dst_port = struct.unpack(">H", _recv_exact(client, 2))[0]
            host_lower = dst_host.lower().rstrip(".")

            # Re-check mode in case it toggled mid-handshake
            mode, _, fail_after_bytes = self.get_mode()
            if mode == "blackhole":
                self._stop_event.wait(timeout=30.0)
                return
            if mode == "reset":
                self._send_rst(client)
                return

            # Virtual HTTPS 204 health-probe endpoint (zero external network dependency)
            if host_lower == PROBE_DOMAIN and dst_port == 443:
                with self._lock:
                    self.probe_connects += 1
                    self.successful_connects += 1
                client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                tls_conn = self.pki.server_ssl_ctx.wrap_socket(client, server_side=True)
                try:
                    tls_conn.settimeout(5.0)
                    buf = b""
                    while b"\r\n\r\n" not in buf and len(buf) < 8192:
                        chunk = tls_conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    tls_conn.sendall(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    with self._lock:
                        self.probe_completed += 1
                finally:
                    try:
                        tls_conn.close()
                    except OSError:
                        pass
                return

            if host_lower not in self.host_map:
                client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            target = self.host_map[host_lower]
            upstream = socket.create_connection(target, timeout=5.0)
            self._track(upstream)
            with self._lock:
                self.successful_connects += 1
                self.host_connects[host_lower] = self.host_connects.get(host_lower, 0) + 1
            client.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            # Bidirectional relay
            client.setblocking(False)
            upstream.setblocking(False)
            sent_to_client = 0
            sockets = [client, upstream]
            while not self._stop_event.is_set():
                rlist, _, _ = select.select(sockets, [], [], 0.25)
                if not rlist:
                    continue
                for s in rlist:
                    try:
                        data = s.recv(32768)
                    except OSError:
                        data = b""
                    if not data:
                        return
                    peer = upstream if s is client else client
                    if peer is client and mode == "drop_mid_transfer" and fail_after_bytes > 0:
                        allow = max(0, fail_after_bytes - sent_to_client)
                        if allow > 0:
                            peer.sendall(data[:allow])
                            sent_to_client += min(len(data), allow)
                        self._send_rst(client)
                        return
                    peer.sendall(data)
                    with self._lock:
                        self.bytes_relayed += len(data)
                    if peer is client:
                        sent_to_client += len(data)
        except Exception:
            pass
        finally:
            self._untrack(client)
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                self._untrack(upstream)
                try:
                    upstream.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stop_event.set()
        try:
            self._listen_sock.close()
        except OSError:
            pass
        with self._lock:
            socks = list(self._active_sockets)
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=3)


def socks5_http_get(
    proxy_port: int,
    host: str,
    port: int,
    path: str = "/",
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    """Perform an HTTP/1.1 GET through a SOCKS5h proxy (domain passed remotely)."""
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 greeting rejected: {greeting!r}")

        host_bytes = host.encode("utf-8")
        req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack(">H", port)
        sock.sendall(req)
        rep = _recv_exact(sock, 4)
        if len(rep) < 4 or rep[1] != 0x00:
            raise RuntimeError(f"SOCKS5 CONNECT failed with code {rep[1] if len(rep) > 1 else -1}")
        atyp = rep[3]
        if atyp == 0x01:
            _recv_exact(sock, 6)
        elif atyp == 0x03:
            alen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, alen + 2)
        elif atyp == 0x04:
            _recv_exact(sock, 18)

        req_lines = [f"GET {path} HTTP/1.1", f"Host: {host}:{port}", "Connection: close"]
        for k, v in (headers or {}).items():
            req_lines.append(f"{k}: {v}")
        sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8"))

        raw = bytearray()
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if raw:
                    break
                raise
            if not chunk:
                break
            raw.extend(chunk)
        sep = raw.find(b"\r\n\r\n")
        if sep < 0:
            raise RuntimeError(f"Malformed HTTP response ({len(raw)} bytes)")
        head_text = bytes(raw[:sep]).decode("latin-1")
        body = bytes(raw[sep + 4 :])
        lines = head_text.split("\r\n")
        status_code = int(lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        if "content-length" in resp_headers:
            expected_len = int(resp_headers["content-length"])
            body = body[:expected_len]
        return status_code, resp_headers, body
    finally:
        try:
            sock.close()
        except OSError:
            pass


class Socks5KeepAliveClient:
    """Persistent HTTP/1.1 keep-alive client over a single SOCKS5h tunnel socket."""

    def __init__(self, proxy_port: int, host: str, port: int, *, timeout: float = 10.0) -> None:
        self.proxy_port = proxy_port
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._buf = bytearray()

    def __enter__(self) -> "Socks5KeepAliveClient":
        sock = socket.create_connection(("127.0.0.1", self.proxy_port), timeout=self.timeout)
        try:
            sock.settimeout(self.timeout)
            sock.sendall(b"\x05\x01\x00")
            greeting = _recv_exact(sock, 2)
            if greeting != b"\x05\x00":
                raise RuntimeError(f"SOCKS5 greeting rejected: {greeting!r}")
            host_bytes = self.host.encode("utf-8")
            req = b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + struct.pack(">H", self.port)
            sock.sendall(req)
            rep = _recv_exact(sock, 4)
            if len(rep) < 4 or rep[1] != 0x00:
                raise RuntimeError(f"SOCKS5 CONNECT failed with code {rep[1] if len(rep) > 1 else -1}")
            atyp = rep[3]
            if atyp == 0x01:
                _recv_exact(sock, 6)
            elif atyp == 0x03:
                alen = _recv_exact(sock, 1)[0]
                _recv_exact(sock, alen + 2)
            elif atyp == 0x04:
                _recv_exact(sock, 18)
            self.sock = sock
            return self
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

    def get(self, path: str = "/keepalive", *, timeout: float | None = None) -> tuple[int, dict[str, str], bytes]:
        if self.sock is None:
            raise RuntimeError("Socks5KeepAliveClient is not connected")
        self.sock.settimeout(timeout if timeout is not None else self.timeout)
        req_text = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        )
        self.sock.sendall(req_text.encode("utf-8"))
        while b"\r\n\r\n" not in self._buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("keep-alive connection closed before response headers")
            self._buf.extend(chunk)
        sep = self._buf.find(b"\r\n\r\n")
        head_text = bytes(self._buf[:sep]).decode("latin-1")
        del self._buf[: sep + 4]
        lines = head_text.split("\r\n")
        status_code = int(lines[0].split(" ", 2)[1])
        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                resp_headers[k.strip().lower()] = v.strip()
        content_len = int(resp_headers.get("content-length", "0"))
        while len(self._buf) < content_len:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("keep-alive connection closed before response body completed")
            self._buf.extend(chunk)
        body = bytes(self._buf[:content_len])
        del self._buf[:content_len]
        return status_code, resp_headers, body

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def wait_until(predicate: Callable[[], Any], *, timeout: float = 15.0, interval: float = 0.25) -> Any:
    deadline = time.monotonic() + timeout
    last_val = None
    while time.monotonic() < deadline:
        last_val = predicate()
        if last_val:
            return last_val
        time.sleep(interval)
    return last_val


class PrismRayStack:
    """Context manager running real prismray-server (--desktop) + real unified sing-box in an isolated tempdir."""

    def __init__(
        self,
        *,
        with_pki: bool = True,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.server_bin = resolve_server_binary()
        self.singbox_bin = resolve_singbox_binary()
        self.with_pki = with_pki
        self.extra_env = dict(extra_env or {})

        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.workdir: pathlib.Path | None = None
        self.pki: TestPKI | None = None
        self.process: subprocess.Popen[str] | None = None
        self.endpoint = ""
        self.token = ""
        self.mixed_port = 0
        self.clash_api_port = 0
        self._stderr_path: pathlib.Path | None = None
        self._stderr_file: Any = None
        self._spawn_env: dict[str, str] = {}
        self.cookie_jar = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
        )

    def __enter__(self) -> "PrismRayStack":
        self._tmpdir = tempfile.TemporaryDirectory(prefix="prismray-e2e-")
        self.workdir = pathlib.Path(self._tmpdir.name)
        self.mixed_port = find_free_port()
        self.clash_api_port = find_free_port()

        if self.with_pki:
            self.pki = TestPKI(self.workdir)

        cfg_dir = self.workdir / "xdg-config" / "prismray"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        settings_payload = {
            "sing_box": {
                "binary_path": str(self.singbox_bin),
                "mixed_listen": "127.0.0.1",
                "mixed_port": self.mixed_port,
                "clash_api_port": self.clash_api_port,
            }
        }
        (self.workdir / "settings.json").write_text(json.dumps(settings_payload), encoding="utf-8")
        (cfg_dir / "settings.json").write_text(json.dumps(settings_payload), encoding="utf-8")

        env = os.environ.copy()
        env.update(
            {
                "PRISMRAY_KEYRING": "file",
                "HOME": str(self.workdir),
                "XDG_CONFIG_HOME": str(self.workdir / "xdg-config"),
                "XDG_DATA_HOME": str(self.workdir / "xdg-data"),
                "XDG_CACHE_HOME": str(self.workdir / "xdg-cache"),
                "PRISMRAY_SINGBOX_BINARY": str(self.singbox_bin),
            }
        )
        if self.pki is not None:
            env["SSL_CERT_FILE"] = str(self.pki.cert_path)
        env.update(self.extra_env)
        self._spawn_env = env

        self._stderr_path = self.workdir / "server.stderr.log"
        self._stderr_file = open(self._stderr_path, "w", encoding="utf-8")
        self._spawn_process()

        # Ensure sing_box settings are active via API
        st, cur = self.api("GET", "/settings")
        if st == 200 and isinstance(cur, dict):
            cur.setdefault("sing_box", {})
            cur["sing_box"]["binary_path"] = str(self.singbox_bin)
            cur["sing_box"]["mixed_listen"] = "127.0.0.1"
            cur["sing_box"]["mixed_port"] = self.mixed_port
            cur["sing_box"]["clash_api_port"] = self.clash_api_port
            self.api("PUT", "/settings", cur)
        return self

    def api(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        use_bearer: bool = True,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, Any]:
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        headers: dict[str, str] = {}
        if raw is not None:
            headers["Content-Type"] = "application/json"
        if use_bearer and self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(
            self.endpoint + path,
            data=raw,
            method=method.upper(),
            headers=headers,
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                data = resp.read()
                parsed = json.loads(data.decode("utf-8")) if data else None
                return resp.status, parsed
        except urllib.error.HTTPError as err:
            try:
                data = err.read()
            finally:
                err.close()
            try:
                parsed = json.loads(data.decode("utf-8")) if data else None
            except Exception:
                parsed = data.decode("utf-8", errors="replace")
            return err.code, parsed

    def isolate_rule_sync(self) -> None:
        """Exclude remote built-ins from this disposable profile before starting a core.

        A first-run ruleset download can independently reload sing-box during
        a failover test, changing both the PID and the selected outbound.
        """
        status, specs = self.api("GET", "/rulesets")
        assert status == 200, f"GET /rulesets failed: {status}"
        for spec in specs:
            if spec["id"].startswith("builtin-") and spec["source_type"] == "remote" and spec["enabled"]:
                code, _ = self.api("DELETE", f"/rulesets/{urllib.parse.quote(spec['id'], safe='')}")
                assert code == 200, f"Failed to isolate {spec['id']}: {code}"

    def configure_e2e_defaults(
        self,
        *,
        connect_timeout_seconds: int = 2,
        outage_policy: str = "keep_retrying",
        custom_rules: list[dict[str, Any]] | None = None,
        routing_mode: str = "rule",
    ) -> None:
        st, resp = self.api(
            "PUT",
            "/health-settings",
            {
                "url": PROBE_URL,
                "interval_seconds": 15,
                "connect_timeout_seconds": connect_timeout_seconds,
                "tolerance_ms": 50,
                "high_latency_ms": 800,
                "priority_rule": "latency_first",
                "failover": True,
                "recover": True,
            },
        )
        assert st == 200, f"PUT /health/settings failed: {st} {resp}"

        st, resp = self.api(
            "PUT",
            "/routing",
            {
                "mode": routing_mode,
                "rule_strategy": "whitelist",
                "block_ads": False,
                "bypass_lan": True,
                "bypass_cn": False,
                "bypass_proxy_nodes": False,
                "local_dns": "127.0.0.1",
                "remote_dns": "127.0.0.1",
                "hijack_dns": False,
                "fake_ip": False,
                "outage_policy": outage_policy,
                "kill_switch": outage_policy == "kill_switch",
                "log_level": "info",
                "custom_rules_enabled": True,
                "custom_rules": custom_rules or [],
            },
        )
        assert st == 200, f"PUT /routing failed: {st} {resp}"

    def start_group(self, group_id: str) -> dict[str, Any]:
        st, resp = self.api("POST", "/process/connect", {"group_id": group_id, "tun": False}, timeout=20.0)
        assert st == 200, f"POST /process/connect failed: {st} {resp}\nLogs:\n{self.dump_diagnostics()}"
        return resp

    def _spawn_process(self) -> None:
        assert self.workdir is not None
        self.process = subprocess.Popen(
            [str(self.server_bin), "--desktop"],
            cwd=str(self.workdir),
            env=self._spawn_env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr_file,
            text=True,
        )
        assert self.process.stdout is not None
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f"prismray-server exited prematurely:\n{self.read_stderr()}")
        conn = json.loads(line)
        self.endpoint = conn["url"]
        self.token = conn["token"]

    def restart_server(self, *, clear_cookies: bool = True) -> None:
        """Gracefully stop and respawn prismray-server against the same workdir/DB/keyring."""
        self.stop_runtime()
        if self.process is not None:
            try:
                if self.process.stdin:
                    self.process.stdin.close()
            except OSError:
                pass
            rc = self.process.wait(timeout=12)
            try:
                if self.process.stdout:
                    self.process.stdout.close()
            except OSError:
                pass
            assert rc == 0, f"prismray-server exited with code {rc} during restart:\n{self.read_stderr()}"
            self.process = None
        if clear_cookies:
            self.cookie_jar.clear()
        self._spawn_process()

    def stop_runtime(self) -> None:
        try:
            self.api("POST", "/process/stop", {}, timeout=10.0)
        except Exception:
            pass

    def clash_api_request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        timeout: float = 5.0,
    ) -> tuple[int, Any]:
        headers: dict[str, str] = {}
        if self.workdir is not None:
            for cand in (
                self.workdir / "sing-box.json",
                self.workdir / "xdg-data" / "prismray" / "sing-box.json",
            ):
                if cand.is_file():
                    doc = json.loads(cand.read_text(encoding="utf-8"))
                    secret = (doc.get("experimental") or {}).get("clash_api", {}).get("secret") or ""
                    if secret:
                        headers["Authorization"] = f"Bearer {secret}"
                    break
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        if raw is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.clash_api_port}{path}",
            data=raw,
            method=method.upper(),
            headers=headers,
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                data = resp.read()
                return resp.status, json.loads(data.decode("utf-8")) if data else None
        except urllib.error.HTTPError as err:
            try:
                data = err.read()
            finally:
                err.close()
            return err.code, data.decode("utf-8", errors="replace")

    def clash_api_get(self, path: str, *, timeout: float = 5.0) -> tuple[int, Any]:
        return self.clash_api_request("GET", path, timeout=timeout)

    def read_stderr(self) -> str:
        if self._stderr_path and self._stderr_path.is_file():
            return self._stderr_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        return ""

    def dump_diagnostics(self) -> str:
        lines = []
        try:
            st, logs = self.api("GET", "/logs", timeout=3.0)
            if st == 200 and isinstance(logs, list):
                for entry in logs[-40:]:
                    lines.append(
                        f"[{entry.get('core')}/{entry.get('level')}] {entry.get('message')}"
                    )
        except Exception:
            pass
        stderr = self.read_stderr()
        if stderr:
            lines.append("--- server stderr ---")
            lines.append(stderr)
        return "\n".join(lines)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if exc_type is not None:
            print(f"\n=== PrismRayStack Diagnostics on Failure ===\n{self.dump_diagnostics()}\n", flush=True)
        self.stop_runtime()
        if self.process is not None:
            try:
                if self.process.stdin:
                    self.process.stdin.close()
            except OSError:
                pass
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)
            try:
                if self.process.stdout:
                    self.process.stdout.close()
            except OSError:
                pass
        if self._stderr_file is not None:
            try:
                self._stderr_file.close()
            except OSError:
                pass
        if self.pki is not None:
            try:
                self.pki.close()
            except Exception:
                pass
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
