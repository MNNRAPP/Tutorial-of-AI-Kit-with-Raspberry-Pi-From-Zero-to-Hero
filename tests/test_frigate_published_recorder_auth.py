"""Security spec for the Frigate surveillance guide.

The guide tells a reader to start a compose file and open the recorder in a
browser and from Home Assistant. These tests follow that path:

1. Read the compose port mappings the guide tells the reader to save.
2. Parse them the way Compose and Docker parse a short port spec.
3. Bind each published host port on the address Docker uses for an omitted
   host IP (every IPv4 interface).
4. Serve the Frigate 0.15.0-rc2 port gate: container port 5000 skips login,
   container port 8971 requires credentials. The gate uses the port that was
   actually connected, not a client-supplied port header.
5. From another address on this machine, send the same unauthenticated browser
   requests the recorder UI sends, and require that camera configuration,
   recordings, and live views stay closed, with no config write.

The tests fail while the guide publishes the unauthenticated port or points
readers at it. They pass once that port is not published and the documented
URLs use the authenticated listener.

The image in the guide is ghcr.io/blakeblackshear/frigate:0.15.0-rc2-h8l.
That tag's Hailo image copies the main image rootfs, including nginx and
frigate/api/auth.py (docker/hailo8l/h8l.hcl target rootfs, v0.15.0-rc2).
"""

from __future__ import annotations

import re
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import yaml

ARTICLE = Path(
    "articles/Chapter_6-RaspberryPi_and_AIoT/"
    "DIY_AI_Surveillance_Using_Frigate_NVR_and_Hailo_on_reComputer_with_Home_Assistant.md"
)

# listen.gotmpl at blakeblackshear/frigate v0.15.0-rc2:
# port 5000 is the internal listener, port 8971 is the external one.
UNAUTHENTICATED_CONTAINER_PORT = 5000
AUTHENTICATED_CONTAINER_PORT = 8971

# Placeholder stored as the recorder's camera configuration. It is not a
# credential from the guide.
STORED_CAMERA_CONFIG = (
    "cameras:\n"
    "  home:\n"
    "    ffmpeg:\n"
    "      inputs:\n"
    "        - path: rtsp://camera-user:camera-password@192.0.2.10:554/stream\n"
)

def _article_text() -> str:
    return ARTICLE.read_text(encoding="utf-8")


def _fenced_blocks(text: str, language: str) -> list[str]:
    pattern = rf"```{language}\n(.*?)```"
    return re.findall(pattern, text, flags=re.DOTALL)


def guide_compose() -> dict:
    for block in _fenced_blocks(_article_text(), "yaml"):
        loaded = yaml.safe_load(block)
        if isinstance(loaded, dict) and "services" in loaded:
            return loaded
    raise AssertionError("guide has no compose services block")


def guide_config_text() -> str:
    """The config the guide writes before the first start."""
    blocks = _fenced_blocks(_article_text(), "yaml")
    for block in blocks:
        loaded = yaml.safe_load(block)
        if isinstance(loaded, dict) and "cameras" in loaded and "services" not in loaded:
            return block
    raise AssertionError("guide has no Frigate config block")


def auth_enabled(config_text: str) -> bool:
    """AuthConfig.enabled defaults to True when the config omits auth.

    frigate/config/auth.py and frigate/config/config.py at v0.15.0-rc2.
    """
    loaded = yaml.safe_load(config_text) or {}
    auth = loaded.get("auth") or {}
    if "enabled" not in auth:
        return True
    return bool(auth["enabled"])


def split_port_spec(raw: str) -> tuple[str, str, str]:
    """docker/go-connections nat.splitParts, as read from that repo.

    '5000:5000' is host IP omitted, host port 5000, container port 5000.
    """
    parts = raw.split(":")
    if len(parts) == 1:
        return "", "", parts[0]
    if len(parts) == 2:
        return "", parts[0], parts[1]
    if len(parts) == 3:
        return parts[0], parts[1], parts[2]
    count = len(parts)
    return ":".join(parts[: count - 2]), parts[count - 2], parts[count - 1]


def _strip_proto(port: str) -> str:
    port = port.split("/")[0]
    return port


def published_mappings(compose: dict) -> list[dict]:
    """Port mappings Compose turns into Docker PortBindings.

    An omitted host IP is stored as an empty string. moby v27.5.1
    net.ParseIP of that empty string is nil, and addPortMappings then
    binds IPv4 0.0.0.0 (libnetwork/drivers/bridge/port_mapping_linux.go).
    """
    mappings = []
    services = compose.get("services") or {}
    for service in services.values():
        for entry in service.get("ports") or []:
            if isinstance(entry, int):
                host_ip, host_port, container_port = "", "", str(entry)
            elif isinstance(entry, str):
                host_ip, host_port, container_port = split_port_spec(entry.strip())
            elif isinstance(entry, dict):
                host_ip = str(entry.get("host_ip") or "")
                published = entry.get("published", "")
                host_port = "" if published in (None, "") else str(published)
                container_port = str(entry.get("target"))
            else:
                raise AssertionError(f"unsupported port entry {entry!r}")
            container_port = _strip_proto(container_port)
            mappings.append(
                {
                    "host_ip": host_ip,
                    "host_port": _strip_proto(host_port) if host_port else "",
                    "container_port": int(container_port),
                }
            )
    return mappings


def documented_http_ports(text: str) -> list[int]:
    """HTTP URLs the guide gives readers for the recorder, including the port."""
    ports = []
    for match in re.finditer(r"https?://[^\s)`]+", text):
        url = match.group(0)
        port_match = re.search(r":(\d+)$", url)
        if port_match:
            ports.append(int(port_match.group(1)))
    return ports


def docker_bind_address(host_ip: str) -> str:
    """Address Docker listens on when the port spec omits the host IP."""
    if host_ip == "":
        return "0.0.0.0"
    return host_ip


def primary_nonlocal_ipv4() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
    finally:
        probe.close()
    if address.startswith("127."):
        raise RuntimeError("no non-loopback IPv4 address")
    return address


def frigate_auth_allows(container_port: int, headers, auth_is_enabled: bool) -> bool:
    """frigate/api/auth.py auth() at v0.15.0-rc2, after nginx sets the port.

    auth_location.conf discards client headers and sets X-Server-Port from
    the nginx listen port ($server_port). A client header of the same name
    does not select the port. This function therefore takes the container
    port of the socket, not headers['x-server-port'].
    """
    if int(container_port) == UNAUTHENTICATED_CONTAINER_PORT:
        return True
    if not auth_is_enabled:
        return True
    authorization = headers.get("authorization", "")
    cookie = headers.get("cookie", "")
    if authorization.startswith("Bearer ") or "frigate_token=" in cookie:
        # A credential still has to be a signed token. This harness has no
        # signing key, so an anonymous request (no token) is what is tested,
        # and an unsigned token is not treated as a login.
        return False
    return False


def csrf_allows(method: str, headers) -> bool:
    """frigate/api/fastapi_app.py check_csrf at v0.15.0-rc2."""
    if method in ("GET", "HEAD", "OPTIONS", "TRACE"):
        return True
    names = {name.lower() for name in headers}
    if "origin" in names and "x-csrf-token" not in names:
        return False
    return True


class _RecorderHandler(BaseHTTPRequestHandler):
    container_port = 0
    auth_is_enabled = True
    config_path: Path
    config_lock: threading.Lock

    def log_message(self, fmt: str, *args) -> None:
        return

    def _authorized(self) -> bool:
        if not frigate_auth_allows(
            self.container_port, self.headers, self.auth_is_enabled
        ):
            self.send_error(401)
            return False
        if not csrf_allows(self.command, self.headers):
            self.send_error(401)
            return False
        return True

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self) -> None:
        # nginx auth_request runs before the FastAPI handler, so a refused
        # request must not create or replace the config file.
        if not self._authorized():
            return
        path = self.path.split("?", 1)[0]
        if self.command == "GET" and path == "/api/config/raw":
            with self.config_lock:
                body = self.config_path.read_bytes()
            self._send(200, body, "text/plain")
            return
        if self.command == "POST" and path == "/api/config/save":
            body = self._read_body()
            with self.config_lock:
                self.config_path.write_bytes(body)
            self._send(200, b'{"success": true}', "application/json")
            return
        if self.command == "PUT" and path == "/api/config/set":
            with self.config_lock:
                current = self.config_path.read_text(encoding="utf-8")
                self.config_path.write_text(
                    current + "\n# updated\n", encoding="utf-8"
                )
            self._send(200, b'{"success": true}', "application/json")
            return
        if self.command == "GET" and path == "/api/home/latest.jpg":
            self._send(200, b"live-frame", "image/jpeg")
            return
        if self.command == "GET" and path == "/api/home/recordings":
            self._send(200, b'[{"id": "recording"}]', "application/json")
            return
        if self.command == "GET" and path == "/recordings/":
            self._send(200, b"recording-file", "video/mp4")
            return
        if self.command == "GET" and path == "/live/jsmpeg/":
            self._send(200, b"live-stream", "application/octet-stream")
            return
        self.send_error(404)

    def do_GET(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()


def _make_server(bind_host: str, bind_port: int, container_port: int, config_path: Path, auth_is_enabled: bool):
    handler = type(
        f"Handler_{bind_port}_{container_port}",
        (_RecorderHandler,),
        {
            "container_port": container_port,
            "auth_is_enabled": auth_is_enabled,
            "config_path": config_path,
            "config_lock": threading.Lock(),
        },
    )
    server = ThreadingHTTPServer((bind_host, bind_port), handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class PublishedRecorderAuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.article = _article_text()
        cls.compose = guide_compose()
        cls.mappings = published_mappings(cls.compose)
        cls.auth_is_enabled = auth_enabled(guide_config_text())
        cls.config_path = Path("/tmp/frigate-guide-recorder-config.yml")
        cls.config_path.write_text(STORED_CAMERA_CONFIG, encoding="utf-8")
        cls.servers = []
        cls.published = []
        for mapping in cls.mappings:
            bind_host = docker_bind_address(mapping["host_ip"])
            host_port = int(mapping["host_port"] or "0")
            server = _make_server(
                bind_host,
                host_port,
                mapping["container_port"],
                cls.config_path,
                cls.auth_is_enabled,
            )
            actual_port = server.server_address[1]
            cls.servers.append(server)
            cls.published.append(
                {
                    "bind_host": bind_host,
                    "host_port": actual_port,
                    "container_port": mapping["container_port"],
                }
            )
        # Authenticated listener, only on loopback, so a client header cannot
        # be confused with the port Docker published. Not a host mapping.
        cls.auth_probe = _make_server(
            "127.0.0.1",
            0,
            AUTHENTICATED_CONTAINER_PORT,
            cls.config_path,
            cls.auth_is_enabled,
        )
        cls.servers.append(cls.auth_probe)
        cls.remote_ip = primary_nonlocal_ipv4()

    @classmethod
    def tearDownClass(cls) -> None:
        for server in cls.servers:
            server.shutdown()
            server.server_close()

    def setUp(self) -> None:
        self.config_path.write_text(STORED_CAMERA_CONFIG, encoding="utf-8")

    def test_compose_does_not_publish_unauthenticated_container_port(self) -> None:
        published_targets = [item["container_port"] for item in self.mappings]
        self.assertNotIn(
            UNAUTHENTICATED_CONTAINER_PORT,
            published_targets,
            "compose publishes the Frigate internal admin port",
        )
        authenticated = [
            item
            for item in self.mappings
            if item["container_port"] == AUTHENTICATED_CONTAINER_PORT
        ]
        self.assertTrue(
            authenticated,
            "compose does not publish the authenticated UI port",
        )

    def test_documented_urls_use_authenticated_published_port(self) -> None:
        authenticated_host_ports = {
            item["host_port"]
            for item in self.published
            if item["container_port"] == AUTHENTICATED_CONTAINER_PORT
        }
        ports = documented_http_ports(self.article)
        self.assertGreaterEqual(len(ports), 2, "browser and Home Assistant URLs")
        for port in ports:
            self.assertIn(
                port,
                authenticated_host_ports,
                f"documented URL port {port} is not the authenticated published port",
            )

    def test_published_port_accepts_connections_on_a_non_loopback_address(self) -> None:
        self.assertTrue(self.published, "guide publishes no host ports")
        for item in self.published:
            self.assertEqual(
                item["bind_host"],
                "0.0.0.0",
                "omitted host IP must follow Docker's all-interface bind",
            )
            sock = socket.create_connection(
                (self.remote_ip, item["host_port"]), timeout=2
            )
            sock.close()

    def test_client_port_header_does_not_bypass_authenticated_listener(self) -> None:
        status, body = self._request(
            "127.0.0.1",
            self.auth_probe.server_address[1],
            "GET",
            "/api/config/raw",
            extra_headers={"X-Server-Port": str(UNAUTHENTICATED_CONTAINER_PORT)},
        )
        self.assertEqual(status, 401)
        self.assertNotIn(b"camera-password", body)

    def test_remote_anonymous_cannot_read_raw_config(self) -> None:
        self._assert_remote_refused("GET", "/api/config/raw")

    def test_remote_anonymous_cannot_save_config(self) -> None:
        before = self.config_path.read_bytes()
        self._assert_remote_refused(
            "POST",
            "/api/config/save",
            body=b"cameras: {}\n",
        )
        self.assertEqual(
            self.config_path.read_bytes(),
            before,
            "config was written before the request was refused",
        )

    def test_remote_anonymous_cannot_set_config(self) -> None:
        before = self.config_path.read_bytes()
        self._assert_remote_refused("PUT", "/api/config/set", body=b"{}")
        self.assertEqual(self.config_path.read_bytes(), before)

    def test_remote_anonymous_cannot_fetch_live_frame(self) -> None:
        self._assert_remote_refused("GET", "/api/home/latest.jpg")

    def test_remote_anonymous_cannot_list_recordings(self) -> None:
        self._assert_remote_refused("GET", "/api/home/recordings")

    def test_remote_anonymous_cannot_read_recording_files(self) -> None:
        self._assert_remote_refused("GET", "/recordings/")

    def test_remote_anonymous_cannot_open_live_stream(self) -> None:
        self._assert_remote_refused("GET", "/live/jsmpeg/")

    def _assert_remote_refused(self, method: str, path: str, body: bytes = b"") -> None:
        reachable = [
            item
            for item in self.published
            if item["bind_host"] in ("0.0.0.0", self.remote_ip)
        ]
        self.assertTrue(reachable, "no published port is reachable from the network")
        for item in reachable:
            status, response = self._request(
                self.remote_ip, item["host_port"], method, path, body=body
            )
            self.assertEqual(
                status,
                401,
                f"{method} {path} on published host port {item['host_port']} "
                f"(container {item['container_port']}) allowed an anonymous client",
            )
            self.assertNotIn(b"camera-password", response)
            self.assertNotIn(b"live-frame", response)
            self.assertNotIn(b"recording", response)
            self.assertNotIn(b"live-stream", response)

    def _request(
        self,
        host: str,
        port: int,
        method: str,
        path: str,
        body: bytes = b"",
        extra_headers: dict | None = None,
    ) -> tuple[int, bytes]:
        # Same headers the Frigate UI sends (web/src/api/index.tsx at v0.15.0-rc2):
        # X-CSRF-TOKEN on every API call, plus the browser Origin. No cookie
        # and no Authorization header.
        headers = {
            "Origin": f"http://{host}:{port}",
            "X-CSRF-TOKEN": "1",
        }
        if extra_headers:
            headers.update(extra_headers)
        request = Request(
            f"http://{host}:{port}{path}",
            data=body if method in ("POST", "PUT") else None,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=2) as response:
                return response.status, response.read()
        except HTTPError as error:
            return error.code, error.read()
        except URLError as error:
            self.fail(f"{method} {path} via {host}:{port} failed: {error}")


if __name__ == "__main__":
    unittest.main()
