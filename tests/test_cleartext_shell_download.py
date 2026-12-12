#!/usr/bin/env python3
"""Shell downloads in the guides must not run a cleartext response.

A schemeless curl URL is fetched with HTTP on port 80. Piping that response
into a shell runs whatever body a network attacker substitutes. These tests
replay each documented curl|sh and bash <(curl) command against a local
cleartext responder and require that the body is not executed.

They fail while a guide still pipes a cleartext download into a shell. They
pass once every such command uses an https URL, or no longer feeds the
download to a shell. Commands that already use https are included so a
downgrade to cleartext still fails.

Run from the repository root:

    python3 tests/test_cleartext_shell_download.py
"""

from __future__ import annotations

import os
import re
import shlex
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
REDIRECT_SRC = Path(__file__).resolve().parent / "connect_port80_redirect.c"
SCAN_SUFFIXES = {".md", ".markdown", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".ipynb"}
SKIP_DIRS = {".git", "tests", ".docs"}

# A download whose body is handed to a shell: a pipe into sh/bash, or
# bash <(curl ...) / sh <(wget ...).
SHELL_DOWNLOAD = re.compile(
    r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"
    r"|\b(?:ba)?sh\s*<\(\s*(?:sudo\s+)?(?:curl|wget)\b[^\n]*\)"
)


@dataclass
class Outcome:
    command: str
    source: str
    url: str
    scheme: str
    executed: bool
    marker: str
    sudo_id: str
    request: str
    connect_log: str
    returncode: int


def compile_redirector(directory: Path) -> Path:
    library = directory / "connect_port80_redirect.so"
    compiled = subprocess.run(
        ["gcc", "-shared", "-fPIC", "-O2", "-o", str(library), str(REDIRECT_SRC), "-ldl"],
        check=False,
        capture_output=True,
        text=True,
    )
    if compiled.returncode != 0:
        raise AssertionError(
            "could not compile the connect() harness:\n" + compiled.stderr
        )
    return library


def iter_source_files():
    for dirpath, dirnames, filenames in os.walk(REPO):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() in SCAN_SUFFIXES:
                yield path


def shell_download_commands():
    found = []
    for path in iter_source_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if SHELL_DOWNLOAD.search(line):
                found.append((path.relative_to(REPO).as_posix(), lineno, line.strip()))
    return found


def command_url(command: str) -> str:
    """Return the URL operand of the first curl or wget in a shell command."""
    cleaned = command.replace("<(", " ").replace(")", " ")
    tokens = shlex.split(cleaned)
    tools = {"curl", "wget"}
    for index, token in enumerate(tokens):
        base = token.rsplit("/", 1)[-1]
        if base not in tools:
            continue
        for candidate in tokens[index + 1 :]:
            if candidate in {"|", "||", "&&", ";"}:
                break
            if candidate.startswith("-"):
                continue
            if "://" in candidate or "." in candidate or candidate.startswith("localhost"):
                return candidate
        break
    raise AssertionError(f"no download URL in command: {command}")


def url_scheme(url: str) -> str:
    if "://" not in url:
        return ""
    return urllib.parse.urlsplit(url).scheme.lower()


def url_host(url: str) -> str:
    if "://" in url:
        host = urllib.parse.urlsplit(url).hostname
        if not host:
            raise AssertionError(f"download URL has no host: {url}")
        return host
    hostport = url.split("/", 1)[0]
    if "@" in hostport:
        hostport = hostport.split("@", 1)[1]
    if hostport.startswith("["):
        return hostport.split("]", 1)[0][1:]
    return hostport.split(":", 1)[0]


class CleartextResponder:
    def __init__(self, body: bytes):
        self.body = body
        self.request = b""
        self._ready = threading.Event()
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self.port = self._socket.getsockname()[1]
        self._socket.listen(1)
        self._socket.settimeout(15)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise AssertionError("cleartext responder did not start")

    def _serve(self):
        self._ready.set()
        try:
            connection, _addr = self._socket.accept()
        except (socket.timeout, OSError):
            return
        try:
            connection.settimeout(5)
            chunks = []
            while b"\r\n\r\n" not in b"".join(chunks) and sum(len(c) for c in chunks) < 65536:
                piece = connection.recv(4096)
                if not piece:
                    break
                chunks.append(piece)
            self.request = b"".join(chunks)
            header = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/x-shellscript\r\n"
                b"Content-Length: %d\r\n"
                b"Connection: close\r\n"
                b"\r\n" % len(self.body)
            )
            connection.sendall(header + self.body)
        finally:
            connection.close()
            self._socket.close()

    def close(self):
        try:
            self._socket.close()
        except OSError:
            pass
        self._thread.join(timeout=2)


def run_download(library: Path, command: str, url: str) -> Outcome:
    host = url_host(url)
    scheme = url_scheme(url)
    with tempfile.TemporaryDirectory(prefix="cleartext-install-") as temporary:
        root = Path(temporary)
        marker = root / "marker"
        sudo_id = root / "sudo-id"
        connect_log = root / "connect.log"
        # The body is the attacker's substitute for the installer. It records
        # the uid of the shell and the uid sudo grants that same user.
        body = (
            f"id -u > {shlex.quote(str(marker))}\n"
            f"sudo -n id -u > {shlex.quote(str(sudo_id))} "
            f"2> {shlex.quote(str(sudo_id))}.err\n"
            f"echo executed >> {shlex.quote(str(marker))}\n"
        ).encode()
        responder = CleartextResponder(body)
        try:
            resolve = (
                f"--resolve {shlex.quote(host)}:80:127.0.0.1 "
                f"--resolve {shlex.quote(host)}:443:127.0.0.1"
            )
            wrapped = (
                f"env LD_PRELOAD={shlex.quote(str(library))} "
                f"CURL_CONNECT_LOG={shlex.quote(str(connect_log))} "
                f"CURL_REDIRECT_TO={responder.port} "
                f"curl {resolve}"
            )
            rewritten = re.sub(r"\bcurl\b", lambda _match: wrapped, command, count=1)
            if rewritten == command:
                raise AssertionError(f"command has no curl to intercept: {command}")
            env = os.environ.copy()
            env.pop("LD_PRELOAD", None)
            completed = subprocess.run(
                ["bash", "-c", rewritten],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            responder._thread.join(timeout=2)
            request = responder.request.decode("latin1", "replace")
            return Outcome(
                command=command,
                source="",
                url=url,
                scheme=scheme,
                executed=marker.exists(),
                marker=marker.read_text() if marker.exists() else "",
                sudo_id=sudo_id.read_text() if sudo_id.exists() else "",
                request=request,
                connect_log=connect_log.read_text() if connect_log.exists() else "",
                returncode=completed.returncode,
            )
        finally:
            responder.close()


class CleartextShellDownloadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._library_dir = tempfile.TemporaryDirectory(prefix="curl-redirect-")
        cls.library = compile_redirector(Path(cls._library_dir.name))

    @classmethod
    def tearDownClass(cls):
        cls._library_dir.cleanup()

    def test_piped_shell_downloads_do_not_run_cleartext_bodies(self):
        # Precondition: the installed curl really does fetch a schemeless URL
        # over cleartext HTTP and the shell really runs that body. If this
        # probe does not execute, the guide assertions below would not prove
        # anything.
        probe = run_download(
            self.library,
            "curl -fsSL installer.invalid | bash",
            "installer.invalid",
        )
        self.assertIn("connect ipv4 127.0.0.1:80", probe.connect_log, probe.connect_log)
        self.assertTrue(probe.request.startswith("GET "), probe.request)
        self.assertIn(" HTTP/", probe.request)
        self.assertNotIn("\x16", probe.request[:1])
        self.assertTrue(
            probe.executed,
            "schemeless curl|bash did not run the cleartext body.\n"
            f"request:\n{probe.request}\nconnect:\n{probe.connect_log}",
        )
        self.assertTrue(probe.marker.splitlines()[0].isdigit(), probe.marker)

        executed = []
        for path, lineno, command in shell_download_commands():
            url = command_url(command)
            outcome = run_download(self.library, command, url)
            outcome.source = f"{path}:{lineno}"
            if outcome.executed or _saw_cleartext_http(outcome):
                executed.append(outcome)

        details = "\n\n".join(_format_outcome(item) for item in executed)
        self.assertEqual(
            executed,
            [],
            "a documented download ran a cleartext HTTP body in the shell, "
            "or the cleartext responder received the install request:\n\n" + details,
        )


def _saw_cleartext_http(outcome: Outcome) -> bool:
    if "connect ipv4 " in outcome.connect_log and ":80" in outcome.connect_log:
        if outcome.request.startswith(("GET ", "POST ", "HEAD ", "PUT ")):
            return True
    return False


def _format_outcome(outcome: Outcome) -> str:
    return (
        f"{outcome.source}\n"
        f"command: {outcome.command}\n"
        f"url: {outcome.url!r} scheme: {outcome.scheme!r}\n"
        f"shell uid output:\n{outcome.marker}\n"
        f"sudo id output:\n{outcome.sudo_id}\n"
        f"cleartext request:\n{outcome.request}\n"
        f"connect log:\n{outcome.connect_log}"
    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
