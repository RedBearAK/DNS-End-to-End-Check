"""Shared parts of the tests: a copy of the script, a stand-in resolver.

The script under test is a copy in the test's own temporary folder, with its
fixed places pointed away from the real system: the two resolv.conf files,
the address of the list, and port 53. Its default database is under the home
folder, so the copy is loaded or started with HOME set to that folder too,
and without the XDG_DATA_HOME of whoever runs the tests.
Nothing here uses the network beyond 127.0.0.1.
"""

import contextlib
import http.server
import importlib.util
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from importlib.machinery import SourceFileLoader
from unittest import mock

HERE = os.path.dirname(os.path.realpath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "dns-e2e-check")

NOERROR, FORMERR, SERVFAIL, NXDOMAIN, REFUSED = 0, 1, 2, 3, 5

COMMAND_LIMIT = 60      # seconds any started command may take
READ_LIMIT = 20         # seconds until something expected has to be there
TEST_LIMIT = 240        # seconds for a whole test


# ------------------------------------------------------------- DNS messages

def wire_name(name):
    return b"".join(bytes([len(label)]) + label.encode()
                    for label in name.split(".")) + b"\x00"


def question_name(packet):
    """The name asked for in a query the script sent."""
    labels, pos = [], 12
    while packet[pos]:
        labels.append(packet[pos + 1:pos + 1 + packet[pos]].decode())
        pos += 1 + packet[pos]
    return ".".join(labels)


def address_record(address, owner=b"\xc0\x0c"):
    """An A record; the owner is by default a pointer to the question."""
    return (owner + struct.pack(">HHIH", 1, 1, 300, 4)
            + socket.inet_aton(address))


def alias_record(target, owner=b"\xc0\x0c"):
    data = wire_name(target)
    return owner + struct.pack(">HHIH", 5, 1, 300, len(data)) + data


def typed_record(number, data, owner=b"\xc0\x0c", of_class=1):
    """A record of any type, with DATA as it goes over the wire."""
    return owner + struct.pack(">HHIH", number, of_class, 300, len(data)) + data


def reply_to(packet, rcode=NOERROR, records=(), flags=0x8180, txid=None,
             question=None, claimed=None):
    """A reply to PACKET. FLAGS default to response, RD and RA."""
    if txid is None:
        txid = struct.unpack(">H", packet[:2])[0]
    if question is None:
        question = packet[12:]
    count = len(records) if claimed is None else claimed
    header = struct.pack(">HHHHHH", txid, flags | rcode, 1 if question else 0,
                         count, 0, 0)
    return header + question + b"".join(records)


# -------------------------------------------------------- stand-in resolver

class StandInResolver:
    """A UDP server on 127.0.0.1 (or ::1), on a port the system picks.

    ANSWER is called with the query and its number (from 1) and returns the
    datagrams to send back: bytes, a list of bytes, or None for silence.
    """

    def __init__(self, answer, family=socket.AF_INET):
        self.answer = answer
        self.asked = []
        self.problems = []
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1" if family == socket.AF_INET else "::1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopping.is_set():
            try:
                packet, client = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            self.client = client
            try:
                self.asked.append(question_name(packet))
                out = self.answer(packet, len(self.asked))
                if isinstance(out, bytes):
                    out = [out]
                for datagram in out or []:
                    self.sock.sendto(datagram, client)
            except Exception as exc:        # reported by stop()
                self.problems.append(exc)

    def stop(self):
        self.stopping.set()
        self.thread.join(timeout=10)
        self.sock.close()
        if self.problems:
            raise AssertionError("stand-in resolver: %r" % self.problems)


class StandInTcp:
    """The TCP side of a stand-in resolver, on the same port as its UDP side.

    ANSWER is called with the query and its number (from 1) and gives the bytes to
    send, length and all: a list of parts, sent 0.1 s apart. After them the connection
    is closed, unless the last part is None; then it stays open, in silence.
    """

    def __init__(self, port, answer, family=socket.AF_INET):
        self.answer, self.asked, self.problems = answer, [], []
        self.stopping = threading.Event()
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1" if family == socket.AF_INET else "::1", port))
        self.sock.listen(5)
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopping.is_set():
            try:
                connection = self.sock.accept()[0]
            except socket.timeout:
                continue
            with connection:
                connection.settimeout(READ_LIMIT)
                try:
                    self.talk(connection)
                except (BrokenPipeError, ConnectionResetError):
                    pass                        # the script has gone away
                except Exception as exc:        # reported by stop()
                    self.problems.append(exc)

    def talk(self, connection):
        with connection.makefile("rb") as stream:
            packet = stream.read(struct.unpack(">H", stream.read(2))[0])
            self.asked.append(question_name(packet))
            for part in self.answer(packet, len(self.asked)):
                if part is None:
                    stream.read(1)      # until the script closes its side
                    return
                connection.sendall(part)
                self.stopping.wait(0.1)

    def stop(self):
        self.stopping.set()
        self.thread.join(timeout=10)
        self.sock.close()
        if self.problems:
            raise AssertionError("stand-in resolver, TCP: %r" % self.problems)


class StandInSite:
    """A web server on 127.0.0.1 that gives BODY to every request.

    HEADERS replace the usual ones; a value of None leaves that one out. PAUSE is
    called before anything is sent, and again in the middle of the body.
    """

    def __init__(self, body, headers=(), pause=lambda: None):
        self.requests = []
        sent = {"Content-Length": str(len(body))}
        sent.update(headers)

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = READ_LIMIT        # for each read and write of the socket

            def do_GET(handler):
                self.requests.append(list(handler.headers.items()))
                pause()
                handler.send_response_only(200)
                for name, value in sent.items():
                    if value is not None:
                        handler.send_header(name, value)
                handler.end_headers()
                try:
                    handler.wfile.write(body[:len(body) // 2])
                    pause()
                    handler.wfile.write(body[len(body) // 2:])
                except OSError:
                    pass        # the script stopped reading

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.address = "http://127.0.0.1:%d/list.zip" % self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.thread.join(timeout=10)
        self.server.server_close()


# ------------------------------------------------------- script and folder

def write_list(path, rows, member="top-1m.csv", method=zipfile.ZIP_DEFLATED):
    """A zip like the published list, holding ROWS (text lines or bytes)."""
    text = b"".join((row if isinstance(row, bytes) else row.encode()) + b"\r\n"
                    for row in rows)
    with zipfile.ZipFile(path, "w", method) as archive:
        archive.writestr(member, text)


class TookTooLong(AssertionError):
    pass


class ScriptCase(unittest.TestCase):
    """A test with its own folder, used as home folder by the script.

    It has a time limit, so that one that would wait or loop for ever fails.
    """

    def setUp(self):
        usual = signal.signal(signal.SIGALRM, self.too_long)
        self.addCleanup(signal.signal, signal.SIGALRM, usual)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)
        # The script blocks signals when it ends, also when a test calls its main().
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK,
                        signal.pthread_sigmask(signal.SIG_BLOCK, ()))
        self.limit_time(TEST_LIMIT)
        self.folder = tempfile.mkdtemp(prefix="dns-e2e-test-")
        self.addCleanup(shutil.rmtree, self.folder)
        self.resolv_conf = self.path("resolv.conf")
        self.stub_conf = self.path("stub-upstreams.conf")
        self.list_file = self.path("list.zip")
        self.list_address = "file://" + self.list_file
        self.script_changes = []
        self.variables = {}         # more environment for the commands
        self.database = self.path(".local/share/dns-e2e-check/corpus.sqlite3")

    def limit_time(self, most):
        """Let the test fail after MOST seconds from now, whatever it is doing."""
        # Repeated, because a subTest takes the first one and goes on.
        signal.setitimer(signal.ITIMER_REAL, most, 5)

    def too_long(self, number, frame):
        raise TookTooLong("the time limit of the test is over")

    def path(self, name):
        return os.path.join(self.folder, name)

    def write(self, name, content):
        data = content if isinstance(content, bytes) else content.encode()
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)
        with open(self.path(name), "wb") as handle:
            handle.write(data)
        return self.path(name)

    def resolver(self, answer, family=socket.AF_INET):
        server = StandInResolver(answer, family)
        self.addCleanup(server.stop)
        return server

    def tcp_side(self, server, answer, family=socket.AF_INET):
        """Let the stand-in resolver SERVER give ANSWER over TCP."""
        side = StandInTcp(server.port, answer, family)
        self.addCleanup(side.stop)
        return side

    def script_copy(self, port=9):
        """The script with its fixed places pointed into the test."""
        with open(SCRIPT, encoding="utf-8") as handle:
            text = handle.read()
        for old, new in (
                ('RESOLV_CONF = "/etc/resolv.conf"',
                 "RESOLV_CONF = %r" % self.resolv_conf),
                ('STUB_CONF = "/run/systemd/resolve/resolv.conf"',
                 "STUB_CONF = %r" % self.stub_conf),
                ('TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"',
                 "TRANCO_URL = %r" % self.list_address),
                ("DNS_PORT = 53", "DNS_PORT = %d" % port),
                *self.script_changes):
            if text.count(old) != 1:
                raise AssertionError("not found once in the script: %r" % old)
            text = text.replace(old, new)
        copy = self.path("dns-e2e-check")
        with open(copy, "w", encoding="utf-8") as handle:
            handle.write(text)
        return copy

    def load(self, port=9):
        """The copy as a module, for tests of single functions."""
        loader = SourceFileLoader("dns_e2e_check", self.script_copy(port))
        spec = importlib.util.spec_from_loader("dns_e2e_check", loader)
        module = importlib.util.module_from_spec(spec)
        with mock.patch.dict(
                os.environ, {"HOME": self.folder, "XDG_DATA_HOME": ""}):
            loader.exec_module(module)
        self.assertEqual(module.DEFAULT_DB, self.database)
        return module

    def surroundings(self):
        variables = {"HOME": self.folder, "PATH": os.defpath,
                     "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
        variables.update(self.variables)
        return dict(cwd=self.folder, stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=variables)

    def command(self, *arguments, port=9):
        """Run the copy as a user would; returns the finished process."""
        return subprocess.run(
            [sys.executable, self.script_copy(port)] + list(arguments),
            encoding="utf-8", timeout=COMMAND_LIMIT, **self.surroundings())

    @contextlib.contextmanager
    def started(self, *arguments, port=9, ignoring=()):
        """The copy as a process that is still running; killed at the end."""
        def signals():      # the usual ones work, whatever the tests run under
            for one in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(one, signal.SIG_IGN if one in ignoring else signal.SIG_DFL)
        process = subprocess.Popen(
            [sys.executable, self.script_copy(port)] + list(arguments), bufsize=0,
            preexec_fn=signals, **self.surroundings())
        try:
            yield process
        finally:
            process.kill()
            process.wait(timeout=10)
            process.stdout.close()
            process.stderr.close()

    def assertNoTraceback(self, done):
        self.assertNotIn("Traceback", done.stderr)

# End of File #
