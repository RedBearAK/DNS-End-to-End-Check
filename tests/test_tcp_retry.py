"""dns-e2e-check: an answer that was cut short over UDP is asked for over TCP.

The stand-in resolver cuts its answers short over UDP and does something else
over TCP, on the same port of the loopback address.
Run: python3 -m unittest discover -s tests
"""

import contextlib
import io
import re
import signal
import socket
import struct
import threading
import time
import unittest

from e2e_support import (NXDOMAIN, READ_LIMIT, SERVFAIL, address_record,
                         alias_record, question_name, reply_to, typed_record, wire_name)
from test_query_and_answer import AUTHENTICATED, CUT_SHORT, NAME, AnswerCase
from test_resolver_choice import loopback_six_missing
from test_whole_run import SITES, StopCase, healthy

BIG_ONE = "two-addresses.example.net"


def framed(message, size=None):
    """MESSAGE as it goes over TCP, behind its length or, wrongly, SIZE."""
    return struct.pack(">H", len(message) if size is None else size) + message


def cut_short(packet):
    return reply_to(packet, flags=CUT_SHORT)


class TcpCase(AnswerCase):

    family, address = socket.AF_INET, "127.0.0.1"

    def ask_twice(self, over_tcp, timeout=5.0):
        """What dns_query returns when UDP cuts short and TCP sends OVER_TCP(query)."""
        self.packets = []

        def answer(packet, number):
            self.packets.append(packet)
            return cut_short(packet)

        def parts(packet, number):
            self.packets.append(packet)
            return over_tcp(packet)
        server = self.resolver(answer, self.family)
        side = self.tcp_side(server, parts, self.family)
        self.program = self.load(server.port)
        self.started_at = time.monotonic()
        result = self.program.dns_query(
            NAME, self.program.find_resolver(self.address), timeout)
        self.took = time.monotonic() - self.started_at
        self.assertEqual((len(server.asked), len(side.asked)), (1, 1))  # once each
        return result

    def assertNoHelp(self, over_tcp, problem, timeout=5.0):
        result = self.ask_twice(over_tcp, timeout)
        self.assertEqual((result["status"], result["rcode"], result["answers"],
                          result["over_tcp"], result["problem"]),
                         ("TRUNCATED", None, 0, False, None))
        self.assertEqual(result["tcp_problem"], problem)


class WholeAnswers(TcpCase):

    def test_answer_replaces_the_one_that_was_cut_short(self):
        records = [alias_record("edge.example")] + [
            address_record("198.51.100.%d" % (n * n % 253), wire_name("edge.example"))
            for n in range(70)]
        result = self.ask_twice(lambda packet: [framed(reply_to(
            packet, records=records, flags=AUTHENTICATED))])
        self.assertEqual((result["status"], result["rcode"], result["answers"],
                          result["ad"], result["over_tcp"], result["tcp_problem"]),
                         ("NOERROR", 0, 70, True, True, ""))
        self.assertEqual(self.packets[0], self.packets[1])      # the same question

    def test_other_results_are_taken_too(self):
        for label, status, make in (
                ("gone", "NXDOMAIN", lambda packet: reply_to(packet, NXDOMAIN)),
                ("error", "SERVFAIL", lambda packet: reply_to(packet, SERVFAIL)),
                ("bare error", "REFUSED", lambda packet: reply_to(packet, 5, question=b"")),
                ("unreadable", "MALFORMED", lambda packet: reply_to(packet, claimed=3)),
                ("no address", "NOERROR", lambda packet: reply_to(packet))):
            with self.subTest(label=label):
                result = self.ask_twice(lambda packet, make=make: [framed(make(packet))])
                self.assertEqual((result["status"], result["over_tcp"]), (status, True))

    def test_answer_in_pieces(self):
        """The time shown is that of both questions."""
        def pieces(packet):
            whole = framed(reply_to(packet, records=[address_record("192.0.2.9")]))
            return [whole[:1], whole[1:9], whole[9:-1], whole[-1:], None]
        result = self.ask_twice(pieces)
        self.assertEqual((result["status"], result["answers"]), ("NOERROR", 1))
        self.assertGreaterEqual(result["ms"], 290)

    def test_largest_message(self):
        """65,535 bytes; what a resolver sends after them is not read."""
        def largest(packet):
            head = reply_to(packet, records=[address_record("192.0.2.3"), typed_record(
                16, b"\x01x" * 100)], claimed=3)
            rest = 65535 - len(head)
            return [framed(head + typed_record(16, b"y" * (rest - 12))) + b"more" * 999]
        result = self.ask_twice(largest)
        self.assertEqual((result["status"], result["answers"]), ("NOERROR", 1))


class WholeAnswersOverVersionSix(TcpCase):

    family, address = socket.AF_INET6, "::1"

    def test_it_is_asked_at_the_same_address(self):
        missing = loopback_six_missing()
        if missing:
            self.skipTest(missing)
        result = self.ask_twice(lambda packet: [framed(reply_to(
            packet, records=[address_record("192.0.2.12")]))])
        self.assertEqual((result["answers"], result["over_tcp"]), (1, True))


class NoHelpOverTcp(TcpCase):

    def test_refused(self):
        server = self.resolver(lambda packet, number: cut_short(packet))
        program = self.load(server.port)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
            taken.bind(("127.0.0.1", server.port))      # and does not listen
            result = program.dns_query(NAME, program.find_resolver("127.0.0.1"), 5.0)
        self.assertEqual((result["status"], result["over_tcp"], result["tcp_problem"]),
                         ("TRUNCATED", False, "Connection refused"))

    def test_connection_that_does_not_come_about(self):
        """As behind a firewall that drops it; here the queue of the port is full."""
        server = self.resolver(lambda packet, number: cut_short(packet))
        program = self.load(server.port)
        with contextlib.ExitStack() as sockets:
            port, *others = [sockets.enter_context(
                socket.socket(socket.AF_INET, socket.SOCK_STREAM)) for _ in range(5)]
            port.bind(("127.0.0.1", server.port))
            port.listen(0)
            for one in others:
                one.setblocking(False)
                one.connect_ex(("127.0.0.1", server.port))
            result = program.dns_query(NAME, program.find_resolver("127.0.0.1"), 0.6)
        self.assertEqual((result["status"], result["tcp_problem"]),
                         ("TRUNCATED", "no answer in 0.6 s"))
        self.assertLess(result["ms"], 500)      # that of the answer over UDP

    def test_silence(self):
        self.assertNoHelp(lambda packet: [None], "no answer in 0.5 s", timeout=0.5)
        self.assertLess(self.took, 3)

    def test_trickle_does_not_extend_the_wait(self):
        def trickle(packet):
            whole = framed(reply_to(packet, records=[address_record("192.0.2.4")]))
            return [whole[place:place + 1] for place in range(len(whole))]
        self.assertNoHelp(trickle, "no answer in 0.6 s", timeout=0.6)
        self.assertLess(self.took, 3)

    def test_wrong_length(self):
        def whole(packet):
            return reply_to(packet, records=[address_record("192.0.2.5")])
        early = "the connection was closed too early"
        other = "what came is no answer to this question"
        self.assertNoHelp(lambda packet: [framed(whole(packet), 65535)], early)
        self.assertNoHelp(lambda packet: [framed(whole(packet), 900), None],
                          "no answer in 0.4 s", timeout=0.4)
        for size in (0, 1, 11, 12, 30):
            with self.subTest(size=size):
                self.assertNoHelp(lambda packet, size=size: [
                    framed(whole(packet), size)], other)

    def test_length_that_cuts_into_the_records(self):
        """As over UDP: an answer to the question, but one that cannot be read."""
        result = self.ask_twice(lambda packet: [framed(reply_to(
            packet, records=[address_record("192.0.2.6")]), len(packet) + 7)])
        self.assertEqual((result["status"], result["over_tcp"]), ("MALFORMED", True))

    def test_short_body(self):
        early = "the connection was closed too early"
        for size in (0, 1, 2, 3, 20):
            with self.subTest(size=size):
                self.assertNoHelp(lambda packet, size=size: [
                    framed(reply_to(packet))[:size]], early)

    def test_reply_to_something_else(self):
        record = address_record("192.0.2.77")
        for label, make in (
                ("name", lambda packet: reply_to(packet, records=[record], question=wire_name(
                    "other.example") + b"\x00\x01\x00\x01")),
                ("id", lambda packet: reply_to(packet, records=[record], txid=struct.unpack(
                    ">H", packet[:2])[0] ^ 0x0101)),
                ("query sent back", lambda packet: packet),
                ("no question", lambda packet: reply_to(packet, question=b""))):
            with self.subTest(label=label):
                self.assertNoHelp(lambda packet, make=make: [framed(make(packet))],
                                  "what came is no answer to this question")

    def test_cut_short_again(self):
        """There is no third question."""
        self.assertNoHelp(lambda packet: [framed(cut_short(packet))],
                          "the answer there was cut short too")

    def test_long_wait_says_what_it_waits_for(self):
        server = self.resolver(lambda packet, number: cut_short(packet))
        self.tcp_side(server, lambda packet, number: [None])
        program = self.load(server.port)
        program.NOTE_AFTER, program.NOTE_EVERY = 0.2, 0.4
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = program.query_with_retry(
                NAME, program.find_resolver("127.0.0.1"), 0.8, 2)
        self.assertEqual((result["status"], result["attempts"]), ("TRUNCATED", 1))
        self.assertEqual(re.sub(r"\d s so", "N s so", out.getvalue()), 2 * (
            "  ... waiting for resolver '127.0.0.1' to answer for '%s': once more, over "
            "TCP, N s so far, this ends after 0.8 s\n" % NAME))


class RunsWithBigAnswers(StopCase):

    def run_with_sides(self, over_udp, over_tcp, *options):
        self.server = self.resolver(over_udp)
        self.side = self.tcp_side(self.server, over_tcp)
        done = self.command("run", "--resolver", "127.0.0.1", *options,
                            port=self.server.port)
        self.assertNoTraceback(done)
        return done

    def test_result_is_judged_and_marked(self):
        """Every kind of question, and all kinds of results over TCP."""
        table = {
            "plain-shop.example": lambda packet: reply_to(packet, NXDOMAIN),
            BIG_ONE: lambda packet: reply_to(packet, records=[
                address_record("192.0.2.%d" % (7 * n % 250)) for n in range(60)],
                flags=AUTHENTICATED),
            "aliased.example.org": lambda packet: reply_to(packet, SERVFAIL),
            "mail-only.example": lambda packet: reply_to(packet, records=[
                address_record("0.0.0.0")])}

        def over_udp(packet, number):
            return (cut_short(packet) if number < 3 or question_name(packet) in table
                    else healthy(packet))

        def over_tcp(packet, number):
            return [framed(table.get(question_name(packet), lambda packet: reply_to(
                packet, NXDOMAIN))(packet))]
        done = self.run_with_sides(over_udp, over_tcp)
        self.assertEqual(done.returncode, 1, done.stdout)
        for start, line in (
                ("[control] resolver", "[control] resolver alive NXDOMAIN N ms OK [TCP]"),
                ("[control] full", "[control] full chain NXDOMAIN N ms OK [TCP]"),
                ("plain-shop", "plain-shop.example NXDOMAIN N ms does not exist [TCP]"),
                (BIG_ONE, BIG_ONE + " NOERROR N ms OK [AD] [TCP]"),
                ("aliased", "aliased.example.org SERVFAIL N ms ERROR ANSWER [TCP]"),
                ("mail-only", "mail-only.example NOERROR N ms BLOCKED? 0.0.0.0 [TCP]"),
                ("last-one", "last-one.co.example NOERROR N ms OK"),
                ("passed", "passed 4 failed 1 retired 1 blocked?: 1")):
            self.assertEqual(self.line(done, start), line)
        self.assertNotIn("runcated", done.stdout)
        self.assertEqual(self.names_where("retired = 1"), {"plain-shop.example"})
        self.assertEqual(len(self.side.asked), 6)

    def test_no_help_is_explained(self):
        """The name is not judged; a control without a usable answer has failed."""
        def over_udp(packet, number):
            return (cut_short(packet) if number == 2 or question_name(packet) == BIG_ONE
                    else healthy(packet))
        done = self.run_with_sides(over_udp, lambda packet, number: [
            framed(reply_to(packet), 400)])
        why = "over TCP: the connection was closed too early"
        self.assertEqual(self.line(done, BIG_ONE),
                         BIG_ONE + " TRUNCATED N ms truncated, not judged (%s)" % why)
        self.assertEqual(self.line(done, "passed"),
                         "passed 5 failed 1 retired 0 truncated 1")
        self.assertIn("  - chain control returned TRUNCATED (asked again %s)" % why,
                      done.stdout.splitlines())
        self.assertIn("Asking once more over TCP", done.stdout)
        self.assertEqual(self.used(), set(SITES))

    def test_ordinary_answers_are_not_asked_for_over_tcp(self):
        done = self.run_with_sides(healthy, lambda packet, number: [None])
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.side.asked, [])
        self.assertNotIn("TCP", done.stdout)

    def test_stopped_while_it_waits_over_tcp(self):
        reached = threading.Event()

        def over_tcp(packet, number):
            reached.set()
            return [None]
        server = self.resolver(lambda packet, number: cut_short(packet) if number == 5
                               else healthy(packet))
        self.tcp_side(server, over_tcp)
        with self.started("run", "--resolver", "127.0.0.1", "--timeout", "300",
                          port=server.port) as process:
            self.assertTrue(reached.wait(timeout=READ_LIMIT))
            process.send_signal(signal.SIGTERM)
            out, err = process.communicate(timeout=READ_LIMIT)
        self.assertEqual((process.returncode, err.decode()),
                         (143, self.STOPPED % "SIGTERM"))
        self.assertEqual(self.used(), set(server.asked[2:4]))
        self.assertNotIn(server.asked[4], out.decode())


if __name__ == "__main__":
    unittest.main()

# End of File #
