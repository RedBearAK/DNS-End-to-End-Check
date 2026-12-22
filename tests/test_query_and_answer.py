"""dns-e2e-check: building a query, and what is concluded from an answer.

The queries go to a stand-in resolver on 127.0.0.1, so what is tested is the
whole of dns_query: the packet it sends, the datagrams it takes for an answer,
and the result it returns.
Run: python3 -m unittest discover -s tests
"""

import socket
import struct
import time
import unittest

from e2e_support import (NOERROR, NXDOMAIN, READ_LIMIT, REFUSED, SERVFAIL,
                         ScriptCase, address_record, alias_record, reply_to,
                         typed_record, wire_name)

NAME = "shop.weather-station.example"
AUTHENTICATED = 0x81A0      # response, RD, RA and AD
CUT_SHORT = 0x8380          # response, TC, RD and RA


class AnswerCase(ScriptCase):

    def ask(self, answer, name=NAME, timeout=5.0):
        """What dns_query returns when the resolver sends ANSWER(query)."""
        self.server = self.resolver(lambda packet, number: answer(packet))
        self.program = self.load(self.server.port)
        return self.program.dns_query(
            name, self.program.find_resolver("127.0.0.1"), timeout)

    def ask_ignored(self, answer):
        """For answers that must not be taken: a short wait, then TIMEOUT."""
        result = self.ask(answer, timeout=0.4)
        self.assertEqual(result["status"], "TIMEOUT")
        self.assertIsNone(result["rcode"])
        self.assertEqual(result["answers"], 0)


class Query(AnswerCase):

    def test_packet_is_one_recursive_question_for_an_address(self):
        packets = []

        def keep(packet):
            packets.append(packet)
            return reply_to(packet, NXDOMAIN)

        self.ask(keep)
        fields = struct.unpack(">HHHHHH", packets[0][:12])
        self.assertEqual(fields[1:], (0x0120, 1, 0, 0, 0))
        self.assertEqual(packets[0][12:],
                         wire_name(NAME) + struct.pack(">HH", 1, 1))

    def test_name_encoding(self):
        encode = self.load().encode_qname
        self.assertEqual(encode("a-b.example.org."), wire_name("a-b.example.org"))
        self.assertEqual(encode("b\u00fccher.example"),
                         wire_name("xn--bcher-kva.example"))
        longest = "x" * 63
        self.assertEqual(encode(longest + ".net"), wire_name(longest + ".net"))

    def test_label_over_the_limit_is_refused(self):
        encode = self.load().encode_qname
        with self.assertRaises(ValueError):
            encode("x" * 64 + ".net")


class ValidAnswers(AnswerCase):

    def test_addresses_are_counted(self):
        result = self.ask(lambda packet: reply_to(packet, NOERROR, [
            alias_record("edge.cdn.example"),
            address_record("192.0.2.7", wire_name("edge.cdn.example")),
            address_record("198.51.100.20", wire_name("edge.cdn.example"))]))
        self.assertEqual((result["status"], result["rcode"], result["answers"]),
                         ("NOERROR", 0, 2))
        self.assertGreaterEqual(result["ms"], 0)

    def test_name_without_an_address(self):
        result = self.ask(lambda packet: reply_to(packet, NOERROR))
        self.assertEqual((result["status"], result["answers"]), ("NOERROR", 0))

    def test_error_codes(self):
        for code, word in ((NXDOMAIN, "NXDOMAIN"), (SERVFAIL, "SERVFAIL"),
                           (REFUSED, "REFUSED"), (11, "RCODE11")):
            with self.subTest(word=word):
                result = self.ask(lambda packet, code=code: reply_to(packet, code))
                self.assertEqual((result["status"], result["rcode"]), (word, code))

    def test_authenticated_flag(self):
        signed = self.ask(lambda packet: reply_to(
            packet, records=[address_record("203.0.113.5")], flags=AUTHENTICATED))
        self.assertIs(signed["ad"], True)
        plain = self.ask(lambda packet: reply_to(
            packet, records=[address_record("203.0.113.5")]))
        self.assertIs(plain["ad"], False)

    def test_truncated_flag(self):
        whole = address_record("192.0.2.31")
        for sent in ([whole], [whole, address_record("192.0.2.32")[:9]], []):
            with self.subTest(records=len(sent)):
                result = self.ask(lambda packet, sent=sent: reply_to(
                    packet, records=sent, flags=CUT_SHORT))
                self.assertEqual((result["status"], result["rcode"], result["answers"]),
                                 ("TRUNCATED", None, 0))

    def test_truncated_flag_does_not_hide_an_error(self):
        result = self.ask(lambda packet: reply_to(packet, SERVFAIL, flags=CUT_SHORT))
        self.assertEqual((result["status"], result["rcode"]), ("SERVFAIL", 2))


class DatagramsThatAreNoAnswer(AnswerCase):

    def test_nothing_at_all(self):
        self.ask_ignored(lambda packet: None)

    def test_empty_datagram(self):
        self.ask_ignored(lambda packet: b"")

    def test_cut_inside_the_header(self):
        for size in (1, 2, 7, 11):
            with self.subTest(size=size):
                self.ask_ignored(lambda packet, size=size: reply_to(packet)[:size])

    def test_wrong_transaction_id(self):
        def other_id(packet):
            wrong = struct.unpack(">H", packet[:2])[0] ^ 0x0100
            return reply_to(packet, records=[address_record("192.0.2.66")], txid=wrong)
        self.ask_ignored(other_id)

    def test_right_answer_after_strays_is_taken(self):
        def strays_first(packet):
            wrong = struct.unpack(">H", packet[:2])[0] ^ 0x8001
            return [b"", reply_to(packet, SERVFAIL, txid=wrong), b"\x00" * 5,
                    reply_to(packet, NXDOMAIN)]
        self.assertEqual(self.ask(strays_first)["status"], "NXDOMAIN")


class WaitingEnds(AnswerCase):

    def test_strays_do_not_extend_the_wait(self):
        """Each stray used to start the whole timeout again."""
        def strays(packet):
            end = time.monotonic() + 3
            size = 1
            while time.monotonic() < end:
                time.sleep(0.1)
                size += 5
                yield b"\x00" * size
        started = time.monotonic()
        self.ask_ignored(strays)
        self.assertLess(time.monotonic() - started, 2)


class AnswersToSomethingElse(AnswerCase):

    def test_answer_to_another_question(self):
        record = address_record("192.0.2.77")
        for label, question in (
                ("name", wire_name("other.example") + b"\x00\x01\x00\x01"),
                ("type", wire_name(NAME) + b"\x00\x1c\x00\x01"),
                ("class", wire_name(NAME) + b"\x00\x01\x00\x03"),
                ("no question", b"")):
            with self.subTest(label=label):
                self.ask_ignored(lambda packet, question=question: reply_to(
                    packet, records=[record], question=question))

    def test_query_sent_back(self):
        self.ask_ignored(lambda packet: packet)

    def test_cut_inside_the_question(self):
        for size in (12, 13, 30, 12 + len(wire_name(NAME)) + 3):
            with self.subTest(size=size):
                self.ask_ignored(lambda packet, size=size: reply_to(
                    packet, records=[address_record("192.0.2.78")])[:size])

    def test_name_in_other_case_is_the_same_question(self):
        result = self.ask(lambda packet: reply_to(
            packet, records=[address_record("192.0.2.79")],
            question=wire_name(NAME.title()) + b"\x00\x01\x00\x01"))
        self.assertEqual((result["status"], result["answers"]), ("NOERROR", 1))

    def test_refusal_without_the_question_is_taken(self):
        result = self.ask(lambda packet: reply_to(packet, REFUSED, question=b""))
        self.assertEqual(result["status"], "REFUSED")


class BrokenAnswers(AnswerCase):

    def assertMalformed(self, answer):
        result = self.ask(answer)
        self.assertEqual((result["status"], result["rcode"], result["answers"]),
                         ("MALFORMED", None, 0))

    def test_fewer_records_than_claimed(self):
        self.assertMalformed(lambda packet: reply_to(packet, claimed=3))
        self.assertMalformed(lambda packet: reply_to(
            packet, records=[address_record("192.0.2.40")], claimed=2))

    def test_cut_inside_a_record(self):
        for missing in (1, 4, 6, 13, 15):
            with self.subTest(missing=missing):
                self.assertMalformed(lambda packet, missing=missing: reply_to(
                    packet, records=[alias_record("edge.example"),
                                     address_record("192.0.2.41")])[:-missing])

    def test_pointer_that_loops(self):
        def to_itself(packet):
            here = struct.pack(">H", 0xC000 | len(packet))
            return reply_to(packet, records=[address_record("192.0.2.42", here)])

        def in_a_circle(packet):
            onward = struct.pack(">H", 0xC000 | (len(packet) + 6))
            back = struct.pack(">H", 0xC000 | len(packet))
            return reply_to(packet, records=[
                address_record("192.0.2.43", b"\x03www" + onward + back)])
        self.limit_time(READ_LIMIT)
        self.assertMalformed(to_itself)
        self.assertMalformed(in_a_circle)

    def test_pointer_out_of_the_message(self):
        for owner in (b"\xff\xff", b"\xc0\x03", b"\x02ab\xc4\x00", b"\x80\x0c"):
            with self.subTest(owner=owner):
                self.assertMalformed(lambda packet, owner=owner: reply_to(
                    packet, records=[address_record("192.0.2.44", owner)]))

    def test_pointer_chain_that_ends_is_read(self):
        def chained(packet):
            first = alias_record("cdn.example", b"\x03www\xc0\x0c")
            second = struct.pack(">H", 0xC000 | len(packet))
            return reply_to(packet, records=[first, address_record("192.0.2.45", second)])
        self.assertEqual(self.ask(chained)["answers"], 1)

    def test_largest_datagram(self):
        most = 65507        # what fits into one UDP datagram over IPv4

        def padded(packet):
            return reply_to(packet, records=[address_record("192.0.2.46")]).ljust(
                most, b"\x5a")

        def many_records(packet):
            room = (most - len(packet)) // len(address_record("192.0.2.0"))
            return reply_to(packet, records=[address_record("192.0.2.%d" % (n * n % 251))
                                             for n in range(room)])
        self.assertEqual(self.ask(padded)["answers"], 1)
        self.assertGreater(self.ask(many_records)["answers"], 4000)
        self.assertMalformed(lambda packet: reply_to(packet, claimed=2).ljust(
            most, b"\xc3"))


class SenderOfTheReply(AnswerCase):

    def test_reply_from_another_port_is_not_taken(self):
        """Right in every other way, so only its sender gives it away."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.1", 0))

            def through_the_other(packet):
                other.sendto(reply_to(packet, records=[address_record("192.0.2.91")]),
                             self.server.client)
                return self.after
            self.after = None
            self.ask_ignored(through_the_other)
            self.after = b"not an answer"
            self.ask_ignored(through_the_other)

    def test_port_where_nothing_listens(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as closed:
            closed.bind(("127.0.0.1", 0))
            port = closed.getsockname()[1]
        program = self.load(port)
        result = program.query_with_retry(
            NAME, program.find_resolver("127.0.0.1"), 4.0, 3)
        self.assertEqual((result["status"], result["rcode"], result["attempts"]),
                         ("NO SERVER", None, 1))
        self.assertEqual(result["problem"], "nothing is answering DNS at '127.0.0.1'")
        self.assertLess(result["ms"], 2000)


class RecordsThatAreAddresses(AnswerCase):

    CASES = (
        ("alias and address", 1, "", [
            alias_record("edge.cdn.example"),
            address_record("192.0.2.7", wire_name("edge.cdn.example"))]),
        ("alias only", 0, "alias only", [alias_record("gone.cdn.example")]),
        ("two aliases only", 0, "alias only", [
            alias_record("gone.cdn.example"),
            alias_record("nowhere.example", wire_name("gone.cdn.example"))]),
        ("chain of three", 1, "", [
            alias_record("first.example"),
            alias_record("second.example", wire_name("first.example")),
            alias_record("third.example", wire_name("second.example")),
            address_record("203.0.113.3", wire_name("third.example"))]),
        ("text only", 0, "other records only", [typed_record(16, b"\x05hello")]),
        ("alias and text", 0, "other records only", [
            alias_record("edge.example"), typed_record(16, b"\x02ok")]),
        ("addresses among others, out of order", 2, "", [
            typed_record(16, b"\x03abc"), address_record("198.51.100.8"),
            typed_record(46, b"\x00" * 24), alias_record("later.example"),
            address_record("198.51.100.9", wire_name("later.example")),
            typed_record(28, b"\x20" * 16)]),
        ("address of another class", 0, "other records only", [
            typed_record(1, b"\xc0\x00\x02\x01", of_class=3)]),
        ("nothing", 0, "", []))

    def test_only_addresses_are_counted(self):
        for label, count, instead, records in self.CASES:
            with self.subTest(label=label):
                result = self.ask(lambda packet, records=records: reply_to(
                    packet, records=records))
                self.assertEqual(
                    (result["status"], result["answers"], result["instead"]),
                    ("NOERROR", count, instead))

    def test_address_of_a_wrong_length_is_malformed(self):
        for data in (b"", b"\xc0\x00\x02", b"\xc0\x00\x02\x01\x07"):
            with self.subTest(size=len(data)):
                self.assertEqual(self.ask(lambda packet, data=data: reply_to(
                    packet, records=[typed_record(1, data)]))["status"], "MALFORMED")


if __name__ == "__main__":
    unittest.main()

# End of File #
