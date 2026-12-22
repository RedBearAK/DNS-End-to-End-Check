"""dns-e2e-check: building a query, and what is concluded from an answer.

The queries go to a stand-in resolver on 127.0.0.1, so what is tested is the
whole of dns_query: the packet it sends, the datagrams it takes for an answer,
and the result it returns.
Run: python3 -m unittest discover -s tests
"""

import struct
import time
import unittest

from e2e_support import (NOERROR, NXDOMAIN, REFUSED, SERVFAIL, ScriptCase,
                         address_record, alias_record, reply_to, wire_name)

NAME = "shop.weather-station.example"
AUTHENTICATED = 0x81A0      # response, RD, RA and AD
CUT_SHORT = 0x8380          # response, TC, RD and RA


class AnswerCase(ScriptCase):

    def ask(self, answer, name=NAME, timeout=5.0):
        """What dns_query returns when the resolver sends ANSWER(query)."""
        server = self.resolver(lambda packet, number: answer(packet))
        self.program = self.load(server.port)
        return self.program.dns_query(name, "127.0.0.1", timeout)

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

    def test_records_are_counted(self):
        result = self.ask(lambda packet: reply_to(packet, NOERROR, [
            alias_record("edge.cdn.example"),
            address_record("192.0.2.7", wire_name("edge.cdn.example")),
            address_record("198.51.100.20", wire_name("edge.cdn.example"))]))
        self.assertEqual((result["status"], result["rcode"], result["answers"]),
                         ("NOERROR", 0, 3))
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

    def test_truncated_flag_keeps_the_code_and_the_count(self):
        whole = address_record("192.0.2.31")
        for sent in ([whole], [whole, address_record("192.0.2.32")[:9]], []):
            with self.subTest(records=len(sent)):
                result = self.ask(lambda packet, sent=sent: reply_to(
                    packet, records=sent, flags=CUT_SHORT))
                self.assertEqual((result["status"], result["answers"]),
                                 ("NOERROR", len(sent)))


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


# --- next group ---

if __name__ == "__main__":
    unittest.main()

# End of File #
