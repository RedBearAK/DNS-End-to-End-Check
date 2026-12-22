"""dns-e2e-check: whole runs from the command line, against a stand-in resolver.

Asserted are the exit status and the lines a person reads.
Run: python3 -m unittest discover -s tests
"""

import re
import unittest

from e2e_support import (NOERROR, NXDOMAIN, SERVFAIL, ScriptCase, address_record,
                         alias_record, question_name, reply_to, write_list)

SITES = {
    "plain-shop.example": [address_record("192.0.2.10")],
    "two-addresses.example.net": [address_record("192.0.2.11"),
                                  address_record("198.51.100.12")],
    "aliased.example.org": [alias_record("edge.cdn.example"),
                            address_record("203.0.113.13", b"\x04edge\x03cdn\x07example\x00")],
    "mail-only.example": [],
    "last-one.co.example": [address_record("203.0.113.99")],
}


def healthy(packet, number=0):
    """Answers the sites from the table, NXDOMAIN for every other name."""
    name = question_name(packet)
    if name in SITES:
        return reply_to(packet, NOERROR, SITES[name])
    return reply_to(packet, NXDOMAIN)


class RunCase(ScriptCase):

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["%d,%s" % (250001 + place * place, name)
                                    for place, name in enumerate(SITES)])
        self.assertEqual(self.command("init").returncode, 0)

    def run_against(self, answer, *options):
        self.server = self.resolver(answer)
        done = self.command("run", "--resolver", "127.0.0.1", *options,
                            port=self.server.port)
        self.assertNoTraceback(done)
        return done

    def line(self, done, start):
        """The one printed line that begins with START, spaces and times evened out."""
        found = [line for line in done.stdout.splitlines()
                 if line.strip().startswith(start)]
        self.assertEqual(len(found), 1, done.stdout)
        return re.sub(r"\d+\.\d ms", "N ms", " ".join(found[0].split()))


class Runs(RunCase):

    def test_healthy_resolver(self):
        done = self.run_against(healthy)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.line(done, "[control] resolver alive"),
                         "[control] resolver alive NXDOMAIN N ms OK")
        self.assertEqual(self.line(done, "[control] full chain"),
                         "[control] full chain NXDOMAIN N ms OK")
        self.assertEqual(self.line(done, "two-addresses"),
                         "two-addresses.example.net NOERROR N ms OK")
        self.assertEqual(self.line(done, "mail-only"),
                         "mail-only.example NOERROR N ms NODATA (no A record)")
        self.assertEqual(self.line(done, "passed"), "passed 7 failed 0 retired 0")
        self.assertNotIn("FAILURES", done.stdout)
        self.assertRegex(self.server.asked[0], r"^[a-z0-9]{16}\.invalid$")
        self.assertRegex(self.server.asked[1], r"^[a-z0-9]{32}\.com$")
        self.assertEqual(sorted(self.server.asked[2:]), sorted(SITES))

    def test_resolver_that_never_answers(self):
        done = self.run_against(lambda packet, number: None,
                                "--timeout", "0.2", "--count", "3")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "[control] resolver alive"),
                         "[control] resolver alive TIMEOUT N ms UNEXPECTED")
        self.assertEqual(self.line(done, "passed"), "passed 0 failed 5 retired 0")
        self.assertIn("FAILURES:", done.stdout)
        self.assertIn("-> no answer after 2 attempts", done.stdout)
        self.assertEqual(len(self.server.asked), 2 + 3 * 2)

    def test_resolver_that_fails_every_lookup(self):
        done = self.run_against(lambda packet, number: reply_to(packet, SERVFAIL))
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "[control] full chain"),
                         "[control] full chain SERVFAIL N ms UNEXPECTED")
        self.assertEqual(self.line(done, "plain-shop"),
                         "plain-shop.example SERVFAIL N ms RESOLVER PROBLEM")
        self.assertEqual(self.line(done, "passed"), "passed 0 failed 7 retired 0")
        self.assertIn("  - chain control returned SERVFAIL", done.stdout.splitlines())
        self.assertIn("available   : 5", self.command("stats").stdout)

    def test_reserved_name_that_gets_an_address(self):
        def invents_addresses(packet, number):
            if question_name(packet).endswith(".invalid"):
                return reply_to(packet, records=[address_record("198.51.100.250")])
            return healthy(packet)
        done = self.run_against(invents_addresses)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "[control] resolver alive"),
                         "[control] resolver alive NOERROR N ms UNEXPECTED")
        self.assertEqual(self.line(done, "passed"), "passed 6 failed 1 retired 0")
        self.assertIn("  - liveness control returned NOERROR", done.stdout.splitlines())

    def test_slow_first_answer_is_no_failure(self):
        asked = set()

        def answers_the_second_time(packet, number):
            name = question_name(packet)
            if name in SITES and name not in asked:
                asked.add(name)
                return None
            return healthy(packet)
        done = self.run_against(answers_the_second_time, "--timeout", "0.5")
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("SLOW (resolved", self.line(done, "last-one"))
        self.assertEqual(self.line(done, "passed"),
                         "passed 7 failed 0 retired 0 slow 5")


class RetryAfterATimeout(RunCase):

    def test_unusable_second_answer_is_a_failure(self):
        """Any reply after a timeout used to count as a slow success."""
        replies = {
            "plain-shop.example": lambda packet: reply_to(packet, claimed=4),
            "mail-only.example": lambda packet: reply_to(packet, SERVFAIL),
            "last-one.co.example": lambda packet: reply_to(
                packet, records=SITES["last-one.co.example"])}
        asked = set()

        def answer(packet, number):
            name = question_name(packet)
            if name not in replies:
                return healthy(packet)
            if name not in asked:
                asked.add(name)
                return None
            return replies[name](packet)
        done = self.run_against(answer, "--timeout", "0.5")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(self.line(done, "plain-shop"),
                         "plain-shop.example MALFORMED N ms RESOLVER PROBLEM (x2)")
        self.assertEqual(self.line(done, "mail-only"),
                         "mail-only.example SERVFAIL N ms RESOLVER PROBLEM (x2)")
        self.assertIn("SLOW", self.line(done, "last-one"))
        self.assertEqual(self.line(done, "passed"),
                         "passed 5 failed 2 retired 0 slow 1")


class OptionValues(RunCase):

    def test_values_out_of_range_are_refused(self):
        for option, value in (("--count", "-1"), ("--count", "9" * 25),
                              ("--retries", "-1"), ("--timeout", "-3"),
                              ("--timeout", "0"), ("--timeout", "nan"),
                              ("--timeout", "1e300"), ("--timeout", "soon")):
            with self.subTest(option=option, value=value):
                done = self.run_against(healthy, "%s=%s" % (option, value))
                self.assertEqual(done.returncode, 2, done.stdout)
                self.assertIn("argument %s: " % option, done.stderr)
                self.assertEqual(self.server.asked, [])

    def test_values_at_the_limits_are_taken(self):
        done = self.run_against(healthy, "--count", "250000", "--retries", "0",
                                "--timeout", "3600")
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.line(done, "passed"), "passed 7 failed 0 retired 0")

    def test_resolver_that_is_no_address(self):
        for address in ("192.0.2..1", "x" * 70):
            with self.subTest(address=address):
                done = self.command("run", "--resolver", address, "--count", "1")
                self.assertNoTraceback(done)
                self.assertEqual(done.returncode, 1)
                self.assertIn("ERROR:", self.line(done, "[control] resolver alive"))


# --- next group ---

if __name__ == "__main__":
    unittest.main()

# End of File #
