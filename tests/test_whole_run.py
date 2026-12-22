"""dns-e2e-check: whole runs from the command line, against a stand-in resolver.

Asserted are the exit status and the lines a person reads.
Run: python3 -m unittest discover -s tests
"""

import ast
import contextlib
import fcntl
import io
import os
import pty
import re
import select
import signal
import sqlite3
import subprocess
import sys
import termios
import threading
import time
import unittest
from contextlib import closing
from unittest import mock

from e2e_support import (NOERROR, NXDOMAIN, READ_LIMIT, SCRIPT, SERVFAIL, ScriptCase,
                         address_record, alias_record, question_name, reply_to, write_list)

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

    def test_name_that_is_only_an_alias(self):
        silent_once = set()

        def answer(packet, number):
            name = question_name(packet)
            if name == "last-one.co.example" and name not in silent_once:
                silent_once.add(name)
                return None
            if name in ("aliased.example.org", "last-one.co.example"):
                return reply_to(packet, records=[alias_record("gone.example")])
            return healthy(packet)
        done = self.run_against(answer, "--timeout", "0.5")
        self.assertEqual(self.line(done, "aliased"), "aliased.example.org NOERROR "
                         "N ms NODATA (alias only, no address)")
        self.assertEqual(self.line(done, "last-one"), "last-one.co.example NOERROR "
                         "N ms NODATA (alias only, no address) (x2)")
        self.assertEqual(self.line(done, "passed"),
                         "passed 7 failed 0 retired 0 slow 1")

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
        # A name that timed out may not have been looked up: it stays unused.
        self.assertIn("available   : 5", self.command("stats").stdout)

    def test_resolver_that_fails_every_lookup(self):
        done = self.run_against(lambda packet, number: reply_to(packet, SERVFAIL))
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "[control] full chain"),
                         "[control] full chain SERVFAIL N ms UNEXPECTED")
        self.assertEqual(self.line(done, "plain-shop"),
                         "plain-shop.example SERVFAIL N ms ERROR ANSWER")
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
                         "plain-shop.example MALFORMED N ms ERROR ANSWER (x2)")
        self.assertEqual(self.line(done, "mail-only"),
                         "mail-only.example SERVFAIL N ms ERROR ANSWER (x2)")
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


class NamesThatDoNotExist(RunCase):

    def run_with_alive(self, alive, *options, slow=()):
        """A run in which only the names in ALIVE exist."""
        asked = set()

        def answer(packet, number):
            name = question_name(packet)
            if name in slow and name not in asked:
                asked.add(name)
                return None
            return healthy(packet) if name in alive else reply_to(packet, NXDOMAIN)
        return self.run_against(answer, *options)

    def assertRetired(self, count):
        self.assertIn("  retired     : %d  " % count, self.command("stats").stdout)

    def test_all_dead_is_a_failure_and_retires_nothing(self):
        done = self.run_with_alive(())
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(self.line(done, "last-one"),
                         "last-one.co.example NXDOMAIN N ms does not exist")
        self.assertEqual(self.line(done, "passed"), "passed 2 failed 1 retired 0")
        self.assertIn('the resolver answered "does not exist" for every real name '
                      "asked (5 of 5)", done.stdout)
        self.assertNotIn("raise --timeout", done.stdout)
        self.assertRetired(0)

    def test_all_dead_on_the_second_try_is_no_slow_success(self):
        done = self.run_with_alive((), "--timeout", "0.4", slow=tuple(SITES))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(self.line(done, "passed"), "passed 2 failed 1 retired 0")
        self.assertRetired(0)

    def test_one_alive_retires_the_others(self):
        done = self.run_with_alive(("aliased.example.org",))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.line(done, "passed"), "passed 3 failed 0 retired 4")
        self.assertRetired(4)

    def test_name_without_an_address_counts_as_alive(self):
        done = self.run_with_alive(("mail-only.example",))
        self.assertEqual(self.line(done, "passed"), "passed 3 failed 0 retired 4")

    def test_place_of_the_live_name_makes_no_difference(self):
        """The live answer may come first, in the middle or last."""
        for place in (1, 3, 5):
            with self.subTest(place=place):
                self.assertEqual(self.command("init", "--force").returncode, 0)

                def answer(packet, number, place=place):
                    if number == 2 + place:
                        return reply_to(packet, records=SITES["plain-shop.example"])
                    return reply_to(packet, NXDOMAIN)
                done = self.run_against(answer)
                self.assertEqual(done.returncode, 0, done.stdout)
                self.assertEqual(self.line(done, "passed"),
                                 "passed 3 failed 0 retired 4")
                self.assertRetired(4)

    def test_dead_and_failing_names_without_a_live_one(self):
        def answer(packet, number):
            code = SERVFAIL if number in (4, 5) else NXDOMAIN
            return reply_to(packet, code)
        done = self.run_against(answer)
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "passed"), "passed 2 failed 2 retired 0")
        self.assertNotIn("for every real name", done.stdout)
        self.assertIn("Not retired: 3 names", done.stdout)
        self.assertRetired(0)

    def test_count_of_one(self):
        done = self.run_with_alive((), "--count", "1")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(self.line(done, "passed"), "passed 2 failed 1 retired 0")
        self.assertIn("(1 of 1)", done.stdout)
        self.assertRetired(0)
        done = self.run_with_alive(tuple(SITES), "--count", "1")
        self.assertEqual(done.returncode, 0, done.stdout)

    def test_corpus_with_every_name_retired(self):
        self.run_with_alive(("aliased.example.org",))
        self.assertEqual(self.run_with_alive((), "--count", "1").returncode, 1)
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("UPDATE domains SET retired = 1")
            connection.commit()
        done = self.run_with_alive(())
        self.assertEqual(done.returncode, 1)
        self.assertIn("No names left to ask for", done.stderr)
        self.assertEqual(self.server.asked, [])


class TruncatedAnswers(RunCase):

    def cut_short(self, names, others=healthy):
        def answer(packet, number):
            if question_name(packet) in names:
                return reply_to(packet, flags=0x8380)
            return others(packet)
        return self.run_against(answer)

    def test_named_and_neither_passed_nor_failed(self):
        done = self.cut_short(("plain-shop.example", "mail-only.example"))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.line(done, "plain-shop"),
                         "plain-shop.example TRUNCATED N ms truncated, not judged "
                         "(over TCP: Connection refused)")
        self.assertEqual(self.line(done, "passed"),
                         "passed 5 failed 0 retired 0 truncated 2")
        self.assertIn("the answer was too big for one\n", done.stdout)
        self.assertNotIn("NODATA", done.stdout)
        self.assertIn("available   : 0", self.command("stats").stdout)

    def test_without_a_name_that_resolves_it_is_a_failure(self):
        done = self.cut_short(tuple(SITES))
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "passed"),
                         "passed 2 failed 1 retired 0 truncated 5")
        self.assertIn("  - 5 real names asked, and none could be shown to resolve",
                      done.stdout.splitlines())

    def test_dead_names_beside_truncated_ones_stay(self):
        done = self.cut_short(("plain-shop.example",),
                              lambda packet: reply_to(packet, NXDOMAIN))
        self.assertEqual(done.returncode, 1)
        self.assertEqual(self.line(done, "passed"),
                         "passed 2 failed 1 retired 0 truncated 1")
        self.assertIn("Not retired: 4 names", done.stdout)


class Waiting(RunCase):

    def silent_for_sites(self, packet, number):
        return None if question_name(packet) in SITES else healthy(packet)

    def test_long_wait_names_what_it_waits_for(self):
        done = self.run_against(self.silent_for_sites, "--timeout", "2.6",
                                "--count", "1")
        name = self.server.asked[2]
        waiting = [line for line in done.stdout.splitlines() if "waiting" in line]
        self.assertEqual(waiting, [
            "  ... waiting for resolver '127.0.0.1' to answer for '%s': try 1 of 2, "
            "2 s so far, this try ends after 2.6 s and another one follows" % name])
        self.assertNotIn("\r", done.stdout)

    def test_lines_repeat_across_tries(self):
        program = self.load(self.resolver(lambda packet, number: None).port)
        program.NOTE_AFTER, program.NOTE_EVERY = 0.3, 0.45
        with contextlib.redirect_stdout(io.StringIO()) as out:
            result = program.query_with_retry(
                "quiet-place.example", program.find_resolver("127.0.0.1"), 0.5, 2)
        self.assertEqual((result["status"], result["attempts"]), ("TIMEOUT", 3))
        lines = out.getvalue().splitlines()
        self.assertEqual([re.search(r"try \d of \d", line).group() for line in lines],
                         ["try 1 of 3", "try 2 of 3", "try 3 of 3"])

    def test_healthy_run_has_no_such_line(self):
        self.assertNotIn("waiting", self.run_against(healthy).stdout)

    def test_line_arrives_while_the_wait_goes_on(self):
        """Through a pipe too, with everything printed before it."""
        server = self.resolver(self.silent_for_sites)
        with self.started("run", "--resolver", "127.0.0.1", "--timeout", "40",
                          port=server.port) as process:
            seen = []
            self.limit_time(READ_LIMIT)
            while not seen or "waiting" not in seen[-1]:
                seen.append(process.stdout.readline().decode())
                self.assertTrue(seen[-1], "the output ended: %r" % seen)
            self.assertIsNone(process.poll())
        self.assertIn("full chain", "".join(seen))


class StopCase(RunCase):

    STOPPED = ("Stopped by %s. The names with a result above are recorded. A run is "
               "counted\nonly when its 'passed' line is shown.\n")
    SIGNALS = ((signal.SIGTERM, "SIGTERM", 143), (signal.SIGHUP, "SIGHUP", 129),
               (signal.SIGINT, "Ctrl+C", 130))

    def names_where(self, condition):
        with closing(sqlite3.connect(self.database)) as connection:
            return {row[0] for row in connection.execute(
                "SELECT name FROM domains WHERE " + condition)}

    def used(self):
        return self.names_where("used_at IS NOT NULL")

    def assertRuns(self, count):
        self.assertIn("test runs     : %d\n" % count, self.command("stats").stdout)

    def stop_when_asked(self, number, answer, sent=signal.SIGINT):
        """Start a run, send a signal (Ctrl+C) when question NUMBER is waiting."""
        reached = threading.Event()

        def silent_from_there(packet, count):
            if count >= number:
                reached.set()
                return None
            return answer(packet, count)
        server = self.resolver(silent_from_there)
        with self.started("run", "--resolver", "127.0.0.1", "--timeout", "40",
                          port=server.port) as process:
            self.assertTrue(reached.wait(timeout=READ_LIMIT))
            process.send_signal(sent)
            out, err = process.communicate(timeout=READ_LIMIT)
        return process.returncode, out.decode(), err.decode(), server.asked

    def run_with(self, before, *added, answer=healthy):
        """A run of the script with the lines ADDED in front of the line BEFORE."""
        space = before[:len(before) - len(before.lstrip())]
        self.script_changes = [
            (before, "".join(space + line + "\n" for line in added) + before)]
        server = self.resolver(answer)
        with self.started("run", "--resolver", "127.0.0.1", port=server.port) as process:
            out, err = process.communicate(timeout=READ_LIMIT)
        self.script_changes = []
        return process.returncode, out.decode(), err.decode(), server.asked


def send(*signals):
    """A line of Python with which the script sends itself SIGNALS."""
    return "; ".join("os.kill(os.getpid(), %d)" % one for one in signals)


class StoppedWithControlC(StopCase):

    def test_during_the_controls(self):
        code, out, err, asked = self.stop_when_asked(2, healthy)
        self.assertEqual((code, self.used()), (130, set()))
        self.assertEqual(err, self.STOPPED % "Ctrl+C")

    def test_dead_names_are_retired_once_another_one_resolved(self):
        def third_and_fifth_dead(packet, number):
            return (reply_to(packet, records=SITES["plain-shop.example"])
                    if number == 4 else reply_to(packet, NXDOMAIN))
        for number, retired in ((4, []), (5, [2]), (6, [2, 4]), (7, [2, 4, 5])):
            with self.subTest(number=number):
                self.assertEqual(self.command("init", "--force").returncode, 0)
                code, out, err, asked = self.stop_when_asked(number, third_and_fifth_dead)
                self.assertEqual(code, 130)
                self.assertEqual(self.names_where("retired = 1"),
                                 {asked[place] for place in retired})

    def test_during_another_command(self):
        program = self.load()
        with mock.patch.object(program, "cmd_stats", side_effect=KeyboardInterrupt), \
                mock.patch.object(program.sys, "argv", ["dns-e2e-check", "stats"]), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            try:
                code = program.main()
            except KeyboardInterrupt:
                code = "not caught"
        self.assertEqual(code, 130)
        self.assertEqual(err.getvalue(), "Stopped by Ctrl+C.\n")


class RangesInMessages(RunCase):

    def test_message_gives_the_allowed_range(self):
        whole = "is not a whole number from 0 to 250000"
        for option, value, allowed in (
                ("--count", "-1", whole), ("--count", "250001", whole),
                ("--count", "2.5", whole), ("--retries", "many", "is not a whole number from 0 to 20"),
                ("--timeout", "0", "is not a number of seconds from 0.1 to 3600"),
                ("--timeout", "soon", "is not a number of seconds from 0.1 to 3600")):
            with self.subTest(option=option, value=value):
                done = self.command("run", option, value)
                self.assertEqual(done.returncode, 2)
                self.assertIn("argument %s: '%s' %s" % (option, value, allowed),
                              done.stderr)


class QuotedValues(RunCase):

    def test_run(self):
        self.write("resolv.conf", "nameserver 127.0.0.1\nnameserver 192.0.2.201\n")
        server = self.resolver(lambda packet, number: reply_to(packet, SERVFAIL)
                               if question_name(packet) == "mail-only.example"
                               else healthy(packet))
        done = self.command("run", port=server.port)
        self.assertIn("Resolver under test: '127.0.0.1'   (from '%s')"
                      % self.resolv_conf, done.stdout.splitlines())
        self.assertIn("Note: '%s' lists 2 nameservers ('127.0.0.1', '192.0.2.201'); "
                      "testing the first." % self.resolv_conf, done.stdout.splitlines())
        self.assertIn("  - 'mail-only.example' -> SERVFAIL", done.stdout.splitlines())

    def test_no_answer(self):
        done = self.run_against(lambda packet, number: None, "--timeout", "0.3",
                                "--count", "1", "--retries", "0")
        self.assertIn("  - '%s' -> no answer after 1 attempt (0.3s)"
                      % self.server.asked[2], done.stdout.splitlines())

    def test_other_commands(self):
        self.assertIn("corpus file   : '%s'" % self.database,
                      self.command("stats").stdout.splitlines())
        self.assertIn("Downloading Tranco list from 'file://%s' (" % self.list_file,
                      self.command("init", "--force").stderr)
        self.assertIn("No nameserver found in '%s'." % self.resolv_conf,
                      self.command("run").stderr)


class FirstRunWithoutNames(ScriptCase):
    """At a terminal the question is asked through a real pseudo-terminal."""

    QUESTION = "Download it now? Waiting for your answer, y or n [n]: "

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["%d,%s" % (250001 + 3 * place, name)
                                    for place, name in enumerate(SITES)])
        self.server = self.resolver(healthy)

    def at_terminal(self, typed):
        """Run at a pseudo-terminal; returns the exit status and all that was shown."""
        ours, theirs = pty.openpty()
        self.addCleanup(os.close, ours)
        surroundings = self.surroundings()
        surroundings.update(stdin=theirs, stdout=theirs, stderr=theirs)
        process = subprocess.Popen(
            [sys.executable, self.script_copy(self.server.port), "run",
             "--resolver", "127.0.0.1"], **surroundings)
        os.close(theirs)
        shown, limit = b"", time.monotonic() + 30
        try:
            while time.monotonic() < limit:
                if typed and shown.endswith(self.QUESTION.encode()):
                    os.write(ours, typed)
                    typed = None
                if not select.select([ours], [], [], 0.2)[0]:
                    continue
                try:
                    part = os.read(ours, 4096)
                except OSError:         # the other end is closed
                    break
                if not part:
                    break
                shown += part
            return process.wait(timeout=10), shown.decode(errors="replace").replace("\r\n", "\n")
        finally:
            process.kill()
            process.wait(timeout=10)

    def assertNothingMade(self):
        self.assertEqual(self.server.asked, [])
        self.assertFalse(os.path.exists(self.path(".local")))

    def test_question_says_what_is_needed(self):
        code, shown = self.at_terminal(b"n\n")
        self.assertEqual(shown.count(self.QUESTION), 1, shown)
        for part in ("A run needs a list of names, and there is none yet.",
                     "from 'file://%s'" % self.list_file, "about 10 MiB",
                     "kept in '%s'" % self.database):
            self.assertIn(part, shown)

    def test_yes_downloads_and_goes_on_with_the_run(self):
        for typed in (b"y\n", b"YES\n", b" yes \n"):
            with self.subTest(typed=typed):
                code, shown = self.at_terminal(typed)
                self.assertEqual(code, 0, shown)
                self.assertIn("Corpus built: 5 domains", shown)
                self.assertIn("passed 7   failed 0   retired 0", shown)
                os.remove(self.database)

    def test_anything_else_is_no(self):
        for typed in (b"\n", b"n\n", b"no\n", b"yess\n", b"ok\n", b"\xff\xfe\n",
                      b"\x04"):
            with self.subTest(typed=typed):
                code, shown = self.at_terminal(typed)
                self.assertEqual(code, 1, shown)
                self.assertIn("Corpus is empty. This command fills it:\n  ", shown)
                self.assertNotIn("Traceback", shown)
                self.assertNotIn("Downloading", shown)
                self.assertNothingMade()

    def test_yes_but_the_list_cannot_be_read(self):
        self.write("list.zip", "not a zip at all")
        code, shown = self.at_terminal(b"y\n")
        self.assertEqual(code, 1, shown)
        self.assertIn("Could not get the list", shown)
        self.assertNothingMade()

    def test_no_question_without_a_terminal_on_both_sides(self):
        for place in ("neither", "stdin", "stdout"):
            with self.subTest(terminal=place):
                ours, theirs = pty.openpty()
                surroundings = self.surroundings()
                if place != "neither":
                    surroundings[place] = theirs
                process = subprocess.Popen(
                    [sys.executable, self.script_copy(self.server.port)], **surroundings)
                out, err = process.communicate(timeout=20)
                os.close(theirs)
                os.close(ours)
                self.assertEqual(process.returncode, 1)
                self.assertNotIn(b"Waiting for your answer", (out or b"") + err)
                self.assertIn(b"Corpus is empty. This command fills it:\n  ", err)
                self.assertNothingMade()

    def test_empty_database_is_asked_about_too(self):
        self.assertEqual(self.command("init").returncode, 0)
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("DELETE FROM domains")
            connection.commit()
        code, shown = self.at_terminal(b"y\n")
        self.assertEqual(code, 0, shown)


class StartingTheCorpusAgain(RunCase):

    def setUp(self):
        super().setUp()
        self.assertEqual(self.run_against(healthy, "--count", "4").returncode, 0)

    def used(self):
        with closing(sqlite3.connect(self.database)) as connection:
            return connection.execute("SELECT COUNT(*) FROM domains "
                                      "WHERE used_at IS NOT NULL").fetchone()[0]

    def test_refused_resolver_changes_nothing(self):
        for options, code in ((("--resolver", "192.0.2..1"), 2), ((), 1)):
            with self.subTest(options=options):
                done = self.command("run", *options)
                self.assertEqual(done.returncode, code)
                self.assertNotIn("Corpus exhausted", done.stderr)
                self.assertEqual(self.used(), 4)

    def test_controls_are_asked_first(self):
        marks = []

        def answer(packet, number):
            marks.append(self.used())
            return healthy(packet)
        done = self.run_against(answer, "--count", "3")
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("Corpus exhausted", done.stderr)
        self.assertEqual(marks[:3], [4, 4, 0])
        self.assertEqual(len(marks), 5)


class OutputThatTakesOnlyAscii(RunCase):

    def setUp(self):
        super().setUp()
        self.variables["PYTHONIOENCODING"] = "ascii:strict"

    def test_own_texts_are_ascii(self):
        """Every string the program can print, seen in its source."""
        with open(SCRIPT, encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        texts = {id(node.body[0].value) for node in ast.walk(tree)
                 if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef))
                 and ast.get_docstring(node)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and id(node) not in texts:
                with self.subTest(line=node.lineno):
                    node.value.encode("ascii")

    def test_values_from_outside_do_not_stop_a_run(self):
        other = self.path("donn\u00e9es.db")
        write_list(self.list_file, ["250001,first.example", "250002,second.example",
                                    "250005,plain.example"])
        done = self.command("init", "--db", other)
        self.assertEqual(done.returncode, 0, done.stderr)
        with closing(sqlite3.connect(other)) as connection:     # as if from elsewhere
            connection.execute("UPDATE domains SET name = 'b\u00fccher.example' "
                               "WHERE rank = 250001")
            connection.execute("UPDATE domains SET name = '\u5e97.example' "
                               "WHERE rank = 250002")
            connection.commit()

        def answer(packet, number):
            return reply_to(packet, SERVFAIL if number > 2 else NXDOMAIN)
        for count in ("2", "3"):        # the second one starts the corpus again
            done = self.run_against(answer, "--count", count, "--db", other)
            self.assertEqual(done.returncode, 1, done.stderr)
            self.assertIn("FAILURES:", done.stdout)
        self.assertIn("b\\xfccher.example", done.stdout)
        self.assertIn("\\u5e97.example", done.stdout)
        done = self.command("stats", "--db", other)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("donn\\xe9es.db", done.stdout)


class WordsAboutTries(RunCase):

    def test_waiting_line_says_what_follows_the_try(self):
        program = self.load(self.resolver(lambda packet, number: None).port)
        program.NOTE_AFTER, program.NOTE_EVERY = 0.2, 0.5
        with contextlib.redirect_stdout(io.StringIO()) as out:
            program.query_with_retry("quiet-place.example",
                                     program.find_resolver("127.0.0.1"), 0.5, 2)
        self.assertEqual(
            [line.partition(" so far, ")[2] for line in out.getvalue().splitlines()],
            ["this try ends after 0.5 s and another one follows",
             "this try ends after 0.5 s and another one follows",
             "this last try ends after 0.5 s"])

    def test_failure_note_for_one_try_and_for_more(self):
        for retries, words in (("0", "1 attempt (0.2s)"),
                               ("1", "2 attempts (0.2s each)"),
                               ("3", "4 attempts (0.2s each)")):
            with self.subTest(retries=retries):
                done = self.run_against(lambda packet, number: None, "--timeout", "0.2",
                                        "--count", "1", "--retries", retries)
                self.assertIn("  - '%s' -> no answer after %s"
                              % (self.server.asked[2], words), done.stdout.splitlines())


class WhatTheHelpSays(RunCase):

    def test_help_promises_no_conclusion(self):
        """The tool shows results; what they mean is left to the reader."""
        shown = self.command("--help").stdout
        self.assertIn("Shows how a DNS resolver answers", " ".join(shown.split()))
        for word in ("verif", "prove", "diagnos", "never-before"):
            self.assertNotIn(word, shown.lower())


class QuestionsThatCannotBeSent(RunCase):

    def test_plain_result_and_the_reason_in_the_list(self):
        """The system refuses to send to the broadcast address by itself."""
        done = self.command("run", "--resolver", "255.255.255.255", "--count", "2")
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1, done.stdout)
        above, _, below = done.stdout.partition("FAILURES:")
        self.assertNotIn("Errno", above)
        rows = [line for line in above.splitlines() if " ms  " in line]
        self.assertEqual(len(rows), 4, above)
        self.assertEqual({row.index("NOT SENT") for row in rows[:2]}, {27})
        self.assertEqual({row.index("NOT SENT") for row in rows[2:]}, {41})
        self.assertEqual({row.index(" ms  ") for row in rows[:2]}, {44})
        self.assertEqual({row.index(" ms  ") for row in rows[2:]}, {58})
        for row in rows[2:]:
            self.assertTrue(row.endswith(" ms  could not be sent"), row)
        self.assertRegex(below, r"- liveness control: could not be sent \(\[Errno \d+\] ")
        self.assertRegex(below, r"- chain control: could not be sent \(\[Errno \d+\] ")
        self.assertRegex(below, r"- '[a-z.-]+' -> could not be sent \(\[Errno \d+\] ")
        self.assertNotIn("raise --timeout", below)
        self.assertIn("available   : 5", self.command("stats").stdout)


class NumbersInOptions(RunCase):

    def test_refused_values(self):
        count, retries = "a whole number from 0 to 250000", "a whole number from 0 to 20"
        timeout = "a number of seconds from 0.1 to 3600"
        for option, value, allowed in (
                ("--count", "1_0", count), ("--count", "\u0663", count),
                ("--count", "+4", count), ("--count", " 4", count), ("--count", "", count),
                ("--retries", "21", retries), ("--retries", "2_0", retries),
                ("--retries", "\u00b2", retries),
                ("--timeout", "0.09", timeout), ("--timeout", "3600.1", timeout),
                ("--timeout", "1_0", timeout), ("--timeout", "\u0665", timeout),
                ("--timeout", "1e2", timeout), ("--timeout", "inf", timeout),
                ("--timeout", ".", timeout), ("--timeout", "5.5.5", timeout)):
            with self.subTest(option=option, value=value):
                done = self.command("run", "--resolver", "127.0.0.1",
                                    "%s=%s" % (option, value))
                self.assertEqual(done.returncode, 2, done.stdout)
                self.assertIn("'%s' is not %s" % (value, allowed), done.stderr)

    def test_values_at_the_edges(self):
        for options in (("--timeout", "0.1", "--count", "0"), ("--timeout", ".5"),
                        ("--timeout", "7.", "--retries", "20"), ("--count", "007")):
            with self.subTest(options=options):
                self.assertEqual(self.run_against(healthy, *options).returncode, 0)

    def test_stats_for_a_count_of_zero(self):
        self.assertNotIn("before recycling", self.command("stats", "--count", "0").stdout)
        self.assertIn("At 3 domains/run that is 1 more run before recycling.",
                      self.command("stats", "--count", "3").stdout)


class NamesUsedWhateverHappens(StopCase):

    def test_reader_of_the_output_goes_away(self):
        """A real pipe; each line is written at once, as on a terminal."""
        self.variables["PYTHONUNBUFFERED"] = "1"
        reached, go_on = threading.Event(), threading.Event()

        def answer(packet, number):
            if number == 5:
                reached.set()       # so four lines are written, to their ends
                go_on.wait(timeout=20)
            return healthy(packet)
        server = self.resolver(answer)
        with self.started("run", "--resolver", "127.0.0.1", "--timeout", "30",
                          port=server.port) as process:
            self.assertTrue(reached.wait(timeout=20))
            process.stdout.close()
            go_on.set()
            self.limit_time(READ_LIMIT)
            err = process.stderr.read()
            self.assertEqual(process.wait(timeout=20), 1)
        self.assertEqual(err, b"")
        self.assertEqual(len(server.asked), 5)
        self.assertEqual(self.used(), set(server.asked[2:]))
        self.assertIn("test runs     : 0", self.command("stats").stdout)

    def test_reader_gone_when_the_output_is_written_at_the_end(self):
        reader, writer = os.pipe()
        os.close(reader)
        surroundings = self.surroundings()
        surroundings["stdout"] = writer
        for command in ("run", "stats", "--help", "--version"):
            with self.subTest(command=command):
                done = subprocess.run(
                    [sys.executable, self.script_copy(self.resolver(healthy).port),
                     command, "--resolver", "127.0.0.1"], timeout=30, **surroundings)
                self.assertEqual((done.returncode, done.stderr), (1, b""))
        surroundings.update(stdout=subprocess.PIPE, stderr=writer)
        # With nowhere to say why, a refused command line is a 2 or, where Python's
        # own argparse passes the failed write on (3.10), a 1.
        for arguments, statuses in ((["--count", "many"], (1, 2)),
                                    (["stats", "--db", "absent"], (1,))):
            with self.subTest(arguments=arguments):
                done = subprocess.run([sys.executable, self.script_copy()] + arguments,
                                      timeout=30, **surroundings)
                self.assertIn(done.returncode, statuses)
                self.assertEqual(done.stdout, b"")
        os.close(writer)
        self.assertEqual(self.used(), set(SITES))

    def test_reader_gone_once_the_run_is_recorded(self):
        """The run stays as it was recorded, with its failed name unused."""
        def answer(packet, number):
            if question_name(packet) == "plain-shop.example":
                return reply_to(packet, SERVFAIL)
            return healthy(packet)
        code, out, err, asked = self.run_with(
            '        print("passed %d ', "reader, writer = os.pipe()", "os.close(reader)",
            "os.dup2(writer, 1)", answer=answer)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(self.used(), set(SITES) - {"plain-shop.example"})
        self.assertRuns(1)

    def database_that_refuses(self, change, condition="1"):
        """Let the database refuse a CHANGE, once CONDITION holds."""
        with closing(sqlite3.connect(self.database)) as connection:
            connection.execute("CREATE TRIGGER refusal BEFORE %s WHEN %s BEGIN "
                               "SELECT RAISE(ABORT, 'no more room'); END"
                               % (change, condition))
            connection.commit()

    def assertRecordedAsShown(self, done, count):
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stderr, (
            "Cannot use the database '%s': no more room\nOnly the names with a result "
            "above are recorded, and this run is not counted.\n" % self.database))
        shown = {name for name in SITES if "  %s " % name in done.stdout}
        self.assertEqual(len(shown), count, done.stdout)
        self.assertEqual(self.used(), shown)
        self.assertNotIn("passed", done.stdout)
        self.assertRuns(0)

    def test_database_error_at_the_end(self):
        self.database_that_refuses("INSERT ON runs")
        self.assertRecordedAsShown(self.run_against(healthy, "--count", "3"), 3)

    def test_database_error_in_the_middle(self):
        self.database_that_refuses(
            "UPDATE ON domains",
            "(SELECT COUNT(*) FROM domains WHERE used_at IS NOT NULL) = 2")
        self.assertRecordedAsShown(self.run_against(healthy), 2)
        self.assertEqual(len(self.server.asked), 2 + 3)     # and then no more

    def test_collection_replaced_during_the_run(self):
        """A name that is no longer there cannot be recorded."""
        def answer(packet, number):
            if number == 5:
                with closing(sqlite3.connect(self.database)) as connection:
                    connection.execute("DELETE FROM domains WHERE name = ?",
                                       (question_name(packet),))
                    connection.commit()
            return healthy(packet)
        done = self.run_against(answer)
        self.assertEqual(done.returncode, 1)
        self.assertIn("a name asked in this run is no longer in it\nOnly the names with "
                      "a result above are recorded", done.stderr)
        self.assertNotIn(self.server.asked[4], done.stdout)
        self.assertEqual(self.used(), set(self.server.asked[2:4]))
        self.assertRuns(0)

    def test_any_other_error(self):
        server = self.resolver(healthy)
        program = self.load(server.port)
        real, asked = program.query_with_retry, []

        def fails_the_third_time(name, *others):
            asked.append(name)
            if len(asked) == 3:
                raise RuntimeError("unforeseen")
            return real(name, *others)
        with mock.patch.object(program, "query_with_retry", fails_the_third_time), \
                mock.patch.object(signal, "signal"), \
                mock.patch.object(program.sys, "argv", [
                    "dns-e2e-check", "run", "--resolver", "127.0.0.1"]), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "unforeseen"):
                program.main()
        self.assertEqual(self.used(), set(asked[:2]))

    def test_output_that_is_full(self):
        if not os.path.exists("/dev/full"):
            self.skipTest("no /dev/full here")
        surroundings = self.surroundings()
        with open("/dev/full", "w") as full:
            surroundings["stdout"] = full
            done = subprocess.run(
                [sys.executable, self.script_copy(), "stats"], timeout=30, **surroundings)
        self.assertEqual(done.returncode, 1)
        self.assertNotIn(b"Traceback", done.stderr)
        self.assertIn(b"Stopped by an error of the system: ", done.stderr)


class DatabaseThatCannotBeWritten(StopCase):

    @unittest.skipIf(os.geteuid() == 0, "root may write everywhere")
    def test_refused_before_the_first_question(self):
        folder = os.path.dirname(self.database)
        self.script_copy()
        for path, mode in ((self.database, 0o400), (folder, 0o500)):
            with self.subTest(path=path):
                usual = os.stat(path).st_mode
                os.chmod(path, mode)
                try:
                    done = self.run_against(healthy)
                finally:
                    os.chmod(path, usual)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertRegex(done.stderr, "^Cannot use the database '%s': [^\n]*"
                                 "(readonly|unable to open)[^\n]*\n$"
                                 % re.escape(self.database))
                self.assertEqual(self.server.asked, [])

    def test_check_changes_nothing(self):
        with open(self.database, "rb") as handle:
            before = handle.read()
        self.assertEqual(self.command("run").returncode, 1)     # it has no resolver
        with open(self.database, "rb") as handle:
            self.assertEqual(handle.read(), before)


class StoppedByASignal(StopCase):

    def test_while_a_name_is_waited_for(self):
        """The names before it are recorded, and it stays as it was."""
        for sent, name, status in self.SIGNALS:
            for number in (2, 3, 5, 7):     # the first two are the controls
                with self.subTest(name=name, number=number):
                    self.assertEqual(self.command("init", "--force").returncode, 0)
                    code, out, err, asked = self.stop_when_asked(number, healthy, sent)
                    self.assertEqual((code, err), (status, self.STOPPED % name))
                    self.assertNotIn("passed", out)
                    self.assertEqual(self.used(), set(asked[2:number - 1]))
                    self.assertEqual({one for one in SITES if "  %s " % one in out},
                                     self.used())
        self.assertRuns(0)

    def test_between_two_names(self):
        for sent, name, status in self.SIGNALS:
            with self.subTest(name=name):
                self.assertEqual(self.command("init", "--force").returncode, 0)
                code, out, err, asked = self.run_with(
                    '        r = query_with_retry(row["name"]',
                    "if row is rows[3]: " + send(sent))
                self.assertEqual((code, err), (status, self.STOPPED % name))
                self.assertEqual(len(asked), 2 + 3)
                self.assertEqual(self.used(), set(asked[2:]))
                self.assertNotIn("passed", out)
        self.assertRuns(0)

    def test_around_the_record_of_a_name(self):
        """A name with a line is recorded; one without may be, never the reverse."""
        for before, recorded in (("        gone = dead if resolved", 2),
                                 ('        tries = "" if r[', 3)):
            with self.subTest(before=before):
                self.assertEqual(self.command("init", "--force").returncode, 0)
                code, out, err, asked = self.run_with(
                    before, "if row is rows[2]: " + send(signal.SIGTERM))
                self.assertEqual(code, 143)
                self.assertEqual(self.used(), set(asked[2:2 + recorded]))
                self.assertEqual({one for one in SITES if "  %s " % one in out},
                                 set(asked[2:4]))

    def test_during_the_record_of_a_name(self):
        """What was not committed is undone as a whole."""
        code, out, err, asked = self.run_with(
            "        if changed != 1 + len(gone):", "if gone: " + send(signal.SIGTERM),
            answer=lambda packet, number: healthy(packet) if number != 3
            else reply_to(packet, NXDOMAIN))
        self.assertEqual(code, 143)
        self.assertEqual(self.names_where("retired = 1"), set())
        self.assertEqual(self.used(), {asked[2]})

    def test_before_and_during_the_count_of_the_run(self):
        """Counted with the line that says so, or neither."""
        for sent, name, status in self.SIGNALS:
            for before, counted in (('    print("=" * 68, flush=True)\n', False),
                                    ("        with conn:\n            conn.execute(\n"
                                     '                "INSERT INTO runs', True),
                                    ('        print("passed %d ', True)):
                with self.subTest(name=name, before=before):
                    os.remove(self.database)
                    self.assertEqual(self.command("init").returncode, 0)
                    code, out, err, asked = self.run_with(before, send(sent))
                    self.assertEqual((code, err), (status, self.STOPPED % name))
                    self.assertEqual("passed 7   failed 0" in out, counted)
                    self.assertEqual(self.used(), set(SITES))
                    self.assertRuns(int(counted))

    def test_several_signals_at_once(self):
        """The lowest number comes first, and the others change nothing."""
        code, out, err, asked = self.run_with(
            '        print("passed %d ', send(signal.SIGTERM, signal.SIGHUP, signal.SIGINT))
        self.assertEqual((code, err), (129, self.STOPPED % "SIGHUP"))

    def test_further_signals_on_the_way_out(self):
        self.script_changes = [("    for stream, text in ",
                                "    %s\n    for stream, text in " % send(
                                    signal.SIGHUP, signal.SIGINT, signal.SIGTERM))]
        code, out, err, asked = self.stop_when_asked(4, healthy, signal.SIGTERM)
        self.assertEqual((code, err), (143, self.STOPPED % "SIGTERM"))
        self.assertEqual(self.used(), {asked[2]})

    def test_terminal_window_is_closed(self):
        """Nothing can be written any more, and the exit status is still that of
        the signal."""
        reached = threading.Event()

        def answer(packet, number):
            if number < 5:
                return healthy(packet)
            reached.set()
        server = self.resolver(answer)
        ours, theirs = pty.openpty()

        def own_terminal():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            signal.signal(signal.SIGHUP, signal.SIG_DFL)
        surroundings = self.surroundings()
        surroundings.update(stdin=theirs, stdout=theirs, stderr=theirs)
        process = subprocess.Popen(
            [sys.executable, self.script_copy(server.port), "run", "--resolver",
             "127.0.0.1", "--timeout", "40"], preexec_fn=own_terminal, **surroundings)
        try:
            os.close(theirs)
            self.assertTrue(reached.wait(timeout=READ_LIMIT))
            os.close(ours)
            self.assertEqual(process.wait(timeout=READ_LIMIT), 129)
        finally:
            process.kill()
            process.wait(timeout=10)
        self.assertEqual(self.used(), set(server.asked[2:4]))
        self.assertRuns(0)

    def test_signal_that_was_switched_off_stays_off(self):
        """As nohup does it."""
        reached, go_on = threading.Event(), threading.Event()

        def answer(packet, number):
            if number == 4:
                reached.set()
                go_on.wait(timeout=20)
            return healthy(packet)
        server = self.resolver(answer)
        with self.started("run", "--resolver", "127.0.0.1", "--timeout", "30",
                          port=server.port, ignoring=(signal.SIGHUP,)) as process:
            self.assertTrue(reached.wait(timeout=20))
            process.send_signal(signal.SIGHUP)
            go_on.set()
            out, err = process.communicate(timeout=20)
        self.assertEqual((process.returncode, err), (0, b""))
        self.assertIn(b"passed 7", out)


class SignalsWhileTheProgramEnds(StopCase):

    # Python has put back the usual effect of the signals when it clears a module.
    WHILE_CLEARED = ("class Last:", "    def __del__(self, kill=os.kill, own=os.getpid()):",
                     "        kill(own, %d)", "last = Last()")

    def ended_with(self, late, *more):
        """A run that is sent the signal LATE while Python shuts down."""
        added = [line.replace("%d", str(int(late))) for line in self.WHILE_CLEARED]
        return self.run_with('if __name__ == "__main__":', *added, *more)

    def test_after_a_complete_run(self):
        for late in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            with self.subTest(late=late):
                self.assertEqual(self.command("reset").returncode, 0)
                code, out, err, asked = self.ended_with(late)
                self.assertEqual((code, err), (0, ""))
                self.assertIn("passed 7", out)
        self.assertRuns(3)

    def test_after_a_run_that_was_stopped(self):
        """The first signal decides the exit status and what is said."""
        for first, late in ((signal.SIGTERM, signal.SIGTERM), (signal.SIGHUP, signal.SIGTERM),
                            (signal.SIGTERM, signal.SIGHUP), (signal.SIGHUP, signal.SIGINT)):
            with self.subTest(first=first, late=late):
                code, out, err, asked = self.ended_with(
                    late, "os_kill, random_label = os.kill, "
                    "lambda size: os_kill(os.getpid(), %d) or 'x' * size" % first)
                self.assertEqual((code, err),
                                 (128 + first, self.STOPPED % signal.Signals(first).name))
                self.assertEqual(asked, [])

    def test_mask_after_a_handler_ran_in_the_blocking_call(self):
        """Only a signal that stops the run leaves the others blocked."""
        program = self.load()
        usual = signal.pthread_sigmask(signal.SIG_BLOCK, ())
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, usual)
        real, held = signal.pthread_sigmask, set(program.STOP_SIGNALS)
        for error, after in ((KeyboardInterrupt(), usual), (RuntimeError("odd"), usual),
                             (program.Stopped(signal.SIGTERM), usual | held)):
            def interrupted(how, which, error=error):
                before = real(how, which)
                if how == signal.SIG_BLOCK and which:
                    raise error
                return before
            with self.subTest(error=error):
                with mock.patch.object(program.signal, "pthread_sigmask", interrupted):
                    with self.assertRaises(type(error)):
                        with program.signals_held():
                            self.fail("the signals were not held")
                self.assertEqual(real(signal.SIG_BLOCK, ()), after)
                real(signal.SIG_SETMASK, usual)


class LongNames(StopCase):

    def test_cut_name_shows_that_it_is_cut(self):
        names = ["%s.example" % ("long-name-" * 3)[:size] for size in (29, 30, 7)]
        names.append("a-much-%s.example.org" % ("longer-" * 7))
        self.assertEqual([len(name) for name in names], [37, 38, 15, 68])
        names.append("one-character-too-many-for-it-.examples")
        self.assertEqual(len(names[-1]), 39)
        write_list(self.list_file, ["%d,%s" % (250001 + place * place, name)
                                    for place, name in enumerate(names)])
        self.assertEqual(self.command("init", "--force").returncode, 0)
        done = self.run_against(lambda packet, number: reply_to(
            packet, records=[address_record("192.0.2.21")])
            if question_name(packet) in names else reply_to(packet, NXDOMAIN))
        shown = {line[2:40].rstrip() for line in done.stdout.splitlines()
                 if line.startswith("  ")}
        self.assertEqual(shown, set(names[:3]) | {
            "a-much-longer-longer-longer-longer-...", "one-character-too-many-for-it-.exam..."})
        self.assertEqual(self.used(), set(names))


class HintAboutTheTimeout(RunCase):

    def test_only_after_a_question_that_timed_out(self):
        """In a run with a failed name; which question timed out makes no difference."""
        for silent, hint in ((None, False), (1, True), (2, True), (4, True)):
            with self.subTest(silent=silent):
                self.assertEqual(self.command("init", "--force").returncode, 0)

                def answer(packet, number, silent=silent):
                    if number == silent:
                        return None
                    return (reply_to(packet, SERVFAIL) if number == 5
                            else healthy(packet))
                done = self.run_against(answer, "--timeout", "0.4", "--count", "4")
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn("-> SERVFAIL", done.stdout)
                self.assertEqual("raise --timeout" in done.stdout, hint, done.stdout)


class OutputThatIsClosed(RunCase):

    def test_nothing_to_write_to_from_the_start(self):
        """As with '>&-' in a shell."""
        for arguments in (["stats"], ["--version"], ["reset"]):
            with self.subTest(arguments=arguments):
                done = subprocess.run(
                    ["/bin/sh", "-c", 'exec "$@" >&-', "sh", sys.executable,
                     self.script_copy()] + arguments, timeout=30, **self.surroundings())
                self.assertNotIn(b"Traceback", done.stderr)
                self.assertEqual(done.returncode, 0)


class BlockedNames(StopCase):
    """Names answered with an address that no site elsewhere can have."""

    def answers(self, table, others=NOERROR):
        """ADDRESSES for the names in TABLE; the other names exist, or do not."""
        def answer(packet, number):
            name = question_name(packet)
            if name in table:
                return reply_to(packet, records=[address_record(one) for one in table[name]])
            return healthy(packet) if others == NOERROR else reply_to(packet, others)
        return answer

    def test_shown_with_the_address_and_counted_apart(self):
        done = self.run_against(self.answers({
            "plain-shop.example": ["0.0.0.0"], "last-one.co.example": ["127.0.0.1"],
            "aliased.example.org": ["127.200.3.4", "0.0.0.0"],
            "two-addresses.example.net": ["0.0.0.0", "192.0.2.14"],
            "mail-only.example": ["128.0.0.1"]}))
        self.assertEqual(done.returncode, 0, done.stdout)
        for name, verdict in (("plain-shop.example", "BLOCKED? 0.0.0.0"),
                              ("last-one.co.example", "BLOCKED? 127.0.0.1"),
                              ("aliased.example.org", "BLOCKED? 127.200.3.4"),
                              ("two-addresses.example.net", "OK"),
                              ("mail-only.example", "OK")):
            self.assertEqual(self.line(done, name), "%s NOERROR N ms %s" % (name, verdict))
        self.assertEqual(self.line(done, "passed"),
                         "passed 4 failed 0 retired 0 blocked?: 3")
        self.assertEqual(self.used(), set(SITES))
        self.assertEqual(self.names_where("retired = 1"), set())

    def test_every_name_blocked_is_no_failure(self):
        done = self.run_against(self.answers({name: ["0.0.0.0"] for name in SITES}))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.line(done, "passed"),
                         "passed 2 failed 0 retired 0 blocked?: 5")
        self.assertNotIn("FAILURES", done.stdout)

    def test_the_other_names_are_judged_as_without_it(self):
        """It neither shows that names are found nor hides that none is."""
        blocked = {"plain-shop.example": ["0.0.0.0"]}
        done = self.run_against(self.answers(blocked, NXDOMAIN))
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertEqual(self.line(done, "passed"),
                         "passed 2 failed 1 retired 0 blocked?: 1")
        self.assertIn("Not retired: 4 names", done.stdout)
        self.assertEqual(self.names_where("retired = 1"), set())
        self.assertEqual(self.command("reset").returncode, 0)
        blocked["mail-only.example"] = ["203.0.113.8"]
        done = self.run_against(self.answers(blocked, NXDOMAIN))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.line(done, "passed"),
                         "passed 3 failed 0 retired 3 blocked?: 1")
        self.assertEqual(self.names_where("retired = 1"), set(SITES) - set(blocked))

    def test_on_the_second_try(self):
        first = set()

        def answer(packet, number):
            name = question_name(packet)
            if name == "plain-shop.example" and name not in first:
                first.add(name)
                return None
            return self.answers({"plain-shop.example": ["0.0.0.0"]})(packet, number)
        done = self.run_against(answer, "--timeout", "0.5")
        self.assertEqual(self.line(done, "plain-shop"),
                         "plain-shop.example NOERROR N ms BLOCKED? 0.0.0.0 (x2)")
        self.assertEqual(self.line(done, "passed"),
                         "passed 6 failed 0 retired 0 slow 1 blocked?: 1")


class RepliesThatAreCutOff(StopCase):

    def test_named_and_counted_as_a_failure(self):
        """The system reports an error while the reply is waited for."""
        code, out, err, asked = self.run_with(
            "                data = sock.recv(65535)\n",
            "if name == 'plain-shop.example' or name.endswith('.com'):",
            "    raise OSError(100, 'Network is down')")
        self.assertEqual((code, err), (1, ""))
        done = subprocess.CompletedProcess([], code, out, err)
        self.assertEqual(self.line(done, "[control] full chain"),
                         "[control] full chain CUT OFF N ms UNEXPECTED")
        self.assertEqual(self.line(done, "plain-shop"),
                         "plain-shop.example CUT OFF N ms the wait was cut off")
        self.assertEqual(self.line(done, "passed"), "passed 5 failed 2 retired 0")
        reason = "the wait was cut off ([Errno 100] Network is down)"
        self.assertEqual(out.splitlines()[-2:], [
            "  - chain control: " + reason, "  - 'plain-shop.example' -> " + reason])
        self.assertEqual(asked.count("plain-shop.example"), 1)      # no second try
        self.assertEqual(self.used(), set(SITES) - {"plain-shop.example"})
        self.assertRuns(1)


if __name__ == "__main__":
    unittest.main()

# End of File #
