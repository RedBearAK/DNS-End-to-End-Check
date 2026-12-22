"""dns-e2e-check: a database that another program holds at the moment.

The other program is a second connection to the same file, opened by the test
or, for a lock at one certain place of a run, by lines added to the copy of the
script.
Run: python3 -m unittest discover -s tests
"""

import contextlib
import signal
import sqlite3
import unittest
from contextlib import closing

from e2e_support import NXDOMAIN, READ_LIMIT, reply_to
from test_whole_run import SITES, StopCase, healthy

LIMIT = "LOCK_LIMIT = 5.0"


class LockCase(StopCase):

    def limited(self, limit):
        """Let the script wait for at most LIMIT seconds."""
        return (LIMIT, "LOCK_LIMIT = %g" % limit)

    def waiting(self, limit):
        return ("  ... waiting for the database '%s', which another program holds: this "
                "ends when that program lets go of it, or after %g s\n"
                % (self.database, limit))

    @contextlib.contextmanager
    def held(self, *statements):
        """The database as another program holds it after STATEMENTS."""
        with closing(sqlite3.connect(self.database, isolation_level=None)) as other:
            rows = [other.execute(statement) for statement in statements]
            for one in rows:
                one.fetchone()          # and not to the end: a reader at work
            yield other

    def books(self):
        with closing(sqlite3.connect(self.database)) as connection:
            return [connection.execute("SELECT * FROM %s ORDER BY 1" % table).fetchall()
                    for table in ("domains", "runs", "meta")]


class HeldAllTheTime(LockCase):

    def test_every_command_says_so_and_gives_up(self):
        self.script_changes = [self.limited(0.9)]
        server = self.resolver(healthy)
        before = self.books()
        for command in (["stats"], ["reset"], ["init", "--force"], ["init"],
                        ["run", "--resolver", "127.0.0.1"]):
            with self.subTest(command=command), self.held("BEGIN EXCLUSIVE"):
                done = self.command(*command, port=server.port)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertEqual(done.stderr, self.waiting(0.9) + (
                    "Cannot use the database '%s': another program still holds it after "
                    "0.9 s\n" % self.database))
        self.assertEqual(server.asked, [])
        self.assertEqual(self.books(), before)

    def test_reader_holds_up_only_what_writes(self):
        self.script_changes = [self.limited(0.7)]
        before = self.books()
        with self.held("BEGIN", "SELECT * FROM domains", "SELECT * FROM meta"):
            self.assertEqual((self.command("stats").returncode,
                              self.command("stats").stderr), (0, ""))
            for command in (["reset"], ["init", "--force"], ["run"]):
                with self.subTest(command=command):
                    done = self.command(*command)
                    self.assertEqual(done.returncode, 1)
                    self.assertEqual(done.stderr.count(self.waiting(0.7)), 1, done.stderr)
        self.assertEqual(self.books(), before)

    def test_first_build_of_a_database(self):
        """The file is there and empty, and somebody has it."""
        self.script_changes = [self.limited(0.6)]
        other = self.path("new.db")
        with closing(sqlite3.connect(other, isolation_level=None)) as connection:
            connection.execute("BEGIN EXCLUSIVE")
            done = self.command("init", "--db", other)
        self.assertEqual(done.returncode, 1)
        self.assertIn("  ... waiting for the database '%s', " % other, done.stderr)
        self.assertIn("another program still holds it after 0.6 s", done.stderr)
        self.assertEqual(self.command("init", "--db", other).returncode, 0)


class LetGoInTime(LockCase):

    def test_the_command_goes_on(self):
        self.script_changes = [self.limited(40)]
        server = self.resolver(healthy)
        for command, shown in ((["stats"], "total domains : 5"),
                               (["reset"], "Marked 5 domains unused"),
                               (["init", "--force"], "Corpus built: 5 domains"),
                               (["run", "--resolver", "127.0.0.1"], "passed 7   failed 0")):
            with self.subTest(command=command), self.held("BEGIN EXCLUSIVE") as other, \
                    self.started(*command, port=server.port) as process:
                self.limit_time(READ_LIMIT)
                self.assertEqual(process.stderr.readline().decode(), self.waiting(40))
                other.execute("ROLLBACK")
                out, err = process.communicate(timeout=READ_LIMIT)
                self.assertEqual(process.returncode, 0, err)
                self.assertIn(shown, out.decode())
                self.assertNotIn(b"waiting", err)
        self.assertRuns(1)

    def test_nothing_is_said_about_a_moment(self):
        """A lock that is gone at the third look."""
        self.script_changes = [
            ("            time.sleep(LOCK_LOOK_EVERY)\n",
             "            looks.append(1)\n"
             "            if len(looks) == 2: other.rollback()\n"
             "            time.sleep(LOCK_LOOK_EVERY)\n"),
            ("def cmd_stats(args):\n",
             "looks, other = [], sqlite3.connect(DEFAULT_DB, isolation_level=None)\n"
             "def cmd_stats(args):\n    other.execute('BEGIN EXCLUSIVE')\n")]
        done = self.command("stats")
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn("total domains : 5", done.stdout)


class HeldAtTheEndOfARun(LockCase):
    """After the last name is recorded, before the run is counted."""

    PLACE = "    conn.begin()                # any wait is here"

    def run_held(self, limit, *signals):
        """The end of a run for which another program keeps the database locked."""
        self.script_changes = [self.limited(limit), (
            self.PLACE, "    other = sqlite3.connect(args.db)\n"
            "    other.execute('BEGIN EXCLUSIVE')\n" + self.PLACE)]
        server = self.resolver(healthy)
        with self.started("run", "--resolver", "127.0.0.1", port=server.port) as process:
            self.limit_time(READ_LIMIT)
            self.assertEqual(process.stderr.readline().decode(), self.waiting(limit))
            for one in signals:
                process.send_signal(one)
            out, err = process.communicate(timeout=READ_LIMIT)
        self.script_changes = []
        self.assertNotIn(b"passed", out)
        self.assertEqual(self.used(), set(SITES))
        self.assertRuns(0)
        self.assertEqual(self.command("reset").returncode, 0)
        return process.returncode, err.decode()

    def test_a_signal_ends_the_wait_at_once(self):
        """The limit is far longer than the test may take."""
        for sent, name, status in self.SIGNALS:
            with self.subTest(name=name):
                self.assertEqual(self.run_held(300, sent), (status, self.STOPPED % name))

    def test_run_is_not_counted_when_it_stays_held(self):
        self.assertEqual(self.run_held(0.8), (1, (
            "Cannot use the database '%s': another program still holds it after 0.8 s\n"
            "Only the names with a result above are recorded, and this run is not "
            "counted.\n" % self.database)))

    def test_no_other_program_can_come_between(self):
        """With the lock taken, the count and its line cannot be held up."""
        self.script_changes = [(
            "        with conn:\n            conn.execute(\n                \"INSERT INTO runs",
            "        other = sqlite3.connect(args.db, timeout=0)\n"
            "        for word in ('BEGIN IMMEDIATE', 'SELECT * FROM runs'):\n"
            "            try:\n"
            "                other.execute(word)\n"
            "                print('not held')\n"
            "            except sqlite3.OperationalError:\n"
            "                print('held against ' + word)\n"
            "        with conn:\n            conn.execute(\n                \"INSERT INTO runs")]
        done = self.run_against(healthy)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn("not held", done.stdout)
        self.assertEqual(done.stdout.count("held against "), 2)
        self.script_changes = []
        self.assertRuns(1)


class NameThatCannotBeRecorded(LockCase):

    def test_signal_while_its_record_waits(self):
        """No line and no record: the name stays as it was."""
        self.script_changes = [self.limited(300)]
        place = "    conn.begin()\n    with conn:\n        changed ="
        self.script_changes.append((
            place, "    if gone:\n        other = sqlite3.connect(DEFAULT_DB)\n"
            "        other.execute('BEGIN EXCLUSIVE')\n" + place))

        def answer(packet, number):     # the third name is the first that is there
            return healthy(packet) if number >= 5 else reply_to(packet, NXDOMAIN)
        server = self.resolver(answer)
        with self.started("run", "--resolver", "127.0.0.1", port=server.port) as process:
            self.limit_time(READ_LIMIT)
            self.assertEqual(process.stderr.readline().decode(), self.waiting(300))
            process.send_signal(signal.SIGTERM)
            out, err = process.communicate(timeout=READ_LIMIT)
        self.script_changes = []
        self.assertEqual((process.returncode, err.decode()),
                         (143, self.STOPPED % "SIGTERM"))
        self.assertEqual(self.used(), set(server.asked[2:4]))
        self.assertNotIn(server.asked[4], out.decode())
        self.assertEqual(self.names_where("retired = 1"), set())


if __name__ == "__main__":
    unittest.main()

# End of File #
