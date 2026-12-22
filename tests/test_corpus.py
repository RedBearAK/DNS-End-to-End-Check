"""dns-e2e-check: building the corpus and keeping its books.

The list is a zip the test writes; the script fetches it through a file://
address. Its ranks are the parts of the real list that matter: some thousand
rows around each edge of the window that is kept.
Run: python3 -m unittest discover -s tests
"""

import contextlib
import io
import os
import sqlite3
import stat
import struct
import threading
import time
import unittest
import zipfile
from contextlib import closing
from unittest import mock

from e2e_support import (NXDOMAIN, READ_LIMIT, ScriptCase, StandInSite,
                         address_record, question_name, reply_to, write_list)

ENDINGS = ("com", "net", "co.uk", "xn--p1ai", "io")


def list_name(rank):
    """Varied names: several endings, some with a further label."""
    front = "www%d." % (rank % 7) if rank % 11 == 0 else ""
    return "%ssite-%d.%s" % (front, rank, ENDINGS[rank * 3 % len(ENDINGS)])


def list_rows():
    ranks = (list(range(1, 40)) + list(range(248501, 251501))
             + list(range(498501, 501501)))
    return ["%d,%s" % (rank, list_name(rank)) for rank in ranks]


class CorpusCase(ScriptCase):

    def query(self, statement, *values):
        with closing(sqlite3.connect(self.database)) as connection:
            rows = connection.execute(statement, values).fetchall()
            connection.commit()
        return rows

    def build(self, rows):
        write_list(self.list_file, rows)
        done = self.command("init")
        self.assertEqual(done.returncode, 0, done.stderr)
        return done

    def few_names(self, count):
        """A corpus of COUNT names from the start of the window."""
        self.build(["%d,%s" % (rank, list_name(rank))
                    for rank in range(250001, 250001 + count)])


class Building(CorpusCase):

    def test_window_edges(self):
        done = self.build(list_rows())
        ranks = dict(self.query("SELECT rank, name FROM domains"))
        self.assertNotIn(250000, ranks)
        self.assertEqual(ranks[250001], list_name(250001))
        self.assertEqual(ranks[500000], list_name(500000))
        self.assertNotIn(500001, ranks)
        self.assertEqual(len(ranks), 1500 + 1500)
        self.assertIn("Corpus built: 3000 domains (Tranco ranks 250001-500000).",
                      done.stdout)

    def test_second_build_needs_force(self):
        self.few_names(6)
        self.query("UPDATE domains SET used_at = 'earlier' WHERE rank = 250003")
        again = self.command("init")
        self.assertEqual(again.returncode, 1)
        self.assertIn("Corpus already holds 6 domains. Use --force", again.stdout)
        self.assertEqual(self.query("SELECT COUNT(*) FROM domains"), [(6,)])
        write_list(self.list_file, ["250001,fresh.example", "260500,newer.example",
                                    "499999,last.example"])
        forced = self.command("init", "--force")
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertEqual(
            self.query("SELECT rank, name, used_at FROM domains ORDER BY rank"),
            [(250001, "fresh.example", None), (260500, "newer.example", None),
             (499999, "last.example", None)])

    def test_malformed_rows_are_left_out(self):
        self.build(["rank,domain", "", "250001,good-start.example", "250002",
                    "two hundred,word.example", b"250003,\xff\xfe.example",
                    ",no-rank.example", "250004,good-middle.example",
                    "250004,same-rank.example", "250005,good-start.example",
                    "-250006,negative.example", "250007,good-end.example"])
        self.assertEqual(
            self.query("SELECT name FROM domains ORDER BY name"),
            [("good-end.example",), ("good-middle.example",),
             ("good-start.example",), ("same-rank.example",)])


class DrawingCase(CorpusCase):

    def healthy(self, dead=()):
        def answer(packet, number):
            name = question_name(packet)
            if name in dead or not self.query(
                    "SELECT 1 FROM domains WHERE name = ?", name):
                return reply_to(packet, NXDOMAIN)
            return reply_to(packet, records=[address_record("192.0.2.80")])
        return self.resolver(answer)

    def run_once(self, server, count):
        before = len(server.asked)
        done = self.command("run", "--resolver", "127.0.0.1", "--count",
                            str(count), port=server.port)
        self.assertNoTraceback(done)
        return done, server.asked[before + 2:]      # after the two controls


class Drawing(DrawingCase):

    def test_no_name_is_drawn_twice(self):
        self.few_names(11)
        server = self.healthy()
        drawn = []
        for count in (4, 1, 6):
            done, names = self.run_once(server, count)
            self.assertEqual(done.returncode, 0, done.stdout)
            self.assertNotIn("recycling", done.stderr)
            self.assertEqual(len(names), count)
            drawn += names
        self.assertEqual(sorted(drawn),
                         sorted(list_name(rank) for rank in range(250001, 250012)))

    def test_used_up_corpus_starts_again(self):
        self.few_names(5)
        server = self.healthy()
        self.run_once(server, 3)
        done, names = self.run_once(server, 4)
        self.assertIn("Corpus exhausted", done.stderr)
        self.assertEqual(len(set(names)), 4)

    def test_dead_name_is_retired_for_good(self):
        self.few_names(4)
        dead = list_name(250003)
        server = self.healthy(dead=(dead,))
        done, names = self.run_once(server, 4)
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("passed 5   failed 0   retired 1", done.stdout)
        self.assertEqual(self.query("SELECT name, last_rcode FROM domains "
                                    "WHERE retired = 1"), [(dead, "NXDOMAIN")])
        self.assertEqual(self.command("reset").returncode, 0)
        done, names = self.run_once(server, 3)
        self.assertNotIn(dead, names)
        self.assertEqual(len(names), 3)


class Books(CorpusCase):

    def mark(self):
        self.few_names(9)
        self.query("UPDATE domains SET used_at = 'earlier' "
                   "WHERE rank IN (250002, 250003, 250008)")
        self.query("UPDATE domains SET used_at = 'earlier', retired = 1 "
                   "WHERE rank = 250005")
        self.query("INSERT INTO runs (started_at, resolver, passed, failed, retired) "
                   "VALUES ('2026-12-01T10:00:00+00:00', '192.0.2.1', 5, 1, 1)")

    def test_stats(self):
        self.mark()
        done = self.command("stats", "--count", "2")
        self.assertEqual(done.returncode, 0, done.stderr)
        for line in ("corpus file   : '%s'" % self.database,
                     "total domains : 9", "  available   : 5", "  used        : 3",
                     "  retired     : 1  (11.11% dead)", "test runs     : 1",
                     "At 2 domains/run that is 2 more runs before recycling.",
                     "  2026-12-01T10:00:00+00:00  passed 5  failed 1  retired 1"):
            self.assertIn(line, done.stdout.splitlines())

    def test_reset_leaves_retired_names(self):
        self.mark()
        done = self.command("reset")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("Marked 8 domains unused", done.stdout)
        self.assertEqual(self.query("SELECT rank FROM domains "
                                    "WHERE used_at IS NOT NULL"), [(250005,)])

    def test_missing_database(self):
        done = self.command("run")
        self.assertEqual(done.returncode, 1)
        self.assertNoTraceback(done)
        self.assertIn("Corpus is empty.", done.stderr)

    def test_database_option(self):
        write_list(self.list_file, ["250001,one.example", "250700,two.example",
                                    "499000,three.example"])
        other = self.path("kept elsewhere.sqlite3")
        done = self.command("init", "--db", other)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(os.path.exists(other))
        self.assertFalse(os.path.exists(self.database))
        self.assertIn("total domains : 3",
                      self.command("stats", "--db", other).stdout)


class ListThatCannotBeRead(CorpusCase):

    def assertRefused(self, *options):
        done = self.command("init", *options)
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1)
        self.assertIn("Could not get the list from 'file://%s': " % self.list_file,
                      done.stderr)
        self.assertNotIn("Corpus built", done.stdout)

    def test_download_fails(self):
        self.assertRefused()

    def test_not_a_zip(self):
        self.write("list.zip", "<html><body>Too busy, come back later</body></html>")
        self.assertRefused()

    def test_zip_without_a_file(self):
        write_list(self.list_file, [])
        with zipfile.ZipFile(self.list_file, "w"):
            pass
        self.assertRefused()

    def test_damaged_zip_leaves_the_old_corpus(self):
        self.few_names(7)
        write_list(self.list_file, list_rows()[:3000])      # read to its end
        with open(self.list_file, "r+b") as handle:
            handle.seek(900)
            handle.write(b"\x55\x02\xfe" * 30)
        self.assertRefused("--force")
        self.assertEqual(self.query("SELECT COUNT(*) FROM domains"), [(7,)])


class NamesThatCannotBeAsked(CorpusCase):

    def test_they_never_enter_the_corpus(self):
        """Such a name used to end a later run with a traceback."""
        self.build(["250001,", "250002,%s.example" % ("x" * 64), "250003,a..gap.example",
                    "250004,.front-dot.example", "250005," + "long-part." * 25 + "example",
                    "250006,%s.example" % ("y" * 63), "250009,ordinary.example"])
        self.assertEqual(self.query("SELECT rank FROM domains ORDER BY rank"),
                         [(250006,), (250009,)])
        server = self.resolver(lambda packet, number: reply_to(packet, NXDOMAIN))
        done = self.command("run", "--resolver", "127.0.0.1", port=server.port)
        self.assertNoTraceback(done)
        self.assertIn("(2 of 2)", done.stdout)


class DatabaseThatCannotBeUsed(CorpusCase):

    def assertNamed(self, path, *arguments):
        done = self.command(*arguments)
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1)
        self.assertIn("Cannot use the database '%s': " % path, done.stderr)

    def test_corrupt_file_is_named_and_left_alone(self):
        text = b"these are not the pages of a database, " * 120
        self.write(".local/share/dns-e2e-check/corpus.sqlite3", text)
        for command in ("init", "run", "stats", "reset"):
            with self.subTest(command=command):
                self.assertNamed(self.database, command)
        with open(self.database, "rb") as handle:
            self.assertEqual(handle.read(), text)

    def test_folder_that_does_not_exist(self):
        path = self.path("absent/corpus.sqlite3")
        self.assertNamed(path, "init", "--db", path)


class ListWithoutUsableRows(CorpusCase):

    def test_corpus_is_kept(self):
        self.few_names(7)
        before = self.query("SELECT * FROM domains"), self.query("SELECT * FROM meta")
        for rows in ([], ["1,too-popular.example", "249999,still.example",
                          "500001,too-rare.example"], ["250001", "rank,domain", "250002,"]):
            with self.subTest(rows=rows):
                write_list(self.list_file, rows)
                done = self.command("init", "--force")
                self.assertEqual(done.returncode, 1)
                self.assertIn("The list from 'file://%s' holds no usable names (ranks "
                              "250001-500000). The corpus of 7 domains is kept."
                              % self.list_file, done.stderr)
                self.assertNotIn("Corpus built", done.stdout)
                self.assertEqual((self.query("SELECT * FROM domains"),
                                  self.query("SELECT * FROM meta")), before)

    def test_first_build(self):
        write_list(self.list_file, ["17,popular.example"])
        done = self.command("init")
        self.assertEqual(done.returncode, 1)
        self.assertIn("No corpus was built.", done.stderr)

    def test_count_is_of_different_names(self):
        done = self.build(["250001,twice.example", "250002,once.example",
                           "250003,twice.example", "250009,later.example",
                           "250010,twice.example"])
        self.assertIn("Corpus built: 3 domains", done.stdout)


class Download(CorpusCase):
    """Against a stand-in web server on 127.0.0.1."""

    def offer(self, body, headers=(), limits=()):
        """Serve BODY; LIMITS are (name, bytes) to set lower in the copy."""
        site = StandInSite(body, headers)
        self.addCleanup(site.stop)
        self.list_address = site.address
        self.script_changes = [
            ("%s = %d * 1024 * 1024" % (name, usual), "%s = %d" % (name, size))
            for name, usual, size in limits]
        return site

    def zipped(self, rows):
        write_list(self.list_file, rows)
        with open(self.list_file, "rb") as handle:
            return handle.read()

    def assertRefused(self, *parts):
        done = self.command("init", "--force")
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1, done.stdout)
        for part in parts:
            self.assertIn(part, done.stderr)
        self.assertNotIn("Corpus built", done.stdout)

    def test_request_says_only_program_and_version(self):
        site = self.offer(self.zipped(["250001,one.example", "250007,two.example"]))
        self.assertEqual(self.command("init").returncode, 0)
        self.assertEqual(len(site.requests), 1)
        headers = {name.lower(): value for name, value in site.requests[0]}
        self.assertEqual(headers.pop("user-agent"),
                         "dns-e2e-check/" + self.load().VERSION)
        self.assertEqual(set(headers) - {"host", "connection", "accept-encoding"}, set())

    def test_date_of_the_list(self):
        rows = ["250001,one.example", "250003,two.example"]
        for header, shown in (
                ("Sat, 19 Dec 2026 22:05:07 GMT", "2026-12-19T22:05:07+00:00"),
                (None, "unknown"), ("the day before yesterday", "unknown"),
                ("Tue, 01 Dec 2026 01:02:03 GMT", "2026-12-01T01:02:03+00:00")):
            with self.subTest(header=header):
                self.offer(self.zipped(rows),
                           [("Last-Modified", header)] if header else [])
                self.assertEqual(self.command("init", "--force").returncode, 0)
                self.assertIn("list dated    : %s" % shown,
                              self.command("stats").stdout.splitlines())

    def test_limits(self):
        program = self.load()
        self.assertEqual(program.MAX_DOWNLOAD, 100 * 1024 * 1024)
        self.assertEqual(program.MAX_UNPACKED, 500 * 1024 * 1024)
        self.assertEqual(program.mebibytes(7075561), "6.7 MiB")

    def test_download_at_the_limit_and_one_byte_over(self):
        body = self.zipped(["%d,%s" % (rank, list_name(rank))
                            for rank in range(250001, 250901)])
        self.offer(body, limits=[("MAX_DOWNLOAD", 100, len(body))])
        self.assertEqual(self.command("init", "--force").returncode, 0)
        self.offer(body, limits=[("MAX_DOWNLOAD", 100, len(body) - 1)])
        self.assertRefused("the download is ", " MiB, and at most ", " are accepted")

    def test_download_of_unannounced_size(self):
        body = b"\x07" * 3000000
        self.offer(body, [("Content-Length", None)],
                   [("MAX_DOWNLOAD", 100, 2097152)])
        self.assertRefused("the download is over 2.0 MiB, and at most 2.0 MiB are accepted")

    def test_announced_size_is_refused_before_the_download(self):
        self.offer(b"short", [("Content-Length", str(150 * 1024 * 1024))])
        self.assertRefused("the download is 150.0 MiB, and at most 100.0 MiB are accepted")

    def test_download_that_breaks_off(self):
        body = self.zipped(["250001,one.example", "250002,two.example"])
        self.offer(body, [("Content-Length", str(len(body) + 40000))])
        self.assertRefused("the download broke off")

    def test_unpacked_list_at_the_limit_and_one_byte_over(self):
        rows = ["%d,%s" % (rank, list_name(rank)) for rank in range(250001, 251200)]
        size = len("\r\n".join(rows)) + 2
        self.offer(self.zipped(rows), limits=[("MAX_UNPACKED", 500, size)])
        self.assertEqual(self.command("init", "--force").returncode, 0)
        self.offer(self.zipped(rows), limits=[("MAX_UNPACKED", 500, size - 1)])
        self.assertRefused("the unpacked list is ", " are accepted")

    def test_silent_download_says_what_it_waits_for(self):
        """Also before the server sends anything, and while nothing arrives."""
        program = self.load()
        program.NOTE_EVERY = 0.2
        with contextlib.redirect_stderr(io.StringIO()) as err:
            for sent, headers in ((3145728, ()), (2097152, [("Content-Length", None)])):
                site = StandInSite(b"\x03" * sent, headers, lambda: time.sleep(0.7))
                self.addCleanup(site.stop)
                blob, date = program.download(site.address)
                self.assertEqual((len(blob), date), (sent, None))
                shown = err.getvalue().splitlines()
                for size in (("0.0 MiB", "1.5 MiB of 3.0 MiB") if sent == 3145728
                             else ("0.0 MiB", "1.0 MiB")):
                    self.assertGreaterEqual(shown.count(
                        "  ... still downloading '%s': %s so far, ends when all of it is "
                        "here or when nothing arrives for 120 s" % (site.address, size)),
                        2, shown)
        self.assertEqual([thread.name for thread in threading.enumerate()
                          if "repeat" in thread.name], [])

    def test_quick_download_has_no_such_line(self):
        self.offer(self.zipped(["250001,one.example", "250006,two.example"]))
        self.assertNotIn("still downloading", self.command("init").stderr)


class LinesDuringADownload(CorpusCase):
    """They come from a thread, which must not be noticed in any other way."""

    def setUp(self):
        super().setUp()
        self.limit_time(READ_LIMIT)
        self.program = self.load()
        self.program.NOTE_EVERY = 0.05
        hook = mock.patch.object(threading, "excepthook")
        self.shown = hook.start()           # called for what would be a traceback
        self.addCleanup(hook.stop)
        self.threads = []
        real = threading.Thread

        def kept(*values, **options):
            self.threads.append(real(*values, **options))
            return self.threads[-1]
        self.thread_class = real
        self.patched = mock.patch.object(self.program.threading, "Thread", kept)

    def assertOver(self):
        self.assertEqual(len(self.threads), 1)
        if self.threads[0].ident is not None:
            self.threads[0].join(timeout=5)
        self.assertFalse(self.threads[0].is_alive())
        self.shown.assert_not_called()

    def test_error_in_a_line_ends_only_the_lines(self):
        for error in (OSError("gone"), ValueError("closed"), TypeError("odd"),
                      RuntimeError("odd")):
            with self.subTest(error=error):
                calls, called = [], threading.Event()
                self.threads.clear()

                def say(error=error):
                    calls.append(1)
                    called.set()
                    raise error
                with self.patched, self.program.repeated(say):
                    self.assertTrue(called.wait(timeout=5))
                    time.sleep(0.2)
                self.assertEqual(len(calls), 1)
                self.assertOver()

    def test_thread_ends_however_the_work_ends(self):
        for error in (KeyboardInterrupt(), SystemExit(3), MemoryError(), ValueError("odd")):
            with self.subTest(error=error):
                self.threads.clear()
                with self.assertRaises(type(error)):
                    with self.patched, self.program.repeated(lambda: None):
                        raise error
                self.assertOver()

    def test_ctrl_c_while_the_thread_is_started(self):
        real = self.thread_class.start

        def before(thread):
            raise KeyboardInterrupt

        def after(thread):
            real(thread)
            raise KeyboardInterrupt
        for start in (before, after):
            with self.subTest(start=start.__name__):
                self.threads.clear()
                with mock.patch.object(self.thread_class, "start", start), self.patched:
                    with self.assertRaises(KeyboardInterrupt):
                        with self.program.repeated(lambda: None):
                            self.fail("the start was not interrupted")
                self.assertOver()

    def test_line_while_the_announced_size_is_read(self):
        """The header is text; no line may meet it before it is a number."""
        class SlowNumber(str):
            def __int__(self):
                time.sleep(0.3)
                return 7

        class Response(io.BytesIO):
            headers = {"Content-Length": SlowNumber("7"), "Last-Modified": ""}
        with mock.patch.object(self.program, "urlopen",
                               return_value=Response(b"content")), self.patched, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(self.program.download("http://list.example/"),
                             (b"content", None))
        self.assertGreaterEqual(err.getvalue().count(": 0.0 MiB so far"), 2)
        self.assertOver()


class PlaceOfTheDatabase(CorpusCase):

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["250001,one.example", "250020,two.example",
                                    "250003,three.example"])

    def everything(self):
        return sorted(os.path.join(folder, name) for folder, folders, files
                      in os.walk(self.folder) for name in folders + files)

    def mode(self, *parts):
        return stat.S_IMODE(os.stat(self.path(os.path.join(*parts))).st_mode)

    def assertBuiltAt(self, path):
        done = self.command("init")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(os.path.isfile(path), self.everything())
        self.assertIn("corpus file   : '%s'" % path, self.command("stats").stdout)

    def test_without_the_variable(self):
        self.assertBuiltAt(self.path(".local/share/dns-e2e-check/corpus.sqlite3"))
        for parts in ([".local"], [".local", "share"],
                      [".local", "share", "dns-e2e-check"]):
            self.assertEqual(self.mode(*parts), 0o700, parts)

    def test_variable_with_an_absolute_path(self):
        os.mkdir(self.path("my data"))
        os.chmod(self.path("my data"), 0o755)
        self.variables["XDG_DATA_HOME"] = self.path("my data")
        self.assertBuiltAt(self.path("my data/dns-e2e-check/corpus.sqlite3"))
        self.assertEqual(self.mode("my data"), 0o755)
        self.assertEqual(self.mode("my data", "dns-e2e-check"), 0o700)
        self.assertFalse(os.path.exists(self.path(".local")))

    def test_variable_that_is_empty_or_relative(self):
        for value in ("", "relative/share", "./here", "~/data"):
            with self.subTest(value=value):
                self.variables["XDG_DATA_HOME"] = value
                self.assertBuiltAt(self.database)
                os.remove(self.database)
        self.assertEqual(sorted(name for name in os.listdir(self.folder)),
                         [".local", "dns-e2e-check", "list.zip"])

    def test_missing_database_is_named_and_not_created(self):
        self.script_copy()
        before = self.everything()
        for command in ("stats", "reset"):
            for options, path in (((), self.database),
                                  (("--db", self.path("other.db")), self.path("other.db")),
                                  (("--db", self.path("no/other.db")),
                                   self.path("no/other.db"))):
                with self.subTest(command=command, path=path):
                    done = self.command(command, *options)
                    self.assertEqual(done.returncode, 1)
                    self.assertIn("There is no database at '%s'." % path, done.stderr)
        self.assertEqual(self.command("run").returncode, 1)
        self.assertEqual(self.everything(), before)

    def test_failed_init_creates_nothing(self):
        self.write("list.zip", "<html>gone</html>")
        self.script_copy()
        before = self.everything()
        self.assertEqual(self.command("init").returncode, 1)
        self.assertEqual(self.everything(), before)

    def test_folder_that_cannot_be_made(self):
        self.write(".local", "a file is in the way")
        done = self.command("init")
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1)
        self.assertIn("Cannot use the database '%s': " % self.database, done.stderr)


class DamageBehindTheWindow(CorpusCase):

    def test_archive_is_refused_and_the_corpus_kept(self):
        """The checksum in a zip covers the whole list, so all of it is read."""
        self.few_names(7)
        rows = list_rows()
        write_list(self.list_file, rows, method=zipfile.ZIP_STORED)
        with open(self.list_file, "r+b") as handle:
            content = handle.read()
            for place, name in ((-2, list_name(501499)), (0, list_name(500002))):
                with self.subTest(place=place):
                    handle.seek(content.index(name.encode()))
                    handle.write(b"SITE")
                    handle.flush()
                    done = self.command("init", "--force")
                    self.assertNoTraceback(done)
                    self.assertEqual(done.returncode, 1, done.stdout)
                    self.assertIn("Bad CRC-32", done.stderr)
                    self.assertEqual(self.query("SELECT COUNT(*) FROM domains"), [(7,)])
                    handle.seek(0)
                    handle.write(content)

    def test_rows_need_not_be_in_order(self):
        self.build(["900001,far.example", "250004,early.example", "3,near.example",
                    "500001,just-out.example", "499998,late.example"])
        self.assertEqual(self.query("SELECT rank FROM domains ORDER BY rank"),
                         [(250004,), (499998,)])


class FoldersForTheDatabase(CorpusCase):

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["250001,one.example", "250031,two.example",
                                    "250007,three.example"])

    def assertRefusedBeforeTheDownload(self, reason, *options):
        done = self.command("init", *options)
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn(reason, done.stderr)
        self.assertNotIn("Downloading", done.stderr)

    def test_home_that_is_no_absolute_path(self):
        self.script_copy()
        for home in ("some/home", ".", "~"):
            self.variables["HOME"] = home
            for command in ("init", "run", "stats", "reset"):
                with self.subTest(home=home, command=command):
                    done = self.command(command)
                    self.assertNoTraceback(done)
                    self.assertEqual(done.returncode, 1)
                    self.assertIn("The usual place for the database, '%s', is not an "
                                  "absolute path. Give one with --db PATH." % os.path.join(
                                      home, ".local/share/dns-e2e-check/corpus.sqlite3"),
                                  done.stderr)
        self.assertEqual(sorted(os.listdir(self.folder)), ["dns-e2e-check", "list.zip"])
        self.assertEqual(self.command("init", "--db", "here.db").returncode, 0)

    def test_making_a_folder_always_ends(self):
        program = self.load()
        self.limit_time(READ_LIMIT)
        with mock.patch.object(program.os.path, "isdir", return_value=False), \
                mock.patch.object(program.os, "mkdir", side_effect=OSError("no")):
            for path in ("", "/", "rel/ative", "//", "/deep/er/still"):
                with self.subTest(path=path):
                    with self.assertRaises(OSError):
                        program.make_folder(path)

    def test_folder_that_another_program_makes_meanwhile(self):
        program = self.load()
        real = os.mkdir

        def made_twice(path, mode=0o777):
            real(path)
            real(path)
        with mock.patch.object(program.os, "mkdir", side_effect=made_twice):
            program.make_folder(self.path("new/folder"))
        self.assertTrue(os.path.isdir(self.path("new/folder")))

    def test_file_in_the_way(self):
        self.write(".local/share", "a file")
        self.assertRefusedBeforeTheDownload(
            "its folder cannot be made: '%s' is not a folder" % self.path(".local/share"))

    @unittest.skipIf(os.geteuid() == 0, "root may write everywhere")
    def test_folders_without_the_right_to_write(self):
        os.mkdir(self.path(".local"))
        os.mkdir(self.path("other"))
        for name, options in ((".local", ()), ("other", ("--db", self.path("other/x.db")))):
            with self.subTest(name=name):
                os.chmod(self.path(name), 0o500)
                self.addCleanup(os.chmod, self.path(name), 0o700)
                self.assertRefusedBeforeTheDownload(
                    "nothing can be written in '%s'" % self.path(name), *options)

    def test_missing_folder_of_the_option(self):
        self.assertRefusedBeforeTheDownload(
            "its folder does not exist", "--db", self.path("absent/x.db"))


class FilesThatAreNotOurs(CorpusCase):

    def foreign(self, *statements):
        path = self.path("foreign.db")
        if os.path.exists(path):
            os.remove(path)
        with closing(sqlite3.connect(path)) as connection:
            for statement in statements:
                connection.execute(statement)
            connection.commit()
        with open(path, "rb") as handle:
            return path, handle.read()

    def assertLeftAlone(self, path, content, commands):
        for command in commands:
            with self.subTest(command=command):
                done = self.command(*command, "--db", path)
                self.assertNoTraceback(done)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn("Cannot use the database '%s': it is not a database of "
                              "dns-e2e-check" % path, done.stderr)
                self.assertNotIn("Downloading", done.stderr)
                with open(path, "rb") as handle:
                    self.assertEqual(handle.read(), content)
        self.assertEqual([name for name in os.listdir(self.folder)
                          if name.startswith("foreign.db-")], [])

    def test_database_of_another_program(self):
        write_list(self.list_file, ["250001,one.example"])
        everything = (["stats"], ["reset"], ["run"], ["init"], ["init", "--force"])
        self.assertLeftAlone(*self.foreign(
            "CREATE TABLE recipes (title TEXT)", "INSERT INTO recipes VALUES ('soup')"),
            everything)
        self.assertLeftAlone(*self.foreign(
            "CREATE TABLE domains (host TEXT, owner TEXT)", "CREATE TABLE runs (miles)",
            "CREATE TABLE meta (key, value)"), everything)
        self.assertLeftAlone(*self.foreign("CREATE VIEW today AS SELECT 1"), everything)

    def test_empty_file(self):
        """Only init may turn it into a database of this program."""
        write_list(self.list_file, ["250001,one.example", "250002,two.example"])
        path = self.write("foreign.db", "")
        self.assertLeftAlone(path, b"", (["stats"], ["reset"], ["run"]))
        done = self.command("init", "--db", path)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("total domains : 2", self.command("stats", "--db", path).stdout)

    def test_values_that_name_no_file(self):
        write_list(self.list_file, ["250001,one.example"])
        for value in ("", ":memory:", ":other"):
            for command in ("init", "run", "stats"):
                with self.subTest(value=value, command=command):
                    done = self.command(command, "--db=" + value)
                    self.assertEqual(done.returncode, 2)
                    self.assertIn("argument --db: '%s' is not the path of a file"
                                  % value, done.stderr)
        self.assertEqual(sorted(os.listdir(self.folder)), ["dns-e2e-check", "list.zip"])
        self.assertEqual(self.command("init", "--db", "./:odd").returncode, 0)


class RowsOfTheList(CorpusCase):

    def assertRefused(self, reason, *options):
        done = self.command("init", "--force", *options)
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn(reason, done.stderr)
        self.assertEqual(self.query("SELECT COUNT(*) FROM domains"), [(7,)])

    def test_only_plain_names_enter_and_the_others_are_counted(self):
        done = self.build([
            "250001,good-one.example", "250002,b\u00fccher.example", "250003,two words.example",
            "250004,_dmarc.good_two.example", "250005,comma,inside.example",
            "250006,tab\there.example", b"250007,nul\x00.example", "250008,star.*.example",
            "2_5_0_0_0_9,digits.example", "\u0662\u0665\u0660\u0660\u0661\u0660,digits.example",
            "250011,esc\x1b[31m.example", "250012,trailing-dot.example.", "250013,XN--P1AI",
            "no comma at all", "7,b\u00fccher-outside.example", "600000,***"])
        self.assertEqual(self.query("SELECT name FROM domains ORDER BY rank"),
                         [("good-one.example",), ("_dmarc.good_two.example",), ("XN--P1AI",)])
        self.assertIn("Skipped 11 rows without a usable rank and name.",
                      done.stdout.splitlines())

    def test_nothing_is_said_when_none_was_skipped(self):
        self.assertNotIn("Skipped", self.build(
            ["3,early.example", "250001,one.example", "", "250002,two.example"]).stdout)

    def test_no_more_names_than_the_window_has_ranks(self):
        self.script_changes = [("SLICE_END = 500_000", "SLICE_END = 250_006")]
        done = self.build(["%d,site-%d.example" % (250001 + place % 4, place * place)
                           for place in range(15)])
        self.assertIn("Corpus built: 6 domains", done.stdout)

    def test_line_at_the_limit_and_one_byte_over(self):
        self.few_names(7)
        self.script_copy()
        for ending in (b"\r\n", b"\n"):
            with self.subTest(ending=ending):
                line = b"9," + b"a" * 1022
                with zipfile.ZipFile(self.list_file, "w", zipfile.ZIP_DEFLATED) as archive:
                    archive.writestr("list", b"250001,one.example" + ending + line + b"b"
                                     + ending + b"250002,two.example" + ending)
                self.assertRefused("line 2 of the list is longer than 1024 bytes")
        write_list(self.list_file, ["250001,one.example", line, "250002,two.example"])
        self.assertEqual(self.command("init", "--force").returncode, 0)
        self.assertEqual(self.query("SELECT COUNT(*) FROM domains"), [(2,)])

    def test_number_of_rows_at_the_limit_and_one_over(self):
        self.few_names(7)
        self.assertEqual(self.load().MAX_ROWS, 5000000)
        rows = ["%d,%s" % (rank, list_name(rank)) for rank in range(250001, 250010)]
        write_list(self.list_file, rows)
        self.script_changes = [("MAX_ROWS = 5_000_000", "MAX_ROWS = 8")]
        self.assertRefused("the list has more than 8 rows")
        self.script_changes = [("MAX_ROWS = 5_000_000", "MAX_ROWS = 9")]
        self.assertEqual(self.command("init", "--force").returncode, 0)

    def test_other_ways_of_packing(self):
        self.few_names(7)
        for method in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            with self.subTest(method=method):
                write_list(self.list_file, list_rows(), method=method)
                self.assertRefused("the list is packed with method %d; only stored (0) "
                                   "and deflated (8) are read" % method)

    def test_no_error_of_a_library_escapes(self):
        self.few_names(7)       # leaves a good list in place
        for error in (struct.error("odd"), RuntimeError("odd"), KeyError("odd"),
                      OverflowError("odd"), MemoryError("odd")):
            with self.subTest(error=error):
                program = self.load()
                with mock.patch.object(program.zipfile, "ZipFile", side_effect=error), \
                        mock.patch.object(program.sys, "argv",
                                          ["dns-e2e-check", "init", "--force"]), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    self.assertEqual(program.main(), 1)
                self.assertIn("Could not get the list from", err.getvalue())


class FillingUpFromUsedNames(DrawingCase):

    def test_every_name_comes_up_before_any_comes_again(self):
        """Seven names, three a run: rounds end in the middle of a run."""
        self.go_round(7, 3, 8)

    def test_many_names_left_over(self):
        """Eight of twenty: a draw from all of them would hardly ever hold these."""
        self.go_round(20, 12, 5)

    def go_round(self, size, count, turns):
        self.few_names(size)
        server = self.healthy()
        everyone = {list_name(rank) for rank in range(250001, 250001 + size)}
        unused = set(everyone)
        for turn in range(1, turns + 1):
            with self.subTest(turn=turn):
                done, names = self.run_once(server, count)
                self.assertEqual(done.returncode, 0, done.stdout)
                self.assertEqual((len(names), len(set(names))), (count, count), names)
                if len(unused) >= count:
                    self.assertLessEqual(set(names), unused)
                    self.assertNotIn("Corpus exhausted", done.stderr)
                    unused -= set(names)
                else:
                    self.assertLessEqual(unused, set(names))
                    self.assertIn("Corpus exhausted", done.stderr)
                    unused = everyone - set(names)
                self.assertEqual(
                    {row[0] for row in self.query(
                        "SELECT name FROM domains WHERE used_at IS NULL")}, unused)

    def test_retired_names_are_not_released(self):
        self.few_names(5)
        self.query("UPDATE domains SET used_at = 'earlier' WHERE rank < 250005")
        self.query("UPDATE domains SET retired = 1 WHERE rank IN (250002, 250003)")
        done, names = self.run_once(self.healthy(), 5)
        self.assertEqual(sorted(names), sorted(
            list_name(rank) for rank in (250001, 250004, 250005)))

    def test_count_over_the_size_of_an_unused_corpus(self):
        self.few_names(4)
        done, names = self.run_once(self.healthy(), 9)
        self.assertEqual(len(set(names)), 4)
        self.assertNotIn("Corpus exhausted", done.stderr)


class OneOfAKind(DrawingCase):
    """A count of one is followed by a noun without an s."""

    def test_one_and_more(self):
        for size, names, rows, runs in ((1, "1 domain", "1 row", "1 more run"),
                                        (3, "3 domains", "2 rows", "3 more runs")):
            with self.subTest(size=size):
                built = self.command_with_list(size)
                self.assertIn("Corpus built: %s (" % names, built.stdout)
                self.assertIn("Skipped %s without" % rows, built.stdout)
                self.assertIn("Corpus already holds %s. " % names,
                              self.command("init").stdout)
                self.assertIn("At 1 domain/run that is %s before" % runs,
                              self.command("stats", "--count", "1").stdout)
                self.assertIn("Marked %s unused" % names, self.command("reset").stdout)
                write_list(self.list_file, ["3,popular.example"])
                self.assertIn("The corpus of %s is kept." % names,
                              self.command("init", "--force").stderr)

    def command_with_list(self, size):
        write_list(self.list_file, ["%d,%s" % (rank, list_name(rank)) for rank in
                                    range(250001, 250001 + size)] + ["odd"] * (size // 2 + 1))
        done = self.command("init", "--force")
        self.assertEqual(done.returncode, 0, done.stderr)
        return done

    def test_words_of_a_run(self):
        def cut_short(packet, number):
            return reply_to(packet, NXDOMAIN, flags=0x8180) if number < 3 else (
                reply_to(packet, flags=0x8380))
        self.few_names(4)
        for count, words in ((1, "1 real name asked"), (3, "3 real names asked")):
            done, names = self.run_once(self.resolver(cut_short), count)
            self.assertIn("  - %s, and none could be shown to resolve" % words,
                          done.stdout.splitlines())
        self.query("UPDATE domains SET retired = 1")
        self.assertIn("4 names in the corpus, all retired.", self.command("run").stderr)
        self.query("DELETE FROM domains WHERE rank > 250001")
        self.assertIn("1 name in the corpus, all retired.", self.command("run").stderr)


class FileOfTheOptionMissing(CorpusCase):

    def test_message_says_so_and_how_to_create_it(self):
        write_list(self.list_file, ["250001,one.example", "250002,two.example"])
        script = self.script_copy()
        for name, shown in (("other.db", "%s"), ("two words.db", "'%s'")):
            path = self.path(name)
            for command in ("run", "stats", "reset"):
                with self.subTest(name=name, command=command):
                    done = self.command(command, "--db", path)
                    self.assertEqual((done.returncode, done.stdout), (1, ""))
                    self.assertEqual(done.stderr, (
                        "There is no database at '%s'. The file does not exist.\n"
                        "This command creates it:\n  %s init --db %s\n"
                        % (path, script, shown % path)))
            self.assertEqual(self.command("init", "--db", path).returncode, 0)
        path = self.path("absent/other.db")
        for command in ("run", "stats"):
            done = self.command(command, "--db", path)
            self.assertEqual((done.returncode, done.stderr), (1, (
                "There is no database at '%s'. The file does not exist, and neither does "
                "its folder.\nMake the folder first. Then this command creates the file:\n"
                "  %s init --db %s\n" % (path, script, path))))

    def test_database_without_names(self):
        self.few_names(2)
        self.query("DELETE FROM domains")
        previous = self.database
        for name, shown in (("./x.db", "./x.db"), ("./my own.db", "'./my own.db'")):
            os.rename(previous, self.path(name))
            previous = self.path(name)
            for command in ("run", "stats"):
                with self.subTest(command=command, name=name):
                    done = self.command(command, "--db", name)
                    self.assertEqual((done.returncode, done.stdout), (1, ""))
                    self.assertEqual(done.stderr, (
                        "Corpus is empty. This command fills it:\n  %s init --db %s\n"
                        % (self.path("dns-e2e-check"), shown)))


class CommandForANewCorpus(CorpusCase):

    def test_it_is_for_the_same_database(self):
        self.few_names(3)
        self.query("UPDATE domains SET retired = 1")
        previous = self.database
        for name, shown in (("./mine.db", "./mine.db"), ("./it's.db", "'./it'\"'\"'s.db'")):
            with self.subTest(name=name):
                os.rename(previous, self.path(name))
                previous = self.path(name)
                done = self.command("run", "--db", name)
                self.assertEqual((done.returncode, done.stdout), (1, ""))
                self.assertEqual(done.stderr, (
                    "No names left to ask for: 3 names in the corpus, all retired.\n"
                    "This command builds a new corpus:\n  %s init --force --db %s\n"
                    % (self.path("dns-e2e-check"), shown)))


if __name__ == "__main__":
    unittest.main()

# End of File #
