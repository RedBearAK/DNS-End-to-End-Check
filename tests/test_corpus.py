"""dns-e2e-check: building the corpus and keeping its books.

The list is a zip the test writes; the script fetches it through a file://
address. Its ranks are the parts of the real list that matter: some thousand
rows around each edge of the window that is kept.
Run: python3 -m unittest discover -s tests
"""

import os
import sqlite3
import unittest
import zipfile
from contextlib import closing

from e2e_support import (NXDOMAIN, ScriptCase, address_record, question_name,
                         reply_to, write_list)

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


class Drawing(CorpusCase):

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
        for line in ("corpus file   : %s" % self.database,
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
        for command in ("run", "stats"):
            with self.subTest(command=command):
                done = self.command(command)
                self.assertEqual(done.returncode, 1)
                self.assertNoTraceback(done)
                self.assertIn("Corpus is empty.", done.stdout + done.stderr)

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
        self.write(".dns-e2e-check.sqlite3", text)
        for command in ("init", "run", "stats", "reset"):
            with self.subTest(command=command):
                self.assertNamed(self.database, command)
        with open(self.database, "rb") as handle:
            self.assertEqual(handle.read(), text)

    def test_folder_that_does_not_exist(self):
        path = self.path("absent/corpus.sqlite3")
        self.assertNamed(path, "stats", "--db", path)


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


if __name__ == "__main__":
    unittest.main()

# End of File #
