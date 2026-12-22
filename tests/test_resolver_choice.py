"""dns-e2e-check: which resolver is tested.

resolv.conf is always a file in the test's folder, never the real one.
Run: python3 -m unittest discover -s tests
"""

import contextlib
import io
import shutil
import socket
import unittest
from unittest import mock

from e2e_support import (NXDOMAIN, ScriptCase, address_record, question_name,
                         reply_to, write_list)


class ReadingResolvConf(ScriptCase):

    def servers(self, content):
        return self.load().system_resolvers(self.write("resolv.conf", content))

    def test_several_nameservers_in_order(self):
        self.assertEqual(self.servers(
            "# written by a network manager\n"
            "search lan.example\n"
            "nameserver 192.0.2.53\n"
            "  nameserver\t198.51.100.9   # the second\n"
            ";nameserver 203.0.113.1\n"
            "#nameserver 203.0.113.2\n"
            "options edns0 trust-ad\n"
            "nameserver 192.0.2.54\n"),
            ["192.0.2.53", "198.51.100.9", "192.0.2.54"])

    def test_addresses_of_version_six(self):
        self.assertEqual(self.servers(
            "nameserver 2001:db8::53\nnameserver fe80::1%eth0\nnameserver 192.0.2.8\n"),
            ["2001:db8::53", "fe80::1%eth0", "192.0.2.8"])

    def test_line_without_an_address(self):
        self.assertEqual(self.servers("nameserver\nnameserver   \nnameserver 192.0.2.4"),
                         ["192.0.2.4"])

    def test_empty_and_missing_file(self):
        self.assertEqual(self.servers(""), [])
        self.assertEqual(self.load().system_resolvers(self.path("absent")), [])


class RunWithResolvConf(ScriptCase):

    family = socket.AF_INET

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["250001,alpha-shop.example", "250002,beta.example.net",
                                    "250003,third.example.org"])
        self.assertEqual(self.command("init").returncode, 0)

    def run_with(self, content, *options):
        def answer(packet, number):
            if question_name(packet).endswith((".example", ".example.net", ".example.org")):
                return reply_to(packet, records=[address_record("198.51.100.44")])
            return reply_to(packet, NXDOMAIN)
        if content is not None:
            self.write("resolv.conf", content)
        return self.command("run", "--count", "2", *options,
                            port=self.resolver(answer, self.family).port)


class ChoosingTheResolver(RunWithResolvConf):

    def test_first_of_several_is_tested_and_the_others_named(self):
        done = self.run_with("nameserver 127.0.0.1\nnameserver 192.0.2.200\n"
                             "nameserver 127.0.0.9\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("lists 3 nameservers ('127.0.0.1', '192.0.2.200', '127.0.0.9'); "
                      "testing the first.", done.stdout)
        self.assertIn("Resolver under test: '127.0.0.1'   (from '%s')" % self.resolv_conf,
                      done.stdout)
        self.assertIn("Note: '127.0.0.1' is a resolver on this computer.", done.stdout)

    def test_option_wins_over_the_file(self):
        done = self.run_with("nameserver 192.0.2.200\n", "--resolver", "127.0.0.1")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Resolver under test: '127.0.0.1'   (from '--resolver')", done.stdout)
        self.assertNotIn("192.0.2.200", done.stdout)

    def test_no_nameserver_to_be_found(self):
        for content in (None, "", "search lan.example\n# nameserver 192.0.2.1\n"):
            with self.subTest(content=content):
                done = self.run_with(content)
                self.assertEqual(done.returncode, 1)
                self.assertIn("No nameserver found in", done.stderr)
                self.assertIn("--resolver ADDRESS", done.stderr)


class OtherEncodings(ScriptCase):

    def test_comment_that_is_not_utf_eight(self):
        path = self.write("resolv.conf", b"# r\xe9seau \xff\nnameserver 192.0.2.61\n")
        self.assertEqual(self.load().system_resolvers(path), ["192.0.2.61"])


def loopback_six_missing():
    """Why ::1 cannot be used here, or None."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind(("::1", 0))
    except OSError as exc:
        return "no IPv6 loopback here: %s" % exc
    return None


class ResolverOfVersionSix(RunWithResolvConf):

    family = socket.AF_INET6

    def setUp(self):
        missing = loopback_six_missing()
        if missing:
            self.skipTest(missing)
        super().setUp()

    def test_first_of_several_is_tested_and_the_others_named(self):
        done = self.run_with("nameserver ::1\nnameserver 192.0.2.200\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Resolver under test: '::1' ", done.stdout)
        self.assertIn("passed 4   failed 0   retired 0", done.stdout)

    def test_option_wins_over_the_file(self):
        for address in ("::1", "0:0:0::0:1"):
            with self.subTest(address=address):
                done = self.run_with("nameserver 192.0.2.200\n", "--resolver", address)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class ZoneOfAnAddress(ScriptCase):

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["250001,alpha-shop.example"])
        self.assertEqual(self.command("init").returncode, 0)

    def test_zone_by_name_and_by_number(self):
        find = self.load().find_resolver
        number, interface = socket.if_nameindex()[0]
        for zone in (interface, str(number)):
            with self.subTest(zone=zone):
                found = find("fe80::1%" + zone)
                self.assertEqual(found.family, socket.AF_INET6)
                self.assertEqual(found.address[0], "fe80::1")
                self.assertEqual(found.address[2:], (0, number))

    def test_zone_that_cannot_be_honoured(self):
        for address, reason in (
                ("fe80::1%no-such-port", "'no-such-port' is not a network interface"),
                ("fe80::1%4000000000", "'4000000000' is not a network interface"),
                ("fe80::1%" + "9" * 30, "is not a network interface"),
                ("fe80::1%", "'' is not a network interface"),
                ("fe80::1", "needs the network interface")):
            with self.subTest(address=address):
                done = self.command("run", "--resolver", address)
                self.assertNoTraceback(done)
                self.assertEqual(done.returncode, 2)
                self.assertIn("Cannot use the resolver '%s' (from '--resolver'): "
                              % address, done.stderr)
                self.assertIn(reason, done.stderr)
        self.write("resolv.conf", "nameserver fe80::7%no-such-port\n")
        done = self.command("run")
        self.assertEqual(done.returncode, 1)
        self.assertIn("(from '%s')" % self.resolv_conf, done.stderr)


class UnusableResolverValues(ScriptCase):

    def setUp(self):
        super().setUp()
        write_list(self.list_file, ["250001,alpha-shop.example"])
        self.assertEqual(self.command("init").returncode, 0)

    def assertRefusedValue(self, value):
        done = self.command("run", "--resolver=" + value)
        self.assertNoTraceback(done)
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn("Cannot use the resolver '", done.stderr)
        self.assertNotIn("Looking up", done.stdout)
        return done.stderr

    def test_values_that_are_neither_address_nor_name(self):
        for value in ("b\u00fccher.example", "\u0661.\u0661.\u0661.\u0661", "192.0.2.1:53",
                      "[::1]", "192.0.2..1", "192.0.2", "9.9.9.999", "53", "",
                      "two words", "x" * 64 + ".example", "-dash.example",
                      "http://192.0.2.1/", "name%eth0"):
            with self.subTest(value=value):
                self.assertIn("Cannot use the resolver '%s' (from '--resolver'): "
                              "it is not an IP address" % value,
                              self.assertRefusedValue(value))

    def test_bytes_that_are_no_text(self):
        self.assertRefusedValue("caf\udce9")

    def test_host_name_is_looked_up_with_a_word_about_the_wait(self):
        program = self.load()
        both = [(socket.AF_INET6, 2, 17, "", ("2001:db8::4", 9, 0, 0)),
                (socket.AF_INET, 2, 17, "", ("192.0.2.4", 9))]
        with mock.patch.object(program.socket, "getaddrinfo", return_value=both), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            found = program.find_resolver("router.lan.example")
        self.assertEqual((found.family, found.address),
                         (socket.AF_INET, ("192.0.2.4", 9)))
        self.assertIn("Looking up the resolver's own address, 'router.lan.example', "
                      "through this computer's normal DNS", out.getvalue())

    def test_dot_at_the_end(self):
        """It belongs to a complete host name, and to nothing else."""
        program = self.load()
        for name in ("router.lan.example.", "gateway."):
            with self.subTest(name=name), \
                    mock.patch.object(program.socket, "getaddrinfo", return_value=[
                        (socket.AF_INET, 2, 17, "", ("192.0.2.5", 9))]) as lookup, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(program.find_resolver(name).address, ("192.0.2.5", 9))
                self.assertEqual(lookup.call_args[0][0], name)
        for value in (".", "..", "router.lan..", "192.0.2.1.", "2001:db8::1.", ".router",
                      " 192.0.2.1", "192.0.2.1/24", "192.0.2.1,192.0.2.2"):
            with self.subTest(value=value):
                self.assertIn("it is not an IP address", self.assertRefusedValue(value))

    def test_host_name_that_is_not_found(self):
        program = self.load()
        with mock.patch.object(program.socket, "getaddrinfo",
                               side_effect=socket.gaierror(-2, "Name not known")), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "Name not known"):
                program.find_resolver("router.lan.example")


class ResolverOnThisComputer(RunWithResolvConf):

    def note(self, done):
        """The lines between the resolver line and the rule below it."""
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn("WARNING", done.stdout)
        lines = done.stdout.splitlines()
        start = [place for place, line in enumerate(lines)
                 if line.startswith("Resolver under test")][0]
        return lines[start + 1:lines.index("=" * 68)]

    def test_resolvers_behind_it_are_named(self):
        self.write("stub-upstreams.conf", "# made by a service\nnameserver 192.0.2.61\n"
                   "nameserver fe80::5%eth7\nsearch lan.example\nnameserver 192.0.2.62\n")
        self.assertEqual(self.note(self.run_with("nameserver 127.0.0.1\n")), [
            "Note: '127.0.0.1' is a resolver on this computer. Asking it is a real test: "
            "it is",
            "what the programs on this computer use. The resolvers behind it, from",
            "'%s':" % self.stub_conf,
            "  '192.0.2.61', 'fe80::5%eth7', '192.0.2.62'",
            "To ask the first of them directly:",
            "  %s --resolver 192.0.2.61" % self.path("dns-e2e-check")])

    def test_command_keeps_another_database(self):
        self.write("stub-upstreams.conf", "nameserver 192.0.2.61\n")
        other = self.path("other names.db")
        shutil.copy(self.database, other)
        self.assertEqual(
            self.note(self.run_with("nameserver 127.0.0.1\n", "--db", other))[-1],
            "  %s --resolver 192.0.2.61 --db '%s'" % (self.path("dns-e2e-check"), other))

    def test_without_the_file(self):
        self.assertEqual(self.note(self.run_with("nameserver 127.0.0.1\n")), [
            "Note: '127.0.0.1' is a resolver on this computer. Asking it is a real test: "
            "it is",
            "what the programs on this computer use. To ask another one, add",
            "--resolver and its address."])

    def test_file_that_names_only_the_same_resolver(self):
        self.write("stub-upstreams.conf", "nameserver 127.0.0.1\n")
        self.assertIn("add", self.note(self.run_with("nameserver 127.0.0.1\n"))[1])

    def test_named_with_the_option(self):
        """Then nothing is claimed about what the programs here use."""
        self.write("stub-upstreams.conf", "nameserver 192.0.2.61\n")
        note = "\n".join(self.note(self.run_with(None, "--resolver", "127.0.0.1")))
        self.assertIn("is a resolver on this computer", note)
        self.assertNotIn("programs", note)

    def test_resolver_elsewhere_has_no_note(self):
        program = self.load()
        self.assertEqual(program.local_note(program.find_resolver("192.0.2.9"),
                                            program.RESOLV_CONF, self.database), [])


class NoFileToTakeAResolverFrom(RunWithResolvConf):

    def test_message_names_the_file_and_the_way_out(self):
        for content in (None, "options edns0\n"):
            with self.subTest(content=content):
                done = self.run_with(content)
                self.assertEqual(done.returncode, 1)
                self.assertEqual(
                    done.stderr, "No nameserver found in '%s'. Give the address of the "
                    "resolver to ask with\n--resolver ADDRESS.\n" % self.resolv_conf)


class LinesOfResolvConf(ScriptCase):

    def test_whole_keyword_and_each_address_once(self):
        path = self.write("resolv.conf", (
            "nameserverx 192.0.2.1\nnameservers 192.0.2.2\nnameserver192.0.2.3\n"
            "nameserver 192.0.2.60\nNameserver 192.0.2.4\nnameserver 192.0.2.50\n"
            "nameserver 192.0.2.60\nnameserver 192.0.2.55\nnameserver 192.0.2.50\n"))
        self.assertEqual(self.load().system_resolvers(path),
                         ["192.0.2.60", "192.0.2.50", "192.0.2.55"])


if __name__ == "__main__":
    unittest.main()

# End of File #
