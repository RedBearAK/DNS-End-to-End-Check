"""dns-e2e-check: which resolver is tested.

resolv.conf is always a file in the test's folder, never the real one.
Run: python3 -m unittest discover -s tests
"""

import socket
import unittest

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
        self.assertIn("lists 3 nameservers (127.0.0.1, 192.0.2.200, 127.0.0.9); "
                      "testing the first.", done.stdout)
        self.assertIn("Resolver under test: 127.0.0.1   (from %s)" % self.resolv_conf,
                      done.stdout)
        self.assertIn("WARNING: local stub", done.stdout)

    def test_option_wins_over_the_file(self):
        done = self.run_with("nameserver 192.0.2.200\n", "--resolver", "127.0.0.1")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("Resolver under test: 127.0.0.1   (from --resolver)", done.stdout)
        self.assertNotIn("192.0.2.200", done.stdout)

    def test_no_nameserver_to_be_found(self):
        for content in (None, "", "search lan.example\n# nameserver 192.0.2.1\n"):
            with self.subTest(content=content):
                done = self.run_with(content)
                self.assertEqual(done.returncode, 1)
                self.assertIn("No nameserver found in", done.stderr)
                self.assertIn("Use --resolver.", done.stderr)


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
        self.assertIn("Resolver under test: ::1 ", done.stdout)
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


if __name__ == "__main__":
    unittest.main()

# End of File #
