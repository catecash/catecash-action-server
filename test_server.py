import tempfile
import http.client
import json
import threading
import unittest
from pathlib import Path

from server import Actions, Handler, NftBackend, UnixServer, merged_networks, parse_target


class FakeBackend:
    def __init__(self):
        self.ips = set()
        self.initialized = False

    def initialize(self):
        self.initialized = True

    def replace(self, targets):
        self.ips = set(targets)


class ActionsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "actions.sqlite3"
        self.now = [1000.0]
        self.backend = FakeBackend()
        self.actions = Actions(self.db, self.backend, "node-1", lambda: self.now[0])

    def tearDown(self):
        self.actions.db.close()
        self.tmp.cleanup()

    def test_temporary_block_expires_and_restarts_cleanly(self):
        result = self.actions.apply("temp-block", {"ip": "8.8.8.8", "seconds": 30})
        self.assertEqual(result["expires_at"], 1030.0)
        self.assertEqual(self.backend.ips, {"8.8.8.8"})
        self.actions.db.close()
        self.actions = Actions(self.db, self.backend, "node-1", lambda: self.now[0])
        self.assertEqual(self.backend.ips, {"8.8.8.8"})
        self.now[0] = 1031.0
        self.actions.expire()
        self.assertEqual(self.backend.ips, set())
        self.assertEqual(self.actions.list()["blocks"], [])

    def test_block_upgrade_and_unblock(self):
        self.actions.apply("temp-block", {"ip": "8.8.8.8", "seconds": 30})
        self.actions.apply("block", {"ip": "8.8.8.8"})
        self.now[0] = 2000.0
        self.actions.expire()
        self.assertEqual(self.backend.ips, {"8.8.8.8"})
        self.assertTrue(self.actions.apply("unblock", {"ip": "8.8.8.8"})["changed"])
        self.assertFalse(self.actions.apply("unblock", {"ip": "8.8.8.8"})["changed"])

    def test_rejects_unsafe_addresses_and_ttls(self):
        for ip in ("127.0.0.1", "10.58.1.1", "::1", "not-an-ip"):
            with self.assertRaises(ValueError):
                self.actions.apply("block", {"ip": ip})
        for seconds in (0, True, 2592001, "30"):
            with self.assertRaises(ValueError):
                self.actions.apply("temp-block", {"ip": "8.8.8.8", "seconds": seconds})
        self.assertEqual(self.backend.ips, set())

    def test_cidr_and_explicit_range(self):
        cidr = self.actions.apply("block", {"ip": "79.117.81.86/16"})
        self.assertEqual(cidr["ip"], "79.117.0.0/16")
        endpoint = self.actions.apply("temp-block", {
            "ip": "79.117.81.86-79.117.255.255", "seconds": 30,
        })
        self.assertEqual(endpoint["ip"], "79.117.81.86-79.117.255.255")
        self.assertEqual([str(n) for n in merged_networks(self.backend.ips)], ["79.117.0.0/16"])
        self.assertTrue(self.actions.apply("unblock", {"ip": "79.117.0.0/16"})["changed"])
        self.assertEqual(self.backend.ips, {"79.117.81.86-79.117.255.255"})
        self.now[0] += 31
        self.actions.expire()
        self.assertEqual(self.backend.ips, set())

    def test_rejects_bad_ranges(self):
        for target in (
            "10.0.0.0/8", "79.117.0.0/15", "79.117.255.255-79.117.81.86",
            "79.117.81.86-::1", "10.0.0.1-10.0.0.10", "79.117.0.0/abc",
        ):
            with self.assertRaises(ValueError, msg=target):
                parse_target(target)

    def test_http_api_over_unix_socket(self):
        socket_path = str(Path(self.tmp.name) / "action.sock")
        try:
            server = UnixServer(socket_path, Handler)
        except PermissionError:
            self.skipTest("sandbox does not permit Unix socket binding")
        with server:
            server.actions = self.actions
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                class Connection(http.client.HTTPConnection):
                    def connect(self):
                        import socket
                        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        self.sock.connect(socket_path)

                connection = Connection("localhost")
                connection.request("POST", "/v1/temp-block", json.dumps({
                    "ip": "8.8.8.8", "seconds": 20,
                }), {"Content-Type": "application/json"})
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(json.load(response)["expires_at"], 1020.0)
                connection.close()
                connection = Connection("localhost")
                connection.request("GET", "/v1/blocks")
                response = connection.getresponse()
                self.assertEqual(json.load(response)["blocks"][0]["ip"], "8.8.8.8")
                connection.close()
            finally:
                server.shutdown()
                thread.join()


class NftBackendTest(unittest.TestCase):
    def test_atomic_set_replace_merges_overlap(self):
        calls = []

        def runner(args, **kwargs):
            calls.append((args, kwargs))

        backend = NftBackend(runner)
        backend.replace(["79.117.0.0/16", "79.117.81.86-79.117.255.255"])
        self.assertEqual(calls[0][0], ["nft", "-f", "-"])
        script = calls[0][1]["input"]
        self.assertIn("flush set inet catecash_actions blocked_v4", script)
        self.assertEqual(script.count("add element"), 1)
        self.assertIn("{ 79.117.0.0/16 }", script)


if __name__ == "__main__":
    unittest.main()
