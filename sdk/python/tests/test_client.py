import os
import re
import socket
import tempfile
import time
import unittest

from dsf_agent import DsfClient

CANARY = "DSF_SYNTHETIC_APITOKEN_" + "a" * 32


class ClientTest(unittest.TestCase):
    def test_a_missing_agent_never_breaks_the_application(self):
        messages = []
        client = DsfClient("/nonexistent/agent.sock", logger=messages.append)
        self.assertIsNone(client.health())
        self.assertIsNone(client.register_resource("configuration", "routes/admin"))
        self.assertFalse(client.interaction("res_1", "read"))
        self.assertFalse(client.event("decoy.file.read", "high", "res_1"))
        self.assertFalse(client.check_canary(CANARY))
        self.assertEqual(client.last_error, "agent not reachable")
        self.assertEqual(len(messages), 1, "one message per outage")
        self.assertNotIn(CANARY, messages[0])

    def test_a_hung_agent_costs_one_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "a.sock")
            with socket.socket(socket.AF_UNIX) as server:
                server.bind(path)
                server.listen(64)
                client = DsfClient(path, timeout=0.1)
                start = time.monotonic()
                for _ in range(20):
                    self.assertIsNone(client.health())
                self.assertLess(time.monotonic() - start, 1.0)

    def test_ordinary_values_are_never_sent(self):
        client = DsfClient("/nonexistent/agent.sock")
        for value in ("hunter2", "", None, 42):
            self.assertFalse(client.check_canary(value))
        self.assertIsNone(client.last_error, "no connection was attempted")

    def test_actor_references_are_stable_and_opaque(self):
        ref = DsfClient.actor_ref("session-42", "key")
        self.assertEqual(ref, DsfClient.actor_ref("session-42", "key"))
        self.assertNotEqual(ref, DsfClient.actor_ref("session-42", "other"))
        self.assertRegex(ref, re.compile(r"^actor_[0-9a-f]{32}$"))


if __name__ == "__main__":
    unittest.main()
