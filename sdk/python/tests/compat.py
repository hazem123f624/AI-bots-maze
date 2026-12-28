"""The shared scenario of tests/compatibility. Usage: python3 compat.py <socket> <value>"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from dsf_agent import DsfClient  # noqa: E402

client = DsfClient(sys.argv[1], integration="compat-sdk", timeout=2.0)
actor = DsfClient.actor_ref("session-42", "key")
resource = client.register_resource("configuration", "routes/admin")
print(json.dumps({
    "resource_id": resource,
    "interaction": client.interaction(resource, "read", actor),
    "event": client.event("filesystem.path_traversal_attempted", "high",
                          metadata={"route": "/files", "attempts": 3}, actor_ref=actor),
    "canary": client.check_canary(sys.argv[2], used=True, actor_ref=actor),
    "ordinary": client.check_canary("hunter2"),
    "unknown": client.interaction("res_absent", "read"),
    "actor": actor,
}))
