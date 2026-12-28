"""Adapter for the DSF Local Agent. It has no dependencies.

Monitoring must never break the application, so no method raises because the
agent is missing, slow or failing: they return False or None. After a transport
failure the agent is left alone for a cooldown.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import secrets
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

__all__ = ["DsfClient"]

_CANARY_PREFIX = "DSF_SYNTHETIC_"
_MAX_RESPONSE = 256 * 1024


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("agent", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class DsfClient:
    """Thread-safe client of the agent's integration socket.

    The calls block for at most ``timeout`` seconds per socket operation; in an
    asyncio application run them with ``asyncio.to_thread``.
    """

    def __init__(
        self,
        socket_path: str,
        integration: str = "python-app",
        timeout: float = 0.3,
        cooldown: float = 5.0,
        logger: Callable[[str], None] | None = None,
        process: str | None = None,
    ) -> None:
        if not socket_path:
            raise ValueError("socket_path is required")
        self._socket_path = socket_path
        self._integration = integration
        self._timeout = timeout
        self._cooldown = cooldown
        self._logger = logger
        self._process = process
        self._lock = threading.Lock()
        self._unavailable_until = 0.0
        self._identity: dict[str, str] | None = None
        self.last_error: str | None = None

    @staticmethod
    def actor_ref(value: str, key: str) -> str:
        """An opaque, keyed reference to one actor, e.g. from a session ID."""
        digest = hmac.new(key.encode(), str(value).encode(), hashlib.sha256).hexdigest()
        return "actor_" + digest[:32]

    def health(self) -> dict[str, Any] | None:
        status, body = self._request("GET", "/v1/health")
        return body if status == 200 else None

    def register_resource(self, kind: str, name: str) -> str | None:
        """Declare something of this application as a decoy. Safe to repeat."""
        status, body = self._request("POST", "/v1/resources", {"kind": kind, "name": name})
        resource_id = body.get("resource_id")
        return resource_id if status == 200 and isinstance(resource_id, str) else None

    def interaction(self, resource_id: str, action: str, actor_ref: str | None = None) -> bool:
        """Report something that happened to a registered decoy."""
        status, _ = self._request("POST", "/v1/interactions", {
            "resource_id": resource_id, "action": action, "source": self._source(actor_ref),
        })
        return status == 200

    def event(
        self,
        event_type: str,
        severity: str,
        resource_id: str | None = None,
        metadata: dict[str, str | int | float | bool | None] | None = None,
        actor_ref: str | None = None,
    ) -> bool:
        """Send an event the agent cannot derive itself. No secrets in metadata."""
        identity = self._who_am_i()
        if identity is None:
            return False
        event: dict[str, Any] = {
            "event_id": "evt_" + secrets.token_hex(16),
            "schema_version": "1.0",
            **identity,
            "event_type": event_type,
            "severity": severity,
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "source": self._source(actor_ref),
        }
        if resource_id:
            event["resource_id"] = resource_id
        if metadata:
            event["metadata"] = metadata
        status, body = self._request("POST", "/v1/events", {"events": [event]})
        results = body.get("results") or [{}]
        result = results[0].get("status")
        if status == 200 and result != "accepted":
            self.last_error = f"event {result or 'refused'}"
        return status == 200 and result == "accepted"

    def check_canary(self, value: object, used: bool = False, actor_ref: str | None = None) -> bool:
        """Check a value somebody submitted.

        Only values that look like DSF canaries leave the application. A match
        never means access should be granted.
        """
        if not isinstance(value, str):
            return False
        value = value.strip()
        if not value.startswith(_CANARY_PREFIX) or len(value) > 128:
            return False
        status, body = self._request("POST", "/v1/canaries/check", {
            "value": value, "used": used, "source": self._source(actor_ref),
        })
        return status == 200 and body.get("match") is True

    def read_decoy(self, path: str, resource_id: str, actor_ref: str | None = None) -> bytes | None:
        """Return a decoy's content to serve it, reporting that it was read."""
        try:
            with open(path, "rb") as handle:
                content = handle.read()
        except OSError:
            self.last_error = "decoy not readable"
            return None
        self.interaction(resource_id, "opened", actor_ref)
        self.interaction(resource_id, "read", actor_ref)
        return content

    def _who_am_i(self) -> dict[str, str] | None:
        if self._identity is None:
            health = self.health() or {}
            project, agent = health.get("project_id"), health.get("agent_id")
            if isinstance(project, str) and isinstance(agent, str):
                self._identity = {"project_id": project, "agent_id": agent}
        return self._identity

    def _source(self, actor_ref: str | None) -> dict[str, str]:
        source = {"integration": self._integration, "process": self._process, "actor_ref": actor_ref}
        return {key: value for key, value in source.items() if value}

    def _request(self, method: str, path: str, payload: object = None) -> tuple[int, dict[str, Any]]:
        """Status 0 means the agent was not reached."""
        if time.monotonic() < self._unavailable_until:
            return 0, {}
        try:
            data = None if payload is None else json.dumps(payload, allow_nan=False).encode()
        except (TypeError, ValueError):
            self.last_error = "value cannot be encoded as JSON"
            return 0, {}
        connection = _UnixConnection(self._socket_path, self._timeout)
        try:
            connection.request(method, path, body=data, headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            raw = response.read(_MAX_RESPONSE + 1)
            if len(raw) > _MAX_RESPONSE:
                raise ValueError("answer too large")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("answer is not an object")
        except (OSError, http.client.HTTPException, ValueError):
            self._unavailable("agent not reachable")
            return 0, {}
        finally:
            connection.close()
        self.last_error = None if response.status < 300 else f"agent answered {response.status}"
        return response.status, body

    def _unavailable(self, reason: str) -> None:
        self.last_error = reason
        with self._lock:
            first = time.monotonic() >= self._unavailable_until
            self._unavailable_until = time.monotonic() + self._cooldown
        # Only the first failure of an outage is logged.
        if first and self._logger is not None:
            try:
                self._logger("DSF: " + reason)
            except Exception:  # a broken logger must not break the caller
                pass
