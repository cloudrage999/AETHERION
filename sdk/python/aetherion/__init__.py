"""AETHERION Python SDK (CAP-KRN-022).

Standard library only. Every API operation is a method generated from api/openapi.yaml,
named after its operationId in snake_case::

    from aetherion import Client
    c = Client("https://aetherion.example/api/v1", token=os.environ["AETHER_TOKEN"])
    for ch in c.list_changes("acme", {"status": "running"})["items"]:
        print(ch["id"], ch["status"])
"""

import json
import urllib.error
import urllib.parse
import urllib.request

from ._generated import _Operations

__all__ = ["Client", "AetherionError"]
__version__ = "0.1.0"


class AetherionError(Exception):
    """A non-2xx answer from the API."""

    def __init__(self, status, code, message, request_id=None, details=None):
        super().__init__(f"{code} ({status}): {message}")
        self.status, self.code, self.message, self.request_id, self.details = status, code, message, request_id, details


class Client(_Operations):
    """API client. base_url includes /api/v1."""

    def __init__(self, base_url, token=None, timeout=60):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def request(self, method, path, query=None, body=None):
        url = self.base_url + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None}, doseq=True)
        data = None
        headers = {"Accept": "application/json", "User-Agent": "aetherion-python-sdk/" + __version__}
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                err = json.loads(raw).get("error", {})
            except ValueError:
                err = {}
            raise AetherionError(e.code, err.get("code", f"http_{e.code}"), err.get("message", raw.decode(errors="replace")),
                                 err.get("request_id"), err.get("details")) from None
        return json.loads(raw) if raw else None
