"""Zero-dependency Python SDK for building Kiri plugins."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable, TextIO


class RefusedError(RuntimeError):
    """Raised when Kiri's daemon refuses a host call due to missing permissions."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"refused by Kiri: {reason}")
        self.reason = reason


class Host:
    """Client for invoking Kiri's permission-gated daemon host calls over stdio."""

    def __init__(self, inp: TextIO | None = None, out: TextIO | None = None) -> None:
        self._in = inp if inp is not None else sys.stdin
        self._out = out if out is not None else sys.stdout
        self._seq = 0
        self._queued: list[dict[str, Any]] = []

    def _send(self, obj: dict[str, Any]) -> None:
        self._out.write(json.dumps(obj) + "\n")
        self._out.flush()

    def call(self, op: str, args: Any = None) -> Any:
        self._seq += 1
        cid = f"c{self._seq}"
        self._send({"call": cid, "op": op, "args": {} if args is None else args})
        for raw in self._in:
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if msg.get("call") == cid:
                if isinstance(msg.get("refused"), str):
                    raise RefusedError(msg["refused"])
                if isinstance(msg.get("error"), str):
                    raise RuntimeError(msg["error"])
                return msg.get("result")
            if isinstance(msg.get("job"), str):
                self._queued.append(msg)
        raise EOFError("Kiri daemon closed stdin")

    def set_status(self, text: str, tone: str = "neutral", lines: list[Any] | None = None, buttons: list[Any] | None = None) -> Any:
        return self.call("status.set", {"text": text, "tone": tone, "lines": lines or [], "buttons": buttons or []})

    def clear_status(self) -> Any:
        return self.call("status.set", None)

    def set_counts(self, counts: dict[str, int]) -> Any:
        return self.call("counts.set", counts)

    def notify(self, text: str, tone: str = "neutral", button: Any = None) -> Any:
        return self.call("notify", {"text": text, "tone": tone, "button": button})

    def refresh(self, place: str, id: str = "") -> Any:
        return self.call("refresh", {"place": place, "id": id})

    def containers_list(self) -> Any:
        return self.call("containers.list", {})

    def containers_act(self, id: str, action: str) -> Any:
        return self.call("containers.act", {"id": id, "do": action})

    def container_http(self, id: str, port: int, method: str = "GET", path: str = "/", headers: dict[str, str] | None = None, body: str = "") -> Any:
        return self.call("container.http", {"id": id, "port": port, "method": method, "path": path, "headers": headers or {}, "body": body})

    def images_list(self) -> Any:
        return self.call("images.list", {})

    def volumes_list(self) -> Any:
        return self.call("volumes.list", {})

    def networks_list(self) -> Any:
        return self.call("networks.list", {})

    def http_fetch(self, method: str, url: str, headers: dict[str, str] | None = None, body: str = "") -> Any:
        return self.call("http.fetch", {"method": method, "url": url, "headers": headers or {}, "body": body})

    def store_get(self, key: str) -> Any:
        return self.call("store.get", {"key": key})

    def store_set(self, key: str, value: Any) -> Any:
        return self.call("store.set", {"key": key, "value": value})

    def settings_get(self) -> Any:
        return self.call("settings.get", {})

    def log(self, text: str) -> Any:
        return self.call("log", {"text": text})


def run(
    handler: Callable[[dict[str, Any], Host], dict[str, Any] | None],
    inp: TextIO | None = None,
    out: TextIO | None = None,
) -> None:
    """Run the Kiri plugin stdin/stdout job loop until EOF."""
    host = Host(inp, out)

    def dispatch(job: dict[str, Any]) -> None:
        jid = job["job"]
        if job.get("kind") == "hello":
            host._send({"job": jid, "result": {}})
            return
        try:
            res = handler(job, host)
            host._send({"job": jid, "result": {} if res is None else res})
        except Exception as exc:
            host._send({"job": jid, "error": str(exc)})

    while True:
        while host._queued:
            dispatch(host._queued.pop(0))
        raw = host._in.readline()
        if not raw:
            break
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(msg.get("job"), str):
            dispatch(msg)


def allow() -> dict[str, Any]:
    return {"answer": "allow"}


def warn(reason: str) -> dict[str, Any]:
    return {"answer": "warn", "reason": reason}


def block(reason: str) -> dict[str, Any]:
    return {"answer": "block", "reason": reason}


def heading(title: str, sub: str = "") -> dict[str, Any]:
    return {"h": title, "sub": sub}


def text(body: str) -> dict[str, Any]:
    return {"text": body}


def modal(title: str, sub: str, blocks: list[dict[str, Any]]) -> dict[str, Any]:
    return {"modal": {"title": title, "sub": sub, "blocks": blocks}}


def toast(body: str, tone: str = "neutral", refresh: bool = False) -> dict[str, Any]:
    return {"toast": {"text": body, "tone": tone}, "refresh": refresh}


__all__ = [
    "Host",
    "RefusedError",
    "run",
    "allow",
    "warn",
    "block",
    "heading",
    "text",
    "modal",
    "toast",
]
