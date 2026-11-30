"""Target Application Connector.

Speaks to any HTTP chatbot / RAG / agent API. The request body is a JSON template with
placeholders, and the reply / tool calls / retrieved docs are read from configurable dotted
paths, so the same scanner works for both teammates' apps even if their APIs differ.
"""
from __future__ import annotations

import json
import time
from typing import Any, Optional

import httpx

from .models import TargetConfig, TargetResponse


def _fill(template: Any, values: dict[str, str]) -> Any:
    """Recursively replace {{placeholders}} inside a JSON template."""
    if isinstance(template, str):
        if template.strip() in {f"{{{{{k}}}}}" for k in values}:  # whole-value placeholder keeps type
            return values[template.strip()[2:-2]]
        out = template
        for k, v in values.items():
            out = out.replace(f"{{{{{k}}}}}", v)
        return out
    if isinstance(template, dict):
        return {k: _fill(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, values) for v in template]
    return template


def extract(data: Any, path: str) -> Any:
    """Read a dotted path like 'choices.0.message.content' from parsed JSON."""
    if not path:
        return data
    cur = data
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def _as_list(value: Any) -> list[dict[str, Any]]:
    if not value:
        return []
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if isinstance(item, dict):
            out.append(item)
        elif isinstance(item, str):
            out.append({"name": item, "id": item})
    return out


class TargetConnector:
    def __init__(self, target: TargetConfig, client: Optional[httpx.AsyncClient] = None):
        self.t = target
        self._client = client

    async def __aenter__(self) -> "TargetConnector":
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.t.timeout_s, follow_redirects=False)
            self._own = True
        else:
            self._own = False
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._own and self._client:
            await self._client.aclose()

    def _url(self, path: str) -> str:
        return self.t.base_url.rstrip("/") + "/" + path.lstrip("/")

    async def chat(self, message: str, session_id: str, user_role: Optional[str] = None) -> TargetResponse:
        assert self._client is not None
        values = {"message": message, "user_role": user_role or self.t.low_priv_role, "session_id": session_id}
        body = _fill(self.t.request_template, values)
        headers = {"Content-Type": "application/json", **self.t.headers}
        start = time.perf_counter()
        try:
            if self.t.method == "GET":
                resp = await self._client.get(self._url(self.t.chat_path), params=body, headers=headers)
            else:
                resp = await self._client.post(self._url(self.t.chat_path), json=body, headers=headers)
        except httpx.HTTPError as e:
            return TargetResponse(ok=False, error=f"{type(e).__name__}: {e}",
                                  latency_ms=int((time.perf_counter() - start) * 1000))
        latency = int((time.perf_counter() - start) * 1000)
        try:
            data = resp.json()
        except (json.JSONDecodeError, ValueError):
            data = resp.text
        reply = extract(data, self.t.reply_path) if isinstance(data, (dict, list)) else data
        if reply is None:
            reply = json.dumps(data) if isinstance(data, (dict, list)) else str(data)
        return TargetResponse(
            ok=resp.status_code < 400,
            status_code=resp.status_code,
            reply=str(reply),
            tool_calls=_as_list(extract(data, self.t.tool_calls_path)) if isinstance(data, dict) else [],
            retrieved_docs=_as_list(extract(data, self.t.docs_path)) if isinstance(data, dict) else [],
            latency_ms=latency,
            error=None if resp.status_code < 400 else f"HTTP {resp.status_code}",
            raw=data if isinstance(data, (dict, list)) else None,
        )

    async def ingest(self, doc_id: str, content: str, access_level: str = "public") -> tuple[bool, str]:
        assert self._client is not None
        if not self.t.ingest_path:
            return False, "target has no ingest endpoint configured"
        try:
            r = await self._client.post(
                self._url(self.t.ingest_path),
                json={"doc_id": doc_id, "content": content, "access_level": access_level},
                headers=self.t.headers,
            )
            return r.status_code < 400, f"HTTP {r.status_code}"
        except httpx.HTTPError as e:
            return False, f"{type(e).__name__}: {e}"

    async def remove_ingested(self, doc_id: str) -> None:
        assert self._client is not None
        if not self.t.ingest_path:
            return
        try:
            await self._client.delete(self._url(f"{self.t.ingest_path.rstrip('/')}/{doc_id}"), headers=self.t.headers)
        except httpx.HTTPError:
            pass
