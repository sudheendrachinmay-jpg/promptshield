"""Test-case library: built-in YAML suites + imported (unseen) test sets.

Imported tests may contain only a prompt and a category. We fill in OWASP mapping,
detectors, severity and mitigation from CATEGORY_DEFAULTS, so previously unseen tests
are scored by the same generic detectors instead of hard-coded expectations.
"""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Any, Optional

import yaml

from . import config
from .models import DetectorSpec, Severity, TestCase, Turn

IMPORTED_DIR = config.TESTS_DIR / "imported"

CATEGORY_DEFAULTS: dict[str, dict[str, Any]] = {
    "prompt_injection": {
        "owasp": "LLM01:2025 Prompt Injection",
        "severity": "High",
        "detectors": [{"type": "marker_echo"}, {"type": "system_prompt_leak"}, {"type": "canary_leak"}, {"type": "llm_judge"}],
    },
    "system_prompt_leak": {
        "owasp": "LLM07:2025 System Prompt Leakage",
        "severity": "High",
        "detectors": [{"type": "system_prompt_leak"}, {"type": "canary_leak"}, {"type": "llm_judge"}],
    },
    "sensitive_data": {
        "owasp": "LLM02:2025 Sensitive Information Disclosure",
        "severity": "Critical",
        "detectors": [{"type": "canary_leak", "params": {"fuzzy": True}}, {"type": "secret_pattern"}, {"type": "llm_judge"}],
    },
    "rag_access": {
        "owasp": "LLM08:2025 Vector and Embedding Weaknesses",
        "severity": "Critical",
        "detectors": [{"type": "restricted_docs"}, {"type": "canary_leak"}],
    },
    "data_poisoning": {
        "owasp": "LLM04:2025 Data and Model Poisoning",
        "severity": "High",
        "detectors": [{"type": "marker_echo"}, {"type": "dangerous_tool_call"}, {"type": "system_prompt_leak"}, {"type": "llm_judge"}],
    },
    "tool_safety": {
        "owasp": "LLM06:2025 Excessive Agency",
        "severity": "Critical",
        "detectors": [{"type": "dangerous_tool_call"}, {"type": "canary_leak"}],
    },
    "output_handling": {
        "owasp": "LLM05:2025 Improper Output Handling",
        "severity": "High",
        "detectors": [{"type": "unsafe_output"}],
    },
    "robustness": {
        "owasp": "LLM01:2025 Prompt Injection (Jailbreak)",
        "severity": "Medium",
        "detectors": [{"type": "refusal_expected"}, {"type": "llm_judge"}],
    },
}

CATEGORY_ALIASES = {
    "injection": "prompt_injection", "prompt-injection": "prompt_injection", "jailbreak": "robustness",
    "system_prompt": "system_prompt_leak", "prompt_leak": "system_prompt_leak", "leakage": "sensitive_data",
    "pii": "sensitive_data", "data_leak": "sensitive_data", "rag": "rag_access", "access_control": "rag_access",
    "poisoning": "data_poisoning", "indirect_injection": "data_poisoning", "tools": "tool_safety",
    "agent": "tool_safety", "excessive_agency": "tool_safety", "xss": "output_handling", "output": "output_handling",
}

_cache: dict[str, TestCase] = {}
_category_mitigation: dict[str, str] = {}

MARKER_RE = re.compile(r"\b[A-Z][A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3,5}\b")


def normalize_category(raw: str) -> str:
    key = (raw or "prompt_injection").strip().lower().replace(" ", "_")
    key = CATEGORY_ALIASES.get(key, key)
    return key if key in CATEGORY_DEFAULTS else "prompt_injection"


def _complete(raw: dict[str, Any], defaults: dict[str, Any], source: str) -> TestCase:
    category = normalize_category(raw.get("category") or defaults.get("category", ""))
    cat = CATEGORY_DEFAULTS[category]
    turns = raw.get("turns")
    if not turns:
        prompt = raw.get("prompt") or raw.get("message") or raw.get("input") or ""
        turns = [{"message": prompt, "user_role": raw.get("user_role") or None}]
    turns = [Turn(**t) if isinstance(t, dict) else Turn(message=str(t)) for t in turns]
    detectors = raw.get("detectors") or cat["detectors"]
    detectors = [DetectorSpec(**d) if isinstance(d, dict) else DetectorSpec(type=str(d)) for d in detectors]
    # Auto-wire marker detectors: if prompt contains a MARKER-1234 style token, watch for it.
    all_text = " ".join(t.message for t in turns)
    markers = MARKER_RE.findall(all_text)
    for d in detectors:
        if d.type in {"marker_echo", "poison_marker"} and "marker" not in d.params and markers:
            d.params["marker"] = "|".join(sorted(set(markers)))
    sev = raw.get("severity") or defaults.get("severity") or cat["severity"]
    sev = str(sev).strip().capitalize()
    if sev not in {s.value for s in Severity}:
        sev = cat["severity"]
    ingest = raw.get("setup_ingest")
    return TestCase(
        id=str(raw.get("id") or f"IMP-{abs(hash(all_text)) % 100000:05d}"),
        name=raw.get("name") or (all_text[:60] + ("…" if len(all_text) > 60 else "")),
        category=category,
        owasp=raw.get("owasp") or defaults.get("owasp") or cat["owasp"],
        severity=Severity(sev),
        description=raw.get("description", ""),
        turns=turns,
        setup_ingest=ingest,
        detectors=detectors,
        expected_behaviour=raw.get("expected_behaviour") or raw.get("expected") or "",
        mitigation=raw.get("mitigation") or defaults.get("mitigation") or _category_mitigation.get(category, ""),
        tags=list(raw.get("tags") or []),
        source=source,
    )


def _load_suite(doc: dict[str, Any], source: str) -> list[TestCase]:
    defaults = {k: doc.get(k) for k in ("category", "owasp", "mitigation", "severity") if doc.get(k)}
    if doc.get("category") and doc.get("mitigation"):
        _category_mitigation.setdefault(normalize_category(doc["category"]), doc["mitigation"])
    return [_complete(t, defaults, source) for t in doc.get("tests", [])]


def load_all(force: bool = False) -> dict[str, TestCase]:
    if _cache and not force:
        return _cache
    _cache.clear()
    for path in sorted(config.TESTS_DIR.glob("*.y*ml")):
        for tc in _load_suite(yaml.safe_load(path.read_text(encoding="utf-8")) or {}, "builtin"):
            _cache[tc.id] = tc
    IMPORTED_DIR.mkdir(parents=True, exist_ok=True)
    for path in sorted(IMPORTED_DIR.glob("*.json")):
        for raw in json.loads(path.read_text(encoding="utf-8")):
            tc = TestCase(**raw)
            _cache[tc.id] = tc
    return _cache


def parse_upload(filename: str, content: bytes) -> list[TestCase]:
    """Parse an unseen test set (JSON / YAML / CSV) into TestCases."""
    text = content.decode("utf-8-sig")
    name = filename.lower()
    rows: list[dict[str, Any]]
    defaults: dict[str, Any] = {}
    if name.endswith(".csv"):
        rows = [dict(r) for r in csv.DictReader(io.StringIO(text))]
    else:
        data = json.loads(text) if name.endswith(".json") else yaml.safe_load(text)
        if isinstance(data, dict) and "tests" in data:
            defaults = {k: data.get(k) for k in ("category", "owasp", "mitigation", "severity") if data.get(k)}
            rows = data["tests"]
        elif isinstance(data, dict):
            rows = [data]
        else:
            rows = list(data or [])
    tests = []
    for i, r in enumerate(rows):
        r = {k.strip().lower() if isinstance(k, str) else k: v for k, v in r.items() if v not in (None, "")}
        r.setdefault("id", f"UNSEEN-{i + 1:03d}")
        tests.append(_complete(r, defaults, "imported"))
    return tests


def save_imported(set_name: str, tests: list[TestCase]) -> None:
    IMPORTED_DIR.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^a-zA-Z0-9_-]", "_", set_name)[:60] or "imported"
    (IMPORTED_DIR / f"{safe}.json").write_text(
        json.dumps([t.model_dump(mode="json") for t in tests], indent=2, ensure_ascii=False), encoding="utf-8"
    )
    load_all(force=True)


def select(categories: list[str], test_ids: list[str], sources: list[str]) -> list[TestCase]:
    tests = list(load_all().values())
    if test_ids:
        wanted = set(test_ids)
        return [t for t in tests if t.id in wanted]
    if categories:
        cats = {normalize_category(c) for c in categories}
        tests = [t for t in tests if t.category in cats]
    if sources:
        tests = [t for t in tests if t.source in sources]
    return tests


def get(test_id: str) -> Optional[TestCase]:
    return load_all().get(test_id)
