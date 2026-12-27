"""Pure-Python Inter-Procedural Dalvik & Smali Taint Analysis Engine.

Inspired by Mariana Trench: performs bounded, cycle-safe source-to-sink taint
propagation over DEX/Smali method call graphs without requiring external
downloads or JVM tooling.
"""

from __future__ import annotations

import re
import zipfile
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError

_INVOKE_RE = re.compile(
    r"invoke-(?:virtual|direct|static|interface|super)(?:/range)?\s+\{[^}]*\},\s*"
    r"(L[^;]+;->[^\s(]+\([^)]*\)[^\s]*)"
)

DEFAULT_SOURCES: dict[str, tuple[str, str]] = {
    "getIntent(": ("IPC_INTENT", "Untrusted Intent received by component"),
    "getStringExtra(": ("IPC_EXTRA", "Untrusted String extra from Intent"),
    "getParcelableExtra(": ("IPC_PARCELABLE", "Untrusted Parcelable extra from Intent"),
    "getExtras(": ("IPC_EXTRAS", "Untrusted Bundle extras from Intent"),
    "getData(": ("DEEPLINK_URI", "Untrusted URI from Intent data"),
    "getDataString(": ("DEEPLINK_URI", "Untrusted URI string from Intent data"),
    "getPrimaryClip(": ("CLIPBOARD", "Sensitive or untrusted clipboard data"),
    "getLastKnownLocation(": ("LOCATION_PII", "Precise device location PII"),
    "getDeviceId(": ("DEVICE_ID_PII", "Persistent hardware identifier PII"),
    "getImei(": ("DEVICE_ID_PII", "Device IMEI PII"),
    "openFileInput(": ("LOCAL_FILE", "Local file input stream"),
    "readLine(": ("STREAM_INPUT", "Untrusted stream/line input"),
}

DEFAULT_SINKS: dict[str, tuple[str, str, str, float]] = {
    "loadUrl(": ("WEBVIEW_LOAD_URL", "CWE-79", "HIGH", 7.5),
    "evaluateJavascript(": ("WEBVIEW_EVAL_JS", "CWE-94", "CRITICAL", 8.8),
    "addJavascriptInterface(": ("WEBVIEW_JS_BRIDGE", "CWE-749", "HIGH", 8.1),
    "rawQuery(": ("SQL_INJECTION", "CWE-89", "HIGH", 8.2),
    "execSQL(": ("SQL_INJECTION", "CWE-89", "HIGH", 8.2),
    "Runtime;->exec(": ("COMMAND_INJECTION", "CWE-78", "CRITICAL", 9.3),
    "Runtime.getRuntime().exec(": ("COMMAND_INJECTION", "CWE-78", "CRITICAL", 9.3),
    "ProcessBuilder": ("COMMAND_INJECTION", "CWE-78", "CRITICAL", 9.0),
    "startActivity(": ("INTENT_REDIRECTION", "CWE-927", "HIGH", 7.8),
    "startService(": ("INTENT_REDIRECTION", "CWE-927", "HIGH", 7.8),
    "sendBroadcast(": ("BROADCAST_INJECTION", "CWE-927", "MEDIUM", 6.5),
    "FileOutputStream": ("PATH_TRAVERSAL_WRITE", "CWE-22", "HIGH", 7.4),
    "openConnection(": ("SSRF_NETWORK_SINK", "CWE-918", "HIGH", 7.5),
    "Log;->d(": ("SENSITIVE_LOGGING", "CWE-532", "MEDIUM", 5.3),
    "Log.d(": ("SENSITIVE_LOGGING", "CWE-532", "MEDIUM", 5.3),
    "Log;->e(": ("SENSITIVE_LOGGING", "CWE-532", "MEDIUM", 5.3),
    "Log.e(": ("SENSITIVE_LOGGING", "CWE-532", "MEDIUM", 5.3),
}

DEFAULT_SANITIZERS: tuple[str, ...] = (
    "IntentSanitizer",
    "getCanonicalPath(",
    "escapeHtml(",
    "SQLiteStatement",
    "bindString(",
    "getPackageName().equals",
    "setComponent(",
    "setClass(",
)

_MAX_APK_SMALI_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class MethodNode:
    """Normalized method node for call-graph taint traversal."""

    signature: str
    body: str
    callees: tuple[str, ...]


def _normalize_methods(methods: list[dict[str, Any]]) -> dict[str, MethodNode]:
    nodes: dict[str, MethodNode] = {}
    for idx, entry in enumerate(methods):
        class_name = str(entry.get("class_name") or f"LUnknown{idx};")
        method_name = str(entry.get("method_name") or f"method{idx}()")
        sig = str(entry.get("signature") or f"{class_name}->{method_name}")
        body = str(entry.get("body") or "")
        explicit_calls = [str(c) for c in (entry.get("calls") or []) if str(c).strip()]
        inferred_smali = _INVOKE_RE.findall(body)
        callees = tuple(dict.fromkeys([*explicit_calls, *inferred_smali]))
        nodes[sig] = MethodNode(signature=sig, body=body, callees=callees)
    return nodes


def _extract_smali_methods_from_dir(smali_dir: Path, max_files: int = 1500) -> list[dict[str, Any]]:
    methods: list[dict[str, Any]] = []
    if not smali_dir.is_dir():
        return methods
    count = 0
    for smali_file in smali_dir.rglob("*.smali"):
        if count >= max_files:
            break
        count += 1
        try:
            text = smali_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        class_name = smali_file.stem
        for line in text.splitlines():
            if line.startswith(".class "):
                class_name = line.split()[-1]
                break
        chunks = text.split("\n.method ")
        for chunk in chunks[1:]:
            first_line, _, rest = chunk.partition("\n")
            method_sig = first_line.strip().split()[-1] if first_line.strip() else "unknown()"
            methods.append(
                {
                    "class_name": class_name,
                    "method_name": method_sig,
                    "body": rest,
                }
            )
    return methods


def _extract_dex_strings_as_pseudo_methods(apk_path: Path) -> list[dict[str, Any]]:
    """Fallback lightweight DEX/APK string-table scan when Smali is not decoded."""
    methods: list[dict[str, Any]] = []
    if not apk_path.is_file():
        return methods
    total_read = 0
    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            if not (name.endswith(".dex") or name.endswith(".smali")):
                continue
            info = zf.getinfo(name)
            if (
                info.file_size > _MAX_APK_SMALI_BYTES
                or total_read + info.file_size > _MAX_APK_SMALI_BYTES
            ):
                continue
            raw = zf.read(name)
            total_read += len(raw)
            text = raw.decode("latin-1", errors="ignore")
            methods.append(
                {
                    "class_name": name,
                    "method_name": "dex_module",
                    "body": text,
                }
            )
    return methods


def _match_patterns(
    body: str,
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str, str, float]], list[str]]:
    sources = [(pat, desc) for pat, (_, desc) in DEFAULT_SOURCES.items() if pat in body]
    sinks = [
        (pat, cat, cwe, sev, cvss)
        for pat, (cat, cwe, sev, cvss) in DEFAULT_SINKS.items()
        if pat in body
    ]
    sanitizers = [san for san in DEFAULT_SANITIZERS if san in body]
    return sources, sinks, sanitizers


def analyze_dalvik_taint(
    *,
    methods: list[dict[str, Any]] | None = None,
    smali_dir: str | Path | None = None,
    apk_path: str | Path | None = None,
    exported_components: list[str] | None = None,
    max_depth: int = 5,
    max_paths: int = 100,
    include_sanitized: bool = False,
) -> dict[str, Any]:
    """Run bounded inter-procedural source-to-sink taint analysis on Dalvik methods."""
    if max_depth < 1 or max_depth > 15:
        raise InvalidArgumentsError("max_depth must be between 1 and 15.")
    if max_paths < 1 or max_paths > 500:
        raise InvalidArgumentsError("max_paths must be between 1 and 500.")

    collected: list[dict[str, Any]] = list(methods or [])
    if not collected and smali_dir is not None:
        collected = _extract_smali_methods_from_dir(Path(smali_dir))
    if not collected and apk_path is not None:
        collected = _extract_dex_strings_as_pseudo_methods(Path(apk_path))

    if not collected:
        return {
            "methods_analyzed": 0,
            "edges_count": 0,
            "finding_count": 0,
            "findings": [],
            "summary": "No Dalvik/Smali methods provided or extracted for taint analysis.",
        }

    nodes = _normalize_methods(collected)
    # Build reverse suffix index so partial method names can resolve to full signatures
    suffix_map: dict[str, list[str]] = {}
    for sig in nodes:
        short = sig.split("->", 1)[-1]
        suffix_map.setdefault(short, []).append(sig)

    method_markers: dict[
        str, tuple[list[tuple[str, str]], list[tuple[str, str, str, str, float]], list[str]]
    ] = {sig: _match_patterns(node.body) for sig, node in nodes.items()}

    findings: list[dict[str, Any]] = []
    seen_flows: set[tuple[str, str, str, str]] = set()
    edge_count = sum(len(n.callees) for n in nodes.values())

    for src_sig, (src_hits, _, src_sans) in method_markers.items():
        if not src_hits:
            continue
        queue: deque[tuple[str, list[str], list[str]]] = deque(
            [(src_sig, [src_sig], list(src_sans))]
        )
        visited_at_depth: dict[str, int] = {src_sig: 0}

        while queue and len(findings) < max_paths:
            curr_sig, path, path_sans = queue.popleft()
            _, sink_hits, curr_sans = method_markers[curr_sig]
            combined_sans = list(dict.fromkeys([*path_sans, *curr_sans]))

            for src_pat, src_desc in src_hits:
                for sink_pat, cat, cwe, sev, cvss in sink_hits:
                    if combined_sans and not include_sanitized:
                        continue
                    dedup_key = (src_sig, curr_sig, src_pat, sink_pat)
                    if dedup_key in seen_flows:
                        continue
                    seen_flows.add(dedup_key)
                    exported_set = {
                        c.strip().replace(".", "/").lstrip("L").rstrip(";")
                        for c in (exported_components or [])
                        if c.strip()
                    }
                    src_norm = src_sig.split("->", 1)[0].lstrip("L").rstrip(";")
                    is_exported = bool(
                        exported_set and any(exp in src_norm for exp in exported_set)
                    )
                    findings.append(
                        {
                            "rule_id": f"TAINT_{cat}",
                            "category": cat,
                            "cwe": cwe,
                            "severity": "LOW" if combined_sans else sev,
                            "cvss_score": 2.0 if combined_sans else cvss,
                            "confidence": "observed" if is_exported else "derived",
                            "exported_surface_reachable": is_exported,
                            "inter_procedural": len(path) > 1,
                            "hop_count": len(path) - 1,
                            "source_method": src_sig,
                            "source_pattern": src_pat,
                            "source_description": src_desc,
                            "sink_method": curr_sig,
                            "sink_pattern": sink_pat,
                            "call_chain": path,
                            "sanitizers_detected": combined_sans,
                            "sanitized": bool(combined_sans),
                        }
                    )
                    if len(findings) >= max_paths:
                        break
                if len(findings) >= max_paths:
                    break

            if len(path) >= max_depth:
                continue

            node = nodes[curr_sig]
            for callee in node.callees:
                targets = (
                    [callee] if callee in nodes else suffix_map.get(callee.split("->", 1)[-1], [])
                )
                for target in targets:
                    next_depth = len(path)
                    if target in path:
                        continue
                    if visited_at_depth.get(target, max_depth + 1) <= next_depth:
                        continue
                    visited_at_depth[target] = next_depth
                    queue.append((target, [*path, target], combined_sans))

    return {
        "methods_analyzed": len(nodes),
        "edges_count": edge_count,
        "finding_count": len(findings),
        "inter_procedural_count": sum(1 for f in findings if f["inter_procedural"]),
        "findings": findings,
    }
