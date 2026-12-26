"""Portable Verification Trace Bundle (.raatrace.json) & Offline HTML Exporter.

Inspired by simbox .simtrace bundles: packages project metadata, artifact
SHA-256 hashes, EvidenceService records, and audit summaries into a
tamper-evident JSON bundle and XSS-safe standalone HTML report.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
from pathlib import Path
from typing import Any

from raa.errors import InvalidArgumentsError, InvalidArtifactError
from raa.utils.time import utc_now


def _canonical_digest(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _render_html_report(bundle_body: dict[str, Any], seal_sha256: str) -> str:
    proj = bundle_body.get("project", {})
    artifacts = bundle_body.get("artifacts", [])
    evidence = bundle_body.get("evidence", [])

    art_rows = (
        "\n".join(
            f"<tr><td>{html.escape(str(a.get('id', '')), quote=True)}</td>"
            f"<td>{html.escape(str(a.get('filename', '')), quote=True)}</td>"
            f"<td><code>{html.escape(str(a.get('sha256', '')), quote=True)}</code></td></tr>"
            for a in artifacts
        )
        or "<tr><td colspan='3'>No artifacts recorded</td></tr>"
    )

    ev_rows = (
        "\n".join(
            f"<tr><td>{html.escape(str(e.get('source_tool', '')), quote=True)}</td>"
            f"<td>{html.escape(str(e.get('kind', '')), quote=True)}</td>"
            f"<td>{html.escape(str(e.get('summary', '')), quote=True)}</td></tr>"
            for e in evidence
        )
        or "<tr><td colspan='3'>No evidence records</td></tr>"
    )

    return (
        "<!DOCTYPE html>\n<html lang='en'><head><meta charset='utf-8'>\n"
        f"<title>RAA Verification Trace — {html.escape(str(proj.get('name', 'Project')), quote=True)}</title>\n"
        "<style>body{font-family:system-ui,sans-serif;margin:24px;background:#0f172a;color:#e2e8f0}"
        "table{border-collapse:collapse;width:100%;margin-top:12px}"
        "th,td{border:1px solid #334155;padding:8px;text-align:left}"
        "th{background:#1e293b}code{color:#38bdf8}</style></head><body>\n"
        f"<h1>RAA Verification Trace Report</h1>\n"
        f"<p><strong>Project:</strong> {html.escape(str(proj.get('name', '')), quote=True)} "
        f"(<code>{html.escape(str(proj.get('id', '')), quote=True)}</code>)</p>\n"
        f"<p><strong>Generated:</strong> {html.escape(str(bundle_body.get('generated_at', '')), quote=True)}</p>\n"
        f"<p><strong>Integrity Seal (SHA-256):</strong> <code>{html.escape(seal_sha256, quote=True)}</code></p>\n"
        f"<h2>Artifacts ({len(artifacts)})</h2>\n"
        "<table><thead><tr><th>ID</th><th>Filename</th><th>SHA-256</th></tr></thead>"
        f"<tbody>{art_rows}</tbody></table>\n"
        f"<h2>Evidence &amp; Verification Trace ({len(evidence)})</h2>\n"
        "<table><thead><tr><th>Source Tool</th><th>Kind</th><th>Summary</th></tr></thead>"
        f"<tbody>{ev_rows}</tbody></table>\n"
        "</body></html>\n"
    )


def export_trace_bundle(
    *,
    project: dict[str, Any],
    artifacts: list[dict[str, Any]],
    evidence: list[dict[str, Any]],
    output_dir: Path,
    bundle_name: str = "verification.raatrace",
    include_html: bool = True,
) -> dict[str, Any]:
    """Write a tamper-evident .raatrace.json bundle and optional offline HTML report."""
    clean_name = re_safe_name(bundle_name)
    output_dir.mkdir(parents=True, exist_ok=True)

    body: dict[str, Any] = {
        "schema": "raa.trace.v1",
        "generated_at": utc_now().isoformat(),
        "project": {
            "id": str(project.get("id", "")),
            "name": str(project.get("name", "")),
            "scopes": list(project.get("scopes", [])),
        },
        "artifacts": [
            {
                "id": str(a.get("id", "")),
                "filename": str(a.get("filename", "")),
                "sha256": str(a.get("sha256", "")),
                "kind": str(a.get("kind", "")),
            }
            for a in artifacts
        ],
        "evidence": [
            {
                "id": str(e.get("id", "")),
                "kind": str(e.get("kind", "")),
                "source_tool": str(e.get("source_tool", "")),
                "summary": str(e.get("summary", "")),
                "authority": str(e.get("authority", "")),
                "confidence": str(e.get("confidence", "")),
            }
            for e in evidence
        ],
    }
    seal = _canonical_digest(body)
    envelope = {"seal_sha256": seal, "body": body}

    json_path = output_dir / f"{clean_name}.json"
    json_path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")

    html_path_str: str | None = None
    if include_html:
        html_path = output_dir / f"{clean_name}.html"
        html_path.write_text(_render_html_report(body, seal), encoding="utf-8")
        html_path_str = str(html_path)

    return {
        "bundle_path": str(json_path),
        "html_report_path": html_path_str,
        "seal_sha256": seal,
        "artifact_count": len(body["artifacts"]),
        "evidence_count": len(body["evidence"]),
    }


def re_safe_name(name: str) -> str:
    raw = name.strip()
    if not raw or "/" in raw or "\\" in raw or ".." in raw:
        raise InvalidArgumentsError(
            "bundle_name must be a single safe filename without path separators."
        )
    cleaned = "".join(ch for ch in raw if ch.isalnum() or ch in {"-", "_", "."}).strip(".")
    if not cleaned:
        raise InvalidArgumentsError("bundle_name must contain valid filename characters.")
    return cleaned


def verify_trace_bundle(bundle_path: Path) -> dict[str, Any]:
    """Verify the SHA-256 integrity seal of an exported .raatrace.json bundle."""
    if not bundle_path.is_file():
        raise InvalidArgumentsError(f"Trace bundle not found: {bundle_path}")
    try:
        raw = json.loads(bundle_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InvalidArtifactError(f"Invalid trace bundle JSON: {exc}") from exc

    if not isinstance(raw, dict) or "seal_sha256" not in raw or "body" not in raw:
        raise InvalidArtifactError("Trace bundle missing required 'seal_sha256' or 'body' fields.")
    if not isinstance(raw["body"], dict):
        raise InvalidArtifactError("Trace bundle 'body' must be a JSON object.")

    expected = str(raw["seal_sha256"])
    actual = _canonical_digest(raw["body"])
    valid = hmac.compare_digest(expected, actual)
    return {
        "bundle_path": str(bundle_path),
        "valid": valid,
        "expected_sha256": expected,
        "actual_sha256": actual,
        "tampered": not valid,
        "artifact_count": len(raw["body"].get("artifacts", [])),
        "evidence_count": len(raw["body"].get("evidence", [])),
    }
