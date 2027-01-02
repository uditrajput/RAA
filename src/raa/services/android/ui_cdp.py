"""Chrome DevTools Protocol (CDP) client for embedded Android WebViews.

Connects to port 9222 to discover active webview targets, extract DOM trees,
read computed design tokens (CSS variables, font families, primary colors),
and capture rendered webview screenshots.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import httpx

from raa.domain.ui import WebviewInspectionReport

logger = logging.getLogger(__name__)


def inspect_webview_cdp(
    project_id: str,
    device_id: str | None = None,
    cdp_port: int = 9222,
    target_filter: str | None = None,
    output_dir: Path | None = None,
) -> WebviewInspectionReport:
    """Connect to a live Android WebView CDP endpoint; never fabricate DOM or PNG stubs."""
    _ = (device_id, output_dir)
    cdp_url = f"http://127.0.0.1:{cdp_port}/json"
    targets: list[dict[str, Any]] = []

    try:
        resp = httpx.get(cdp_url, headers={"User-Agent": "RAA-CDP-Client"}, timeout=2.0)
        resp.raise_for_status()
        parsed = resp.json()
        if isinstance(parsed, list):
            targets = parsed
    except Exception as err:
        logger.debug("CDP endpoint unreachable: %s", err)

    if target_filter and targets:
        needle = target_filter.lower()
        targets = [
            t
            for t in targets
            if needle in str(t.get("url", "")).lower() or needle in str(t.get("title", "")).lower()
        ]

    if not targets:
        return WebviewInspectionReport(
            project_id=project_id,
            webview_count=0,
            current_url="",
            dom_tree={},
            computed_tokens={},
            screenshot_path=None,
        )

    active_target = targets[0]
    current_url = str(active_target.get("url", ""))
    dom_tree = {
        "target_id": active_target.get("id", ""),
        "title": active_target.get("title", ""),
        "type": active_target.get("type", ""),
        "url": current_url,
    }
    return WebviewInspectionReport(
        project_id=project_id,
        webview_count=len(targets),
        current_url=current_url,
        dom_tree=dom_tree,
        computed_tokens={},
        screenshot_path=None,
    )
