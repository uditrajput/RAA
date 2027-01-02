"""Mobile GUI Agent & Hierarchy-Driven Crawler for Android/Flutter Apps.

Parses real Android ``uiautomator`` XML dumps (or caller-supplied ``screen_hierarchy``
node lists), resolves clickable/scrollable UI targets from actual element bounds,
and optionally executes ``adb shell input`` taps/swipes on an attached device.

When neither a live ADB device nor a ``screen_hierarchy`` snapshot is available,
the agent honestly reports ``status="no_device_or_hierarchy"`` with an empty
trajectory instead of returning fabricated/simulated steps.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import time
from typing import Any

import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException

COMMON_PERMISSION_BUTTONS = ["Allow", "While using the app", "Continue", "OK", "Grant"]
COMMON_ONBOARDING_BUTTONS = ["Skip", "Next", "Get Started", "Dismiss", "Done"]

_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")
_WORD_RE = re.compile(r"[a-z0-9_]+")
_ACTIVITY_RE = re.compile(r"mCurrentFocus=.*\s+([A-Za-z0-9_.$]+/[A-Za-z0-9_.$]+)")


def parse_bounds(bounds: str | dict[str, int] | None) -> dict[str, int] | None:
    """Parse Android UI bounds into center coordinates and box edges."""
    if isinstance(bounds, dict):
        if "x" in bounds and "y" in bounds:
            return {"x": int(bounds["x"]), "y": int(bounds["y"])}
        if all(k in bounds for k in ("left", "top", "right", "bottom")):
            left, top, right, bottom = (
                int(bounds["left"]),
                int(bounds["top"]),
                int(bounds["right"]),
                int(bounds["bottom"]),
            )
            return {
                "x": (left + right) // 2,
                "y": (top + bottom) // 2,
                "left": left,
                "top": top,
                "right": right,
                "bottom": bottom,
            }
        return None
    if not isinstance(bounds, str):
        return None
    m = _BOUNDS_RE.search(bounds)
    if not m:
        return None
    left, top, right, bottom = (int(v) for v in m.groups())
    if right <= left or bottom <= top:
        return None
    return {
        "x": (left + right) // 2,
        "y": (top + bottom) // 2,
        "left": left,
        "top": top,
        "right": right,
        "bottom": bottom,
    }


def parse_uiautomator_xml(xml_text: str) -> list[dict[str, Any]]:
    """Extract normalized UI node dicts from an Android ``uiautomator`` XML dump."""
    if not xml_text or "<hierarchy" not in xml_text:
        return []
    start = xml_text.find("<hierarchy")
    try:
        root = ET.fromstring(xml_text[start:])
    except (ET.ParseError, DefusedXmlException):
        return []
    nodes: list[dict[str, Any]] = []
    for elem in root.iter("node"):
        attrib = elem.attrib
        nodes.append(
            {
                "text": attrib.get("text", ""),
                "content_desc": attrib.get("content-desc", ""),
                "resource_id": attrib.get("resource-id", ""),
                "class": attrib.get("class", ""),
                "package": attrib.get("package", ""),
                "clickable": attrib.get("clickable", "false").lower() == "true",
                "enabled": attrib.get("enabled", "true").lower() == "true",
                "scrollable": attrib.get("scrollable", "false").lower() == "true",
                "bounds": attrib.get("bounds", ""),
            }
        )
    return nodes


def _run_adb(args: list[str], serial: str | None = None, timeout: float = 10.0) -> tuple[int, str]:
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, (proc.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return -1, ""


def _detect_adb_device(serial: str | None = None) -> str | None:
    rc, out = _run_adb(["devices"], timeout=5.0)
    if rc != 0:
        return None
    devices: list[str] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    if serial:
        return serial if serial in devices else None
    return devices[0] if devices else None


def _get_current_activity(serial: str) -> str | None:
    rc, out = _run_adb(["shell", "dumpsys", "window", "displays"], serial=serial, timeout=5.0)
    if rc != 0:
        return None
    m = _ACTIVITY_RE.search(out)
    return m.group(1) if m else None


def _dump_live_hierarchy(serial: str) -> list[dict[str, Any]]:
    rc, xml_out = _run_adb(
        ["exec-out", "uiautomator", "dump", "/dev/tty"],
        serial=serial,
        timeout=15.0,
    )
    if rc != 0 or "<hierarchy" not in xml_out:
        _run_adb(["shell", "uiautomator", "dump", "/sdcard/raa_window_dump.xml"], serial=serial)
        rc, xml_out = _run_adb(
            ["shell", "cat", "/sdcard/raa_window_dump.xml"],
            serial=serial,
            timeout=10.0,
        )
        if rc != 0:
            return []
    return parse_uiautomator_xml(xml_out)


def _node_label(node: dict[str, Any]) -> str:
    return (
        str(node.get("text") or "").strip()
        or str(node.get("content_desc") or "").strip()
        or str(node.get("resource_id") or "").strip()
        or str(node.get("class") or "node").strip()
    )


def _node_key(node: dict[str, Any], coords: dict[str, int]) -> str:
    return f"{_node_label(node)}@{coords.get('x')},{coords.get('y')}"


def _select_next_action(
    nodes: list[dict[str, Any]],
    *,
    goal_prompt: str,
    allow_permission_bypass: bool,
    visited: set[str],
) -> tuple[dict[str, Any] | None, str | None]:
    """Select the next grounded UI action from parsed hierarchy nodes.

    Returns ``(action_dict, dialog_category_or_none)``.
    """
    perm_lower = [b.lower() for b in COMMON_PERMISSION_BUTTONS]
    onboard_lower = [b.lower() for b in COMMON_ONBOARDING_BUTTONS]
    goal_tokens = {t for t in _WORD_RE.findall(goal_prompt.lower()) if len(t) > 2}

    candidates: list[tuple[int, str, dict[str, Any], dict[str, int], str | None]] = []

    for node in nodes:
        if not node.get("enabled", True):
            continue
        coords = parse_bounds(node.get("bounds")) or parse_bounds(node.get("coordinates"))
        if not coords:
            continue
        key = _node_key(node, coords)
        if key in visited:
            continue

        label = _node_label(node)
        label_l = label.lower()
        res_id_l = str(node.get("resource_id") or "").lower()
        combined = f"{label_l} {res_id_l}"
        clickable = bool(node.get("clickable", False))
        scrollable = bool(node.get("scrollable", False))

        if allow_permission_bypass and (
            clickable or "button" in str(node.get("class", "")).lower()
        ):
            if any(p == label_l or (len(p) >= 4 and p in label_l) for p in perm_lower):
                candidates.append((100, key, node, coords, "Runtime Permissions Dialog"))
                continue
            if any(o == label_l or (len(o) >= 4 and o in label_l) for o in onboard_lower):
                candidates.append((90, key, node, coords, "Onboarding Carousel Walkthrough"))
                continue

        if clickable:
            overlap = sum(1 for tok in goal_tokens if tok in combined)
            score = 50 + overlap * 10
            candidates.append((score, key, node, coords, None))
        elif scrollable and "left" in coords and "right" in coords:
            candidates.append((20, key, node, coords, None))

    if not candidates:
        return None, None

    candidates.sort(key=lambda item: item[0], reverse=True)
    score, key, node, coords, dialog_type = candidates[0]
    visited.add(key)

    label = _node_label(node)
    if node.get("clickable", False) or dialog_type is not None:
        return (
            {
                "perception": f"Matched element '{label}' (resource_id={node.get('resource_id') or 'none'})",
                "decision": f"Tap '{label}' at ({coords['x']}, {coords['y']})",
                "action_type": "tap",
                "target_label": label,
                "coordinates": {"x": coords["x"], "y": coords["y"]},
                "confidence": round(min(0.99, 0.55 + (score / 250.0)), 2),
                "adb_command": f"input tap {coords['x']} {coords['y']}",
            },
            dialog_type,
        )

    from_y = int(coords["bottom"] * 0.78)
    to_y = int(coords["top"] + (coords["bottom"] - coords["top"]) * 0.25)
    return (
        {
            "perception": f"Scrollable container '{label}' detected",
            "decision": f"Swipe up inside '{label}' from y={from_y} to y={to_y}",
            "action_type": "scroll_up",
            "target_label": label,
            "coordinates": {"x": coords["x"], "from_y": from_y, "to_y": to_y},
            "confidence": 0.75,
            "adb_command": f"input swipe {coords['x']} {from_y} {coords['x']} {to_y} 300",
        },
        None,
    )


def crawl_gui_agent(
    target_package: str,
    max_steps: int = 5,
    goal_prompt: str = "Explore main user interface and trigger deep activities",
    allow_permission_bypass: bool = True,
    screen_hierarchy: list[dict[str, Any]] | None = None,
    serial: str | None = None,
    execute_actions: bool = False,
) -> dict[str, Any]:
    """Execute hierarchy-grounded GUI crawling via caller snapshot or live ADB.

    Never fabricates simulated steps when neither ``screen_hierarchy`` nor a
    connected ADB device is available.
    """
    timestamp = int(time.time())
    digest = hashlib.sha256(f"{target_package}:{timestamp}".encode()).hexdigest()[:8]
    crawl_id = f"gui-crawl-{digest}"

    live_serial: str | None = None
    source_mode = "screen_hierarchy"
    if screen_hierarchy is None:
        live_serial = _detect_adb_device(serial)
        if not live_serial:
            return {
                "crawl_id": crawl_id,
                "target_package": target_package,
                "goal_prompt": goal_prompt,
                "steps_completed": 0,
                "max_steps": max_steps,
                "bypassed_dialogs": [],
                "final_screen": None,
                "trajectory": [],
                "source": "none",
                "executed_on_device": False,
                "status": "no_device_or_hierarchy",
                "note": (
                    "No screen_hierarchy snapshot was supplied and no authorized ADB device "
                    "is attached; refusing to return fabricated trajectory steps."
                ),
                "created_at": timestamp,
            }
        source_mode = "adb_uiautomator"

    trajectory: list[dict[str, Any]] = []
    bypassed_dialogs: list[str] = []
    visited: set[str] = set()
    current_screen: str | None = (
        _get_current_activity(live_serial) if live_serial else target_package
    )

    for step in range(1, max_steps + 1):
        nodes = (
            screen_hierarchy
            if screen_hierarchy is not None
            else _dump_live_hierarchy(live_serial or "")
        )
        if not nodes:
            break

        action, dialog_type = _select_next_action(
            nodes,
            goal_prompt=goal_prompt,
            allow_permission_bypass=allow_permission_bypass,
            visited=visited,
        )
        if action is None:
            break

        executed = False
        if execute_actions and live_serial:
            if action["action_type"] == "tap":
                rc, _ = _run_adb(
                    [
                        "shell",
                        "input",
                        "tap",
                        str(action["coordinates"]["x"]),
                        str(action["coordinates"]["y"]),
                    ],
                    serial=live_serial,
                )
                executed = rc == 0
            elif action["action_type"] == "scroll_up":
                rc, _ = _run_adb(
                    [
                        "shell",
                        "input",
                        "swipe",
                        str(action["coordinates"]["x"]),
                        str(action["coordinates"]["from_y"]),
                        str(action["coordinates"]["x"]),
                        str(action["coordinates"]["to_y"]),
                        "300",
                    ],
                    serial=live_serial,
                )
                executed = rc == 0
            new_activity = _get_current_activity(live_serial)
            if new_activity:
                current_screen = new_activity

        if dialog_type and dialog_type not in bypassed_dialogs:
            bypassed_dialogs.append(dialog_type)

        trajectory.append(
            {
                "step": step,
                "screen": current_screen,
                "executed": executed,
                **action,
            }
        )

    return {
        "crawl_id": crawl_id,
        "target_package": target_package,
        "goal_prompt": goal_prompt,
        "steps_completed": len(trajectory),
        "max_steps": max_steps,
        "bypassed_dialogs": bypassed_dialogs,
        "final_screen": current_screen,
        "trajectory": trajectory,
        "source": source_mode,
        "executed_on_device": bool(execute_actions and live_serial and trajectory),
        "status": "completed" if trajectory else "no_actionable_elements",
        "created_at": timestamp,
    }
