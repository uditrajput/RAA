"""Compact @eN UI Element Handle Snapshots & Coordinate Resolver.

Inspired by simbox native snapshot --text: prunes noisy UI hierarchies
(Android UIAutomator XML or iOS/SwiftUI JSON trees) into deterministic @e1..@eN
element handles with center tap coordinates for token-efficient agent control.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from raa.errors import InvalidArgumentsError, InvalidArtifactError

_BOUNDS_RE = re.compile(r"\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]")


def _parse_bounds(raw: str | dict[str, Any] | None) -> tuple[int, int, int, int] | None:
    if isinstance(raw, str):
        m = _BOUNDS_RE.search(raw)
        if m:
            x1, y1, x2, y2 = (int(m.group(i)) for i in range(1, 5))
            return x1, y1, x2, y2
    elif isinstance(raw, dict):
        try:
            x = int(raw.get("x", 0))
            y = int(raw.get("y", 0))
            w = int(raw.get("width", 0))
            h = int(raw.get("height", 0))
            if w > 0 or h > 0:
                return x, y, x + w, y + h
        except (TypeError, ValueError):
            return None
    return None


def _is_meaningful(
    *,
    clickable: bool,
    editable: bool,
    label: str,
    res_id: str,
    bounds: tuple[int, int, int, int] | None,
) -> bool:
    if bounds is not None and (bounds[2] <= bounds[0] or bounds[3] <= bounds[1]):
        return False
    return clickable or editable or bool(label.strip()) or bool(res_id.strip())


def _collect_xml_nodes(xml_text: str) -> list[dict[str, Any]]:
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        raise InvalidArtifactError("XML DOCTYPE/ENTITY declarations are not permitted.")
    try:
        root = ET.fromstring(xml_text)  # noqa: S314
    except ET.ParseError as exc:
        raise InvalidArtifactError(f"Invalid UI hierarchy XML: {exc}") from exc

    nodes: list[dict[str, Any]] = []
    for el in root.iter():
        if el.tag == "hierarchy":
            continue
        cls_name = el.attrib.get("class") or el.tag
        short_cls = cls_name.rsplit(".", 1)[-1]
        label = (
            el.attrib.get("text") or el.attrib.get("content-desc") or el.attrib.get("label") or ""
        ).strip()
        res_id = (el.attrib.get("resource-id") or el.attrib.get("id") or "").strip()
        clickable = el.attrib.get("clickable", "false").lower() == "true"
        editable = "EditText" in cls_name or el.attrib.get("editable", "false").lower() == "true"
        bounds = _parse_bounds(el.attrib.get("bounds"))
        if _is_meaningful(
            clickable=clickable,
            editable=editable,
            label=label,
            res_id=res_id,
            bounds=bounds,
        ):
            nodes.append(
                {
                    "kind": short_cls,
                    "label": label,
                    "resource_id": res_id,
                    "clickable": clickable,
                    "editable": editable,
                    "bounds": bounds,
                }
            )
    return nodes


def _collect_json_nodes(tree: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []

    def _walk(item: Any) -> None:
        if isinstance(item, list):
            for child in item:
                _walk(child)
            return
        if not isinstance(item, dict):
            return
        kind = str(item.get("type") or item.get("role") or item.get("class") or "Element").rsplit(
            ".", 1
        )[-1]
        label = str(
            item.get("label") or item.get("title") or item.get("text") or item.get("value") or ""
        ).strip()
        res_id = str(
            item.get("identifier") or item.get("resource_id") or item.get("id") or ""
        ).strip()
        clickable = bool(
            item.get("clickable")
            or (item.get("enabled") and kind in {"Button", "Link", "Cell", "Switch"})
        )
        editable = bool(
            item.get("editable") or kind in {"TextField", "SecureTextField", "EditText"}
        )
        bounds = _parse_bounds(item.get("frame") or item.get("bounds"))
        if _is_meaningful(
            clickable=clickable,
            editable=editable,
            label=label,
            res_id=res_id,
            bounds=bounds,
        ):
            nodes.append(
                {
                    "kind": kind,
                    "label": label,
                    "resource_id": res_id,
                    "clickable": clickable,
                    "editable": editable,
                    "bounds": bounds,
                }
            )
        for child in item.get("children") or []:
            _walk(child)

    _walk(tree)
    return nodes


def build_compact_ui_snapshot(
    *,
    hierarchy_xml: str | None = None,
    ui_tree_json: dict[str, Any] | list[dict[str, Any]] | None = None,
    max_elements: int = 100,
) -> dict[str, Any]:
    """Build a compact @e1..@eN text snapshot and handle map from Android XML or iOS JSON."""
    if max_elements < 1 or max_elements > 500:
        raise InvalidArgumentsError("max_elements must be between 1 and 500.")
    if not hierarchy_xml and ui_tree_json is None:
        raise InvalidArgumentsError("Provide either hierarchy_xml or ui_tree_json.")

    raw_nodes = (
        _collect_xml_nodes(hierarchy_xml)
        if hierarchy_xml
        else _collect_json_nodes(ui_tree_json or {})
    )

    handles: dict[str, dict[str, Any]] = {}
    lines: list[str] = []
    for idx, node in enumerate(raw_nodes[:max_elements], start=1):
        handle = f"@e{idx}"
        bounds = node["bounds"]
        center: list[int] | None = None
        coord_str = ""
        if bounds is not None:
            cx = (bounds[0] + bounds[2]) // 2
            cy = (bounds[1] + bounds[3]) // 2
            center = [cx, cy]
            coord_str = f" @({cx},{cy})"

        flags: list[str] = []
        if node["clickable"]:
            flags.append("tap")
        if node["editable"]:
            flags.append("input")
        flag_str = f" [{'/'.join(flags)}]" if flags else ""
        label_str = f' "{node["label"][:60]}"' if node["label"] else ""
        id_str = f" #{node['resource_id']}" if node["resource_id"] else ""
        lines.append(f"{handle} [{node['kind']}]{label_str}{id_str}{flag_str}{coord_str}")

        handles[handle] = {
            "handle": handle,
            "kind": node["kind"],
            "label": node["label"],
            "resource_id": node["resource_id"],
            "clickable": node["clickable"],
            "editable": node["editable"],
            "bounds": list(bounds) if bounds is not None else None,
            "center": center,
        }

    return {
        "element_count": len(handles),
        "snapshot_text": "\n".join(lines),
        "handles": handles,
    }


def resolve_element_handle(
    *,
    handle: str,
    handles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Resolve an @eN handle from a compact UI snapshot to its exact element & tap center."""
    clean = handle.strip()
    if not clean.startswith("@"):
        clean = f"@{clean}"
    target = handles.get(clean)
    if target is None:
        raise InvalidArgumentsError(f"Unknown UI element handle: {handle}")
    return target
