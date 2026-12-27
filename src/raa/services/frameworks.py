"""Framework and packer detection from container markers.

This is deliberately a filename-level detector. It proves what a package
contains without claiming that code was decompiled. Engine-backed detectors
replace or corroborate these findings in later phases.
"""

from __future__ import annotations

import contextlib
import zipfile
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING, Any

from raa.domain.models import Confidence, FrameworkFinding, PackerFinding

if TYPE_CHECKING:
    from raa.domain.manifest import ManifestInfo


@dataclass(frozen=True, slots=True)
class FrameworkRule:
    id: str
    name: str
    category: str
    any_patterns: tuple[str, ...] = ()
    all_patterns: tuple[str, ...] = ()
    notes: str | None = None


FRAMEWORK_RULES: tuple[FrameworkRule, ...] = (
    FrameworkRule(
        id="flutter",
        name="Flutter",
        category="cross_platform",
        any_patterns=("lib/*/libflutter.so", "assets/flutter_assets/*"),
    ),
    FrameworkRule(
        id="react_native",
        name="React Native",
        category="cross_platform",
        any_patterns=(
            "assets/index.android.bundle",
            "lib/*/libhermes.so",
            "lib/*/libhermes-executor*.so",
            "lib/*/libreactnativejni.so",
        ),
        notes="Hermes bytecode may be present; bundle inspection is a later phase.",
    ),
    FrameworkRule(
        id="unity",
        name="Unity",
        category="game_engine",
        any_patterns=(
            "lib/*/libunity.so",
            "assets/bin/Data/*",
            "lib/*/libil2cpp.so",
        ),
        notes="IL2CPP metadata recovery requires a dedicated adapter.",
    ),
    FrameworkRule(
        id="unreal",
        name="Unreal Engine",
        category="game_engine",
        any_patterns=("lib/*/libUE4.so", "lib/*/libUnreal.so"),
    ),
    FrameworkRule(
        id="godot",
        name="Godot",
        category="game_engine",
        any_patterns=("lib/*/libgodot*.so", "assets/*.pck", "assets/*.pck.remap"),
    ),
    FrameworkRule(
        id="xamarin",
        name="Xamarin / .NET MAUI",
        category="cross_platform",
        any_patterns=(
            "lib/*/libmonodroid.so",
            "lib/*/libxa-internal-api.so",
            "assemblies/*",
        ),
    ),
    FrameworkRule(
        id="cordova",
        name="Cordova / Ionic",
        category="hybrid",
        any_patterns=(
            "assets/www/cordova.js",
            "assets/www/cordova_plugins.js",
            "lib/*/libcordova.so",
        ),
    ),
    FrameworkRule(
        id="capacitor",
        name="Capacitor",
        category="hybrid",
        any_patterns=(
            "assets/public/capacitor.config.json",
            "assets/capacitor.config.json",
            "lib/*/libcapacitor*.so",
        ),
    ),
    FrameworkRule(
        id="native_android",
        name="Native Android",
        category="native",
        all_patterns=("androidmanifest.xml", "classes*.dex"),
        notes="Manifest and DEX presence only; source analysis is a later phase.",
    ),
)


@dataclass(frozen=True, slots=True)
class PackerRule:
    id: str
    name: str
    patterns: tuple[str, ...]
    notes: str = "Filename heuristic only; confirm with APKiD or a dynamic dump."


PACKER_RULES: tuple[PackerRule, ...] = (
    PackerRule("jiagu", "360 Jiagu", ("libjiagu", "libjiagu_art", "libjiagu_a64")),
    PackerRule("bangcle", "Bangcle", ("libsecexe", "libsecmain", "libdexhelper")),
    PackerRule("tencent", "Tencent Shell", ("libshella", "libshellx", "libtup")),
    PackerRule("baidu", "Baidu Protect", ("libbaiduprotect",)),
    PackerRule("ali", "Alibaba Protect", ("libmobisec", "libzuma")),
    PackerRule("netease", "NetEase Protect", ("libnesec",)),
    PackerRule("kiwisec", "KiwiSec", ("libkwscmm", "libkwscr", "libkwsgmain")),
    PackerRule("generic", "Generic protector", ("libprotect", "libshell", "libexec.so")),
)


_DEX_FRAMEWORK_MARKERS: dict[str, tuple[str, ...]] = {
    "flutter": ("io.flutter", "FlutterActivity", "FlutterApplication"),
    "react_native": ("com.facebook.react", "ReactActivity", "ReactApplication"),
    "unity": ("com.unity3d.player", "UnityPlayerActivity", "UnityPlayer"),
    "unreal": ("com.epicgames.ue4",),
    "godot": ("org.godotengine.godot",),
    "xamarin": ("mono.android", "mono.MonoRuntimeProvider"),
    "cordova": ("org.apache.cordova",),
    "capacitor": ("com.getcapacitor",),
}

_STACK_DEX_RULES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("jetpack_compose", "Jetpack Compose", "ui_toolkit", ("androidx.compose.",)),
    ("kotlin", "Kotlin", "language", ("kotlin.Metadata", "kotlin.jvm.internal.")),
    ("vosk", "Vosk Speech Recognition", "ml_audio", ("org.vosk.",)),
    ("supabase", "Supabase SDK / Client", "backend_sdk", ("io.github.jan.supabase", "supabase.co")),
    ("okhttp", "OkHttp", "networking", ("okhttp3.",)),
    ("retrofit", "Retrofit", "networking", ("retrofit2.",)),
    ("ktor", "Ktor Client", "networking", ("io.ktor.",)),
    ("room", "AndroidX Room", "storage", ("androidx.room.",)),
    ("hilt", "Dagger Hilt", "di", ("dagger.hilt.",)),
)


def _read_version_markers(archive_path: Path | None, names: list[str]) -> dict[str, str]:
    """Extract version strings from ``META-INF/*.version`` and build metadata files."""
    if archive_path is None or not archive_path.is_file():
        return {}
    versions: dict[str, str] = {}
    with contextlib.suppress(zipfile.BadZipFile, OSError), zipfile.ZipFile(archive_path, "r") as zf:
        for name in names:
            low = name.lower().replace("\\", "/")
            if low.startswith("meta-inf/") and low.endswith(".version"):
                with contextlib.suppress(OSError, KeyError):
                    val = zf.read(name).decode("utf-8", errors="ignore").strip()
                    if val and len(val) <= 64:
                        versions[Path(name).stem] = val
            elif low == "kotlin-tooling-metadata.json":
                with contextlib.suppress(OSError, KeyError, ValueError):
                    import json

                    meta = json.loads(zf.read(name).decode("utf-8", errors="ignore"))
                    kv = meta.get("buildSystemVersion") or meta.get("kotlinVersion")
                    if isinstance(kv, str) and kv:
                        versions["kotlin"] = kv
            elif low.endswith("app-metadata.properties"):
                with contextlib.suppress(OSError, KeyError):
                    for line in zf.read(name).decode("utf-8", errors="ignore").splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            if k.strip() and v.strip():
                                versions[k.strip()] = v.strip()
    return versions


def _summarize_asset_groups(names: list[str]) -> list[tuple[str, int, str]]:
    """Group ``assets/<dir>/...`` entries with count and dominant extension."""
    groups: dict[str, dict[str, int]] = {}
    for name in names:
        norm = name.replace("\\", "/")
        if not norm.startswith("assets/"):
            continue
        parts = norm.split("/")
        if len(parts) < 3:
            continue
        group_dir = f"assets/{parts[1]}/"
        ext = Path(parts[-1]).suffix.lower() or "(no ext)"
        bucket = groups.setdefault(group_dir, {})
        bucket[ext] = bucket.get(ext, 0) + 1
    summary: list[tuple[str, int, str]] = []
    for gdir, exts in sorted(groups.items()):
        total = sum(exts.values())
        top_ext = max(exts.items(), key=lambda kv: kv[1])[0]
        if total >= 3:
            summary.append((gdir, total, top_ext))
    return summary[:10]


def _inventory_native_libs(names: list[str]) -> list[str]:
    """Return sorted unique native ``.so`` library basenames present in ``lib/``."""
    libs: set[str] = set()
    for name in names:
        norm = name.replace("\\", "/")
        if norm.startswith("lib/") and norm.lower().endswith(".so"):
            libs.add(Path(norm).name)
    return sorted(libs)


def detect_frameworks(
    names: list[str],
    manifest: ManifestInfo | None = None,
    dex_index: Any | None = None,
    archive_path: Path | None = None,
) -> list[FrameworkFinding]:
    lowered = [name.lower().replace("\\", "/") for name in names]
    findings: list[FrameworkFinding] = []
    seen_ids: set[str] = set()

    # Gather dex class names and strings if available
    dex_classes: set[str] = set()
    if dex_index is not None:
        dex_classes = {klass.name for klass in dex_index.classes}

    for rule in FRAMEWORK_RULES:
        matched_any = [
            pattern
            for pattern in rule.any_patterns
            if any(fnmatchcase(name, pattern) for name in lowered)
        ]
        matched_all = [
            pattern
            for pattern in rule.all_patterns
            if any(fnmatchcase(name, pattern) for name in lowered)
        ]
        matched = matched_any or matched_all

        # Check DEX markers
        dex_markers: list[str] = []
        if rule.id in _DEX_FRAMEWORK_MARKERS and dex_classes:
            for marker in _DEX_FRAMEWORK_MARKERS[rule.id]:
                if any(marker in cls for cls in dex_classes):
                    dex_markers.append(f"dex:{marker}")

        if not matched and not dex_markers:
            continue
        if rule.any_patterns and not matched_any and not dex_markers:
            continue
        if rule.all_patterns and len(matched_all) != len(rule.all_patterns) and not dex_markers:
            continue

        all_markers = matched + dex_markers
        confidence = (
            Confidence.DERIVED
            if (matched and dex_markers)
            else (Confidence.OBSERVED if matched else Confidence.INFERRED)
        )

        seen_ids.add(rule.id)
        findings.append(
            FrameworkFinding(
                id=rule.id,
                name=rule.name,
                category=rule.category,
                confidence=confidence,
                markers=all_markers[:10],
                notes=rule.notes,
            )
        )

    # Rich stack & version enrichment (Kotlin, Compose, Vosk, Retrofit, Supabase, etc.)
    versions = _read_version_markers(archive_path, names)
    for stack_id, stack_name, category, dex_markers_cfg in _STACK_DEX_RULES:
        if stack_id in seen_ids:
            continue
        hits: list[str] = []
        for marker in dex_markers_cfg:
            if any(marker in cls for cls in dex_classes):
                hits.append(f"dex:{marker}")
        for ver_key, ver_val in versions.items():
            low_vk = ver_key.lower()
            if (
                (stack_id == "jetpack_compose" and "androidx.compose" in low_vk)
                or (stack_id == "kotlin" and "kotlin" in low_vk)
                or (stack_id == "room" and "androidx.room" in low_vk)
            ):
                hits.append(f"version:{ver_key}={ver_val}")
        if stack_id == "vosk" and any("libvosk.so" in n for n in lowered):
            hits.append("lib:libvosk.so")
        if hits:
            seen_ids.add(stack_id)
            detected_ver = None
            if stack_id == "kotlin":
                for vk, vv in versions.items():
                    if "kotlin" in vk.lower():
                        detected_ver = vv
                        break
            findings.append(
                FrameworkFinding(
                    id=stack_id,
                    name=f"{stack_name} {detected_ver}" if detected_ver else stack_name,
                    category=category,
                    confidence=Confidence.OBSERVED,
                    markers=hits[:8],
                    notes=f"Detected from package metadata/bytecode markers ({stack_id}).",
                )
            )

    # Surface native .so library inventory as a concrete finding
    native_libs = _inventory_native_libs(names)
    if native_libs:
        findings.append(
            FrameworkFinding(
                id="native_libraries",
                name=f"Native Libraries ({len(native_libs)})",
                category="native_binary",
                confidence=Confidence.OBSERVED,
                markers=native_libs[:20],
                notes="Unique shared libraries packaged under lib/.",
            )
        )

    # Surface grouped asset blob directories (e.g. assets/wm/ with 137 .bin files)
    asset_groups = _summarize_asset_groups(names)
    if asset_groups:
        findings.append(
            FrameworkFinding(
                id="asset_bundles",
                name=f"Packaged Asset Groups ({len(asset_groups)})",
                category="assets",
                confidence=Confidence.OBSERVED,
                markers=[f"{gdir} ({cnt} {ext})" for gdir, cnt, ext in asset_groups],
                notes="Grouped asset subdirectories with file counts and dominant extension.",
            )
        )

    return findings


def detect_packers(names: list[str]) -> list[PackerFinding]:
    lowered = [name.lower().replace("\\", "/") for name in names]
    findings: list[PackerFinding] = []
    for rule in PACKER_RULES:
        markers = [pattern for pattern in rule.patterns if any(pattern in name for name in lowered)]
        if not markers:
            continue
        findings.append(
            PackerFinding(
                id=rule.id,
                name=rule.name,
                confidence=Confidence.INFERRED,
                markers=markers,
                notes=rule.notes,
            )
        )
    return findings
