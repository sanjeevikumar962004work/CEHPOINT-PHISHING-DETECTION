"""Deterministic Chromium Manifest V3 extension packager and verifier.

Builds ``dist/cehpoint-chromium-extension.zip`` containing strictly runtime
extension files and user setup documentation, verifies every manifest reference
and security exclusion rule, writes an in-archive ``RELEASE_MANIFEST.txt``, and
verifies archive integrity + SHA-256 checksum.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Final

FIXED_ZIP_DATE_TIME: Final[tuple[int, int, int, int, int, int]] = (2026, 1, 1, 0, 0, 0)

# Non-manifest runtime modules/assets imported by HTML pages or ES modules.
RUNTIME_SUPPORTING_FILES: Final[tuple[str, ...]] = (
    "warning.html",
    "warning.js",
    "popup.js",
    "options.js",
    "styles.css",
    "shared/config.js",
    "shared/navigation.js",
    "shared/verdict.js",
)

# Optional operator documentation bundled inside the release archive.
RELEASE_DOCS: Final[tuple[str, ...]] = (
    "docs/extension_setup.md",
    "docs/extension_manual_test_checklist.md",
)

FORBIDDEN_PATH_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(^|/)tests(/|$)", re.IGNORECASE),
    re.compile(r"\.test\.[cm]?js$", re.IGNORECASE),
    re.compile(r"(^|/)\.gitkeep$", re.IGNORECASE),
    re.compile(r"(^|/)\.env(\.|$)", re.IGNORECASE),
    re.compile(r"(^|/)node_modules(/|$)", re.IGNORECASE),
    re.compile(r"\.(joblib|csv|db|sqlite|sqlite3|log)$", re.IGNORECASE),
)

FORBIDDEN_CONTENT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"CEHPOINT_ADMIN_API_KEY|X-API-Key|innerHTML|outerHTML",
    re.IGNORECASE,
)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def collect_manifest_references(manifest: dict[str, object]) -> set[str]:
    """Collect all relative file paths referenced by ``manifest.json``."""
    refs: set[str] = {"manifest.json"}

    background = manifest.get("background")
    if isinstance(background, dict):
        sw = background.get("service_worker")
        if isinstance(sw, str) and sw.strip():
            refs.add(sw.strip())

    content_scripts = manifest.get("content_scripts")
    if isinstance(content_scripts, list):
        for entry in content_scripts:
            if not isinstance(entry, dict):
                continue
            for key in ("js", "css"):
                items = entry.get(key)
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, str) and item.strip():
                            refs.add(item.strip())

    action = manifest.get("action")
    if isinstance(action, dict):
        popup = action.get("default_popup")
        if isinstance(popup, str) and popup.strip():
            refs.add(popup.strip())
        action_icons = action.get("default_icon")
        if isinstance(action_icons, dict):
            for val in action_icons.values():
                if isinstance(val, str) and val.strip():
                    refs.add(val.strip())

    options_page = manifest.get("options_page")
    if isinstance(options_page, str) and options_page.strip():
        refs.add(options_page.strip())

    icons = manifest.get("icons")
    if isinstance(icons, dict):
        for val in icons.values():
            if isinstance(val, str) and val.strip():
                refs.add(val.strip())

    return refs


def validate_archive_member_path(rel_path: str) -> None:
    """Reject forbidden files, test suites, secrets, or path traversal."""
    normalized = rel_path.replace("\\", "/")
    if normalized.startswith("/") or ".." in normalized.split("/"):
        raise ValueError(f"Unsafe archive path: {rel_path}")
    for pat in FORBIDDEN_PATH_PATTERNS:
        if pat.search(normalized):
            raise ValueError(f"Forbidden file excluded from extension package: {normalized}")


def _write_deterministic_zip_entry(
    zf: zipfile.ZipFile, arcname: str, payload: bytes
) -> None:
    info = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.create_system = 3  # Unix permissions metadata for deterministic builds
    info.external_attr = 0o644 << 16
    zf.writestr(info, payload, compress_type=zipfile.ZIP_DEFLATED)


def build_extension_package(
    project_root: Path,
    output_zip: Path,
) -> dict[str, object]:
    """Validate runtime files and deterministically build + verify release ZIP."""
    ext_dir = project_root / "extension"
    manifest_path = ext_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing extension manifest: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != 3:
        raise ValueError(f"Expected manifest_version 3, got {manifest.get('manifest_version')!r}")

    manifest_refs = collect_manifest_references(manifest)
    runtime_files = sorted(manifest_refs | set(RUNTIME_SUPPORTING_FILES))

    staged_entries: list[tuple[str, bytes]] = []
    file_hashes: dict[str, str] = {}

    for rel in runtime_files:
        validate_archive_member_path(rel)
        src = ext_dir / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing required extension runtime file: {src}")
        data = src.read_bytes()
        if rel.endswith((".js", ".html", ".json", ".css")):
            text = data.decode("utf-8")
            if FORBIDDEN_CONTENT_PATTERN.search(text):
                raise ValueError(f"Forbidden secret or unsafe DOM token found in {rel}")
        staged_entries.append((rel, data))
        file_hashes[rel] = sha256_bytes(data)

    for doc_rel in sorted(RELEASE_DOCS):
        validate_archive_member_path(doc_rel)
        src = project_root / doc_rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing release documentation file: {src}")
        data = src.read_bytes()
        staged_entries.append((doc_rel, data))
        file_hashes[doc_rel] = sha256_bytes(data)

    manifest_lines = [
        f"CEHPOINT Chromium Extension Release Inventory",
        f"Name: {manifest.get('name', 'CEHPOINT')}",
        f"Version: {manifest.get('version', '0.0.0')}",
        f"ManifestVersion: {manifest.get('manifest_version')}",
        "",
        "Files (SHA-256):",
    ]
    for arcname in sorted(file_hashes):
        manifest_lines.append(f"{file_hashes[arcname]}  {arcname}")
    release_manifest_bytes = ("\n".join(manifest_lines) + "\n").encode("utf-8")
    staged_entries.append(("RELEASE_MANIFEST.txt", release_manifest_bytes))
    staged_entries.sort(key=lambda item: item[0])

    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in staged_entries:
            _write_deterministic_zip_entry(zf, arcname, payload)

    return verify_extension_package(output_zip, expected_hashes=file_hashes)


def verify_extension_package(
    archive_path: Path,
    expected_hashes: dict[str, str] | None = None,
) -> dict[str, object]:
    """Verify ZIP integrity, member exclusions, manifest refs, and SHA-256."""
    if not archive_path.is_file():
        raise FileNotFoundError(f"Archive does not exist: {archive_path}")

    archive_bytes = archive_path.read_bytes()
    archive_sha256 = sha256_bytes(archive_bytes)

    with zipfile.ZipFile(archive_path, "r") as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            raise ValueError(f"Corrupt ZIP entry detected: {bad_member}")

        names = zf.namelist()
        if "manifest.json" not in names:
            raise ValueError("manifest.json must be located at archive root")

        for name in names:
            validate_archive_member_path(name)
            content = zf.read(name)
            if name.endswith((".js", ".html", ".json", ".css")):
                if FORBIDDEN_CONTENT_PATTERN.search(content.decode("utf-8")):
                    raise ValueError(f"Forbidden token detected inside packaged file: {name}")
            if expected_hashes is not None and name in expected_hashes:
                actual_hash = sha256_bytes(content)
                if actual_hash != expected_hashes[name]:
                    raise ValueError(f"Hash mismatch for packaged file: {name}")

        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        for ref in collect_manifest_references(manifest):
            if ref not in names:
                raise ValueError(f"Manifest-referenced file missing from archive: {ref}")

    return {
        "archive_path": str(archive_path),
        "size_bytes": len(archive_bytes),
        "sha256": archive_sha256,
        "file_count": len(names),
        "files": names,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Package and verify the CEHPOINT Chromium Manifest V3 extension.",
    )
    parser.add_argument(
        "--project-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output ZIP path (defaults to <project-root>/dist/cehpoint-chromium-extension.zip).",
    )
    args = parser.parse_args(argv)

    root = args.project_root.resolve()
    output_zip = (args.output or (root / "dist" / "cehpoint-chromium-extension.zip")).resolve()
    summary = build_extension_package(project_root=root, output_zip=output_zip)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
