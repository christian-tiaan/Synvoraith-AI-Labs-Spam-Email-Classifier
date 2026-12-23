"""Validate local frontend JavaScript files with Node's parser."""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
PAGES = (WEB / "index.html", WEB / "admin.html")
INLINE_SCRIPT_PATTERN = re.compile(
    r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)
SCRIPT_SRC_PATTERN = re.compile(
    r"<script\b[^>]*\bsrc=[\"']([^\"']+)[\"'][^>]*>\s*</script>",
    re.IGNORECASE | re.DOTALL,
)
INLINE_EVENT_HANDLER_PATTERN = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("Node.js is required to validate frontend JavaScript.")
        return 2

    checked = 0
    with tempfile.TemporaryDirectory(prefix="synvoraith-js-check-") as temp_dir:
        temp_root = Path(temp_dir)
        for page in PAGES:
            if not page.is_file():
                print(f"Missing frontend page: {page.relative_to(ROOT)}")
                return 1
            html = page.read_text(encoding="utf-8")
            inline_scripts = [
                source for source in INLINE_SCRIPT_PATTERN.findall(html) if source.strip()
            ]
            script_sources = SCRIPT_SRC_PATTERN.findall(html)
            if inline_scripts:
                print(
                    f"Inline scripts are blocked by the page CSP: "
                    f"{page.relative_to(ROOT)}"
                )
                return 1
            if INLINE_EVENT_HANDLER_PATTERN.search(html):
                print(
                    f"Inline event handlers are blocked by the page CSP: "
                    f"{page.relative_to(ROOT)}"
                )
                return 1
            if not script_sources:
                print(f"No JavaScript found in {page.relative_to(ROOT)}")
                return 1

            sources: list[tuple[str, str]] = [
                (f"{page.stem}-inline-{index}.js", source)
                for index, source in enumerate(inline_scripts, start=1)
            ]
            for index, source_url in enumerate(script_sources, start=1):
                if not source_url.startswith("/assets/"):
                    print(
                        f"Non-local JavaScript source in {page.relative_to(ROOT)}: "
                        f"{source_url}"
                    )
                    return 1
                asset_path = source_url.split("?", 1)[0]
                relative = asset_path.removeprefix("/assets/")
                source_path = (WEB / relative).resolve()
                try:
                    source_path.relative_to(WEB.resolve())
                except ValueError:
                    print(f"Unsafe JavaScript path in {page.relative_to(ROOT)}: {source_url}")
                    return 1
                if not source_path.is_file():
                    print(f"Missing JavaScript file: {source_path.relative_to(ROOT)}")
                    return 1
                sources.append(
                    (f"{page.stem}-external-{index}.js",
                     source_path.read_text(encoding="utf-8"))
                )

            for filename, source in sources:
                checked_file = temp_root / filename
                checked_file.write_text(source, encoding="utf-8")
                result = subprocess.run(
                    [node, "--check", str(checked_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if result.returncode:
                    print(
                        f"JavaScript syntax error in {page.relative_to(ROOT)} "
                        f"({filename}):"
                    )
                    print(result.stderr or result.stdout)
                    return 1
                checked += 1

    print(f"Validated {checked} frontend JavaScript file(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
