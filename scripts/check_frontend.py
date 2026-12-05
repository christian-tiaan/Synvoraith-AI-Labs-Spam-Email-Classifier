"""Validate inline JavaScript in the HTML pages with Node's parser."""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = (ROOT / "web" / "index.html", ROOT / "web" / "admin.html")
SCRIPT_PATTERN = re.compile(r"<script\\b[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)


def main() -> int:
    node = shutil.which("node")
    if not node:
        print("Node.js is required to validate inline frontend JavaScript.")
        return 2

    with tempfile.TemporaryDirectory(prefix="synvoraith-js-check-") as temp_dir:
        temp_root = Path(temp_dir)
        checked = 0
        for page in PAGES:
            if not page.is_file():
                print(f"Missing frontend page: {page.relative_to(ROOT)}")
                return 1
            html = page.read_text(encoding="utf-8")
            scripts = SCRIPT_PATTERN.findall(html)
            if not scripts:
                print(f"No inline script found in {page.relative_to(ROOT)}")
                return 1
            for index, source in enumerate(scripts, start=1):
                checked_file = temp_root / f"{page.stem}-{index}.js"
                checked_file.write_text(source, encoding="utf-8")
                result = subprocess.run(
                    [node, "--check", str(checked_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if result.returncode:
                    print(f"JavaScript syntax error in {page.relative_to(ROOT)} script {index}:")
                    print(result.stderr or result.stdout)
                    return 1
                checked += 1

    print(f"Validated {checked} inline JavaScript block(s) across {len(PAGES)} page(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
