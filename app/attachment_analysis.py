from __future__ import annotations

import re
from pathlib import PurePath


_HIGH_RISK_EXTENSIONS = {
    ".ade", ".adp", ".apk", ".app", ".application", ".bat", ".chm", ".cmd",
    ".com", ".cpl", ".dll", ".dmg", ".exe", ".hta", ".inf", ".ins", ".iso",
    ".isp", ".jar", ".js", ".jse", ".lnk", ".mde", ".msc", ".msi", ".msp",
    ".mst", ".pif", ".ps1", ".ps1xml", ".ps2", ".ps2xml", ".psc1", ".psc2",
    ".reg", ".scf", ".scr", ".sct", ".sh", ".sys", ".vb", ".vbe", ".vbs",
    ".ws", ".wsc", ".wsf", ".wsh",
}
_SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".js", ".jse", ".ps1", ".psm1", ".sh", ".vbe", ".vbs",
    ".wsf", ".wsc", ".hta",
}
_DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt",
    ".csv", ".rtf", ".odt", ".ods", ".odp",
}
_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff"}
_ARCHIVE_EXTENSIONS = {".zip", ".7z", ".rar", ".tar", ".gz", ".bz2", ".xz", ".tgz"}
_SAFE_PRESENTATION_EXTENSIONS = _DOCUMENT_EXTENSIONS | _IMAGE_EXTENSIONS | _ARCHIVE_EXTENSIONS
_MACRO_DOCUMENT_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".xlam", ".ppsm"}
_SOCIAL_ENGINEERING_PATTERNS = (
    (r"\\b(enable|turn on) (macros|macro content|editing|content)\\b", "Requests enabling macros or active document content."),
    (r"\\b(disable|turn off) (your )?(antivirus|anti-virus|security|defender|firewall)\\b", "Requests disabling a security protection."),
    (r"\\b(run|execute|install) (the )?(attached|attachment|attached file|file)\\b", "Encourages running or installing an attachment."),
    (r"\\b(open|launch) (the )?(attached|attachment|attached file)\\b", "Pressures the recipient to open an attachment."),
    (r"\\bpassword is in (the )?(attached|separate|following)\\b", "Separates an archive password from its attachment."),
    (r"\\b(extract|unzip) (the )?(attached|attachment|archive|file)\\b", "Asks the recipient to extract an archive."),
    (r"\\b(urgent|immediately|right away).{0,50}\\b(attachment|attached file|document)\\b", "Uses urgency to push attachment interaction."),
    (r"\\b(scan|use) (the )?(qr code|qr)\\b.{0,50}\\b(document|attachment|verify|login)\\b", "Uses a QR code in an attachment-related instruction."),
)


def analyze_attachments(filenames: list[str] | None, subject: str = "", body: str = "") -> dict:
    """Inspect supplied attachment names and message wording; never opens or scans files."""
    names = filenames or []
    results = []
    for raw_name in names:
        name = str(raw_name).strip()
        if not name:
            continue
        flags: list[str] = []
        normalized = name.replace("\\\\", "/").rsplit("/", 1)[-1]
        if normalized != name:
            flags.append("Filename contains a path; only the final filename was inspected.")
        if any(ord(char) < 32 or ord(char) == 127 for char in name):
            flags.append("Filename contains control characters.")
        if any(char in name for char in "\\u202a\\u202b\\u202d\\u202e\\u2066\\u2067\\u2068\\u2069"):
            flags.append("Filename contains bidirectional text controls that can disguise its visible extension.")

        cleaned = normalized.rstrip(" .")
        suffixes = [suffix.lower() for suffix in PurePath(cleaned).suffixes]
        extension = suffixes[-1] if suffixes else ""
        risky_inner_suffixes = [suffix for suffix in suffixes[:-1] if suffix in _HIGH_RISK_EXTENSIONS]
        archive_suffixes = [suffix for suffix in suffixes if suffix in _ARCHIVE_EXTENSIONS]

        if extension in _HIGH_RISK_EXTENSIONS:
            flags.append(f"High-risk executable or active-content file extension: {extension}.")
        if extension in _SCRIPT_EXTENSIONS:
            flags.append("File type can contain executable script content.")
        if risky_inner_suffixes and extension in _SAFE_PRESENTATION_EXTENSIONS:
            flags.append(
                "Extension mismatch: an executable or active-content suffix "
                f"({risky_inner_suffixes[-1]}) is hidden before the final {extension} suffix."
            )
        elif len(suffixes) >= 2 and extension in _HIGH_RISK_EXTENSIONS and suffixes[-2] in _SAFE_PRESENTATION_EXTENSIONS:
            flags.append(
                f"Double extension disguises a risky {extension} file as a {suffixes[-2]} file."
            )
        if extension in _MACRO_DOCUMENT_EXTENSIONS:
            flags.append("Macro-enabled Office document; macros were not inspected and should be treated cautiously.")
        if cleaned != normalized:
            flags.append("Filename ends with spaces or dots, which can make its extension harder to recognize.")
        if len(normalized) > 120:
            flags.append("Unusually long filename; inspect its full name carefully.")
        if normalized.startswith(".") and not flags:
            flags.append("Hidden-style filename; confirm why the file is hidden.")
        if archive_suffixes:
            if len(archive_suffixes) > 1:
                flags.append("Multiple archive suffixes detected; nested archive structure cannot be confirmed from the filename.")
            flags.append("Archive contents were not inspected; archives can contain nested risky files.")
        if not suffixes:
            flags.append("No file extension supplied; file type cannot be inferred from the name.")

        is_high = any(
            marker in flag.lower()
            for flag in flags
            for marker in ("high-risk executable", "extension mismatch", "double extension", "bidirectional")
        )
        results.append({
            "filename": name,
            "extension": extension or None,
            "suffixes": suffixes,
            "risk": "high" if is_high else ("review" if flags else "no_obvious_flags"),
            "flags": flags,
        })

    message = f"{subject or ''}\\n{body or ''}"
    language_flags = [
        description for pattern, description in _SOCIAL_ENGINEERING_PATTERNS
        if re.search(pattern, message, re.I | re.S)
    ]
    if names and re.search(r"\\b(attachment|attached file|attached document)\\b", message, re.I):
        language_flags.append("Message refers to an attachment; verify that it was expected and from a trusted sender.")

    high_count = sum(item["risk"] == "high" for item in results)
    review_count = sum(item["risk"] == "review" for item in results)
    level = "high" if high_count else ("moderate" if review_count or language_flags else "low")
    signals = [flag for item in results for flag in item["flags"]] + language_flags
    return {
        "level": level,
        "attachment_count": len(results),
        "high_risk_count": high_count,
        "review_count": review_count,
        "attachments": results,
        "social_engineering_signals": language_flags,
        "signals": signals,
        "disclaimer": (
            "Filename and message-language checks only. File signatures, MIME types and file contents "
            "were not inspected; files were not uploaded, opened, extracted, or malware-scanned."
        ),
    }
