from __future__ import annotations

import re

_SECRET_PATTERNS = [
    re.compile(r"(?i)(https?://)[^\s/@:]+:[^\s/@]+@"),
    re.compile(r"(?i)([?&](?:access_token|token|api_key|password|signature)=)[^&\s\"'<>]+"),
    re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s\"']+"),
    re.compile(r"(?i)(api[_-]?key\s*[=:]\s*[\"']?)([A-Za-z0-9_\-]{8,})([\"']?)"),
    re.compile(r"(?i)(secret\s*[=:]\s*[\"']?)([A-Za-z0-9_\-/+=]{8,})([\"']?)"),
    re.compile(r"(?i)(password\s*[=:]\s*[\"']?)([^\s\"']{4,})([\"']?)"),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
]


def mask_secret(value: str, keep_prefix: int = 3, keep_suffix: int = 2) -> str:
    if not value:
        return ""
    text = str(value)
    upper = text.strip().upper()
    if upper in {"REDACTED", "[REDACTED]"} or "***REDACTED***" in upper:
        return "REDACTED" if upper == "REDACTED" else text
    if len(text) <= keep_prefix + keep_suffix:
        return "***REDACTED***"
    return f"{text[:keep_prefix]}***REDACTED***{text[-keep_suffix:]}"


def redact_text(text: str, max_len: int | None = 500, *, preserve_whitespace: bool = False) -> str:
    if not text:
        return ""
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(lambda m: f"{m.group(1)}***REDACTED***{m.group(3) if pat.groups >= 3 else ''}", out)
        elif pat.groups == 1:
            out = pat.sub(lambda m: f"{m.group(1)}***REDACTED***", out)
        else:
            out = pat.sub("***REDACTED***", out)
    if not preserve_whitespace:
        out = re.sub(r"\s+", " ", out).strip()
    if max_len is not None and len(out) > max_len:
        return out[: max_len - 3] + "..."
    return out
