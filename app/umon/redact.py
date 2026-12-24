"""Secret masking + text truncation. Used for message, traceback, logExcerpt."""
import re

_MASK = "***"

_BASE = [
    # Authorization: Bearer xxx
    (r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+|basic\s+)?\S+", r"\1" + _MASK),
    # password=..., token: ..., api_key=..., sasl..., hash=...
    (r"(?i)\b(pass(?:word)?|passwd|pwd|secret|token|api[_-]?key|apikey|key|sasl\w*|hash|salt)"
     r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)", r"\1\2" + _MASK),
    # IRC-style command lines carrying a password
    (r"(?im)^(\s*(?:PASS|AUTHENTICATE)\s+)\S+", r"\1" + _MASK),
    (r"(?i)\b(identify\s+)\S+", r"\1" + _MASK),
    # Telegram bot token (also inside .../bot123456:AA.../ URLs) and common keys
    (r"\d{6,}:[A-Za-z0-9_-]{30,}", _MASK),
    (r"AIza[0-9A-Za-z_-]{30,}", _MASK),
    (r"\b(?:sk|tvly|pk)-[A-Za-z0-9_-]{16,}", _MASK),
    # Discord webhook URL: the last part is the secret
    (r"(/api/webhooks/\d+/)[A-Za-z0-9_-]+", r"\1" + _MASK),
    # query parameters holding secrets
    (r"(?i)([?&](?:key|token|api_key|apikey|access_token)=)[^&\s]+", r"\1" + _MASK),
    # long hex hashes (salts, SHA digests, etc.)
    (r"\b[0-9a-fA-F]{32,}\b", _MASK),
]

_compiled = [(re.compile(p), r) for p, r in _BASE]


def add_patterns(patterns):
    """Adds patterns from config; every match is replaced entirely with ***."""
    for p in patterns or []:
        _compiled.append((re.compile(p), _MASK))


def redact(text):
    if not text:
        return text
    for rx, rep in _compiled:
        text = rx.sub(rep, text)
    return text


def one_line(text, limit=200):
    """One line, whitespace tidied, cut with an ellipsis."""
    if text is None:
        return ""
    s = " ".join(str(text).split())
    return s if len(s) <= limit else s[: limit - 1] + "\u2026"


def truncate_middle(text, max_bytes):
    """Cuts the middle (keeps start and end) so it is <= max_bytes UTF-8."""
    if text is None:
        return None
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    marker = "\n...(%d bytes cut)...\n" % (len(raw) - max_bytes)
    keep = max(0, max_bytes - len(marker.encode("utf-8")))
    head = raw[: keep * 2 // 3].decode("utf-8", "ignore")
    tail = raw[len(raw) - (keep - keep * 2 // 3):].decode("utf-8", "ignore") if keep else ""
    return head + marker + tail
