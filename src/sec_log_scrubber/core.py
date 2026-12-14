"""Structured JSON log scrubbing."""

from __future__ import annotations

import copy
import json
import re

BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
COOKIE_PAIR = re.compile(r"\b(session|token|auth|refresh_token)=[^;\s]+", re.I)
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SENSITIVE_KEYS = {
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "set-cookie",
    "api_key",
    "apikey",
    "x-api-key",
}


def _valid_card(value):
    digits = "".join(c for c in value if c.isdigit())
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        number = int(char)
        if index % 2:
            number *= 2
            if number > 9:
                number -= 9
        total += number
    return total % 10 == 0


def scrub_string(text):
    out = BEARER.sub("Bearer [REDACTED]", str(text))
    out = COOKIE_PAIR.sub(lambda m: f"{m.group(1)}=[REDACTED]", out)

    def card_repl(match):
        return "[CARD_REDACTED]" if _valid_card(match.group(0)) else match.group(0)

    out = CARD.sub(card_repl, out)
    return out


def scrub_value(value, extra_keys=()):
    sensitive = SENSITIVE_KEYS | {str(k).lower() for k in extra_keys}
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if str(key).lower() in sensitive:
                result[key] = "[REDACTED]"
            else:
                result[key] = scrub_value(item, extra_keys)
        return result
    if isinstance(value, list):
        return [scrub_value(item, extra_keys) for item in value]
    if isinstance(value, str):
        return scrub_string(value)
    return copy.deepcopy(value)


def scrub_record(record, extra_keys=()):
    return scrub_value(record, extra_keys)


def scrub_json_line(line, extra_keys=()):
    try:
        parsed = json.loads(line)
    except Exception:
        return scrub_string(line)
    return json.dumps(scrub_value(parsed, extra_keys), ensure_ascii=False)


def scrub_lines(lines, extra_keys=()):
    return [scrub_json_line(line, extra_keys) for line in lines]
