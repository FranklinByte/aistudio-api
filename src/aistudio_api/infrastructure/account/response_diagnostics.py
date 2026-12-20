"""Bounded, read-only HTTP response summaries. No raw fields leave this module."""

from __future__ import annotations

import json
from typing import NamedTuple
from urllib.parse import urlsplit

import httpx

from aistudio_api.domain.jspb_utils import normalize_sparse_jspb

_MAX_BYTES = 64 * 1024
_MEDIA = {
    "application/json": "json",
    "application/javascript": "script",
    "text/javascript": "script",
    "application/x-protobuf": "protobuf",
    "application/octet-stream": "binary",
    "text/plain": "plain",
    "text/html": "html",
    "application/xhtml+xml": "html",
    "application/xml": "xml",
    "text/xml": "xml",
}
_ERROR_STATUS = {
    "UNAUTHENTICATED": "unauthenticated",
    "PERMISSION_DENIED": "permission_denied",
    "RESOURCE_EXHAUSTED": "resource_exhausted",
    "INVALID_ARGUMENT": "invalid_argument",
    "FAILED_PRECONDITION": "failed_precondition",
    "UNAVAILABLE": "unavailable",
    "INTERNAL": "internal",
}


class ResponseSummary(NamedTuple):
    kind: str
    media: str = "unknown"
    size: int = -1
    xssi: int = 0
    frame: str = "none"
    shape: str = "none"
    signal: str = "none"


def redirect_category(location: str) -> str:
    """Classify the destination only. Never echo URLs, query strings or fragments."""
    if not location:
        return "missing"
    try:
        target = urlsplit(location)
        host = target.hostname
    except ValueError:
        return "invalid"
    if host and host not in {"accounts.google.com", "aistudio.google.com"}:
        return "external"
    segments = target.path.lower().split("/")
    if "servicelogin" in segments:
        return "login"
    if host == "accounts.google.com":
        return "accounts"
    if "welcome" in segments:
        return "welcome"
    return "other"


def _error_signal(data: object) -> str:
    # Only explicit error fields, never guess the meaning of positional values.
    if not isinstance(data, dict):
        return "none"
    error = data.get("error")
    source = error if isinstance(error, dict) else data
    status = source.get("status")
    if isinstance(status, str) and status in _ERROR_STATUS:
        return _ERROR_STATUS[status]
    code = source.get("code")
    if type(code) is int and 400 <= code <= 599:
        return f"code_{code}"
    if error or data.get("success") is False or data.get("ok") is False:
        return "error"
    return "none"


def _shape(data: object) -> str:
    if isinstance(data, list):
        # Encode only the types of the first eight positions, never their values.
        kinds = {str: "s", int: "n", float: "n", bool: "b", list: "a", dict: "o"}
        types = "".join(kinds.get(type(item), "x") for item in data[:8])
        return f"array_{len(data)}_{types}" if data else "array_0"
    return "object" if isinstance(data, dict) else "scalar"


def _classify(body: bytes, media: str) -> ResponseSummary:
    size = len(body)
    if size > _MAX_BYTES:
        return ResponseSummary("large", media, size)
    if not body.strip():
        return ResponseSummary("empty", media, size)
    try:
        text = body.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        return ResponseSummary("binary", media, size)
    if media == "html" or text[:64].lower().startswith(
        ("<!doctype html", "<html", "<head", "<body")
    ):
        return ResponseSummary("html", media, size)
    xssi = int(text.startswith(")]}'"))
    if xssi:
        text = text[4:].removeprefix(",").lstrip()
    frame = "none"
    first, sep, rest = text.partition("\n")
    first = first.strip()
    if (
        sep
        and len(first) <= 6
        and first.isascii()
        and first.isdecimal()
        and rest.strip()
    ):
        payload = rest.strip()
        # Only label a complete single length-prefixed frame as such.
        if int(first) not in (len(payload), len(payload.encode())):
            return ResponseSummary("text", media, size, xssi, "length_mismatch")
        frame, text = "length", payload
    try:
        value: object = json.loads(text)
    except json.JSONDecodeError:
        if not text.startswith("["):
            kind = "invalid_json" if text.startswith("{") or media == "json" else "text"
            return ResponseSummary(kind, media, size, xssi, frame)
        try:
            value = json.loads(normalize_sparse_jspb(text))
        except json.JSONDecodeError:
            return ResponseSummary("invalid_json", media, size, xssi, frame)
        frame = "length_sparse" if frame == "length" else "sparse"
    signal = _error_signal(value)
    kind = "json_error" if signal != "none" else "json"
    return ResponseSummary(kind, media, size, xssi, frame, _shape(value), signal)


def summarize_response(response: httpx.Response) -> ResponseSummary:
    """Avoid consuming streams and never affect how the caller handles a reply."""
    try:
        content_type = (
            response.headers.get("content-type", "").partition(";")[0].strip().lower()
        )
        media = _MEDIA.get(
            content_type, "json" if content_type.endswith("+json") else "unknown"
        )
        return _classify(response.content, media)
    except httpx.ResponseNotRead:
        return ResponseSummary("unread")
    except Exception:
        # Diagnostic failures must not be reported as request failures.
        return ResponseSummary("unclassified")
