"""Shared JWT decoding utilities for deep security scanners."""

from __future__ import annotations

import base64
import json
import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

JWT_PARTS_COUNT = 3
JWT_HEADER_INDEX = 0
JWT_PAYLOAD_INDEX = 1


def decode_jwt_payload(token: str) -> dict[str, Any] | None:
    """Decode JWT payload without verification using base64.

    Args:
        token: The raw JWT string (header.payload.signature).

    Returns:
        The decoded payload as a dict, or None if decoding fails.
    """
    try:
        parts = token.split(".")
        if len(parts) != JWT_PARTS_COUNT:
            return None

        payload_b64 = parts[JWT_PAYLOAD_INDEX]
        # Add padding
        padding = 4 - len(payload_b64) % 4
        if padding != 4:
            payload_b64 += "=" * padding

        payload_bytes = base64.urlsafe_b64decode(payload_b64)
        return json.loads(payload_bytes)
    except Exception as exc:
        logger.debug("Failed to decode JWT payload: %s", exc)
        return None


def decode_jwt_header(token: str) -> dict[str, Any] | None:
    """Decode JWT header without verification using base64.

    Args:
        token: The raw JWT string (header.payload.signature).

    Returns:
        The decoded header as a dict, or None if decoding fails.
    """
    try:
        parts = token.split(".")
        if len(parts) != JWT_PARTS_COUNT:
            return None

        header_b64 = parts[JWT_HEADER_INDEX]
        padding = 4 - len(header_b64) % 4
        if padding != 4:
            header_b64 += "=" * padding

        header_bytes = base64.urlsafe_b64decode(header_b64)
        return json.loads(header_bytes)
    except Exception:
        return None


_B64URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]+={0,2}")


def looks_like_jwt(value: Any) -> bool:
    """Whether ``value`` is a JWT by SHAPE: three dot-separated base64url segments whose
    header and payload both decode to non-empty JSON objects, regardless of storage key. The
    signature segment may be empty (an unsigned ``alg: none`` token).

    Key-name heuristics ('jwt'/'accessToken') miss apps that stash the token under an
    arbitrary key; shape detection catches those without matching version strings,
    hostnames or other dotted values.
    """
    if not isinstance(value, str) or value.count(".") != JWT_PARTS_COUNT - 1:
        return False
    # b64decode silently drops invalid characters, so check the alphabet explicitly (otherwise
    # escaped/serialized junk can "decode" to a JSON-looking header and payload).
    head, body, signature = value.split(".")
    # An unsigned token (``alg: none``) has an empty signature segment and is still a JWT:
    # an app that uses one as its session must not have it overlooked.
    if not (
        _B64URL_SEGMENT.fullmatch(head) and _B64URL_SEGMENT.fullmatch(body)
        and (signature == "" or _B64URL_SEGMENT.fullmatch(signature))
    ):
        return False
    header = decode_jwt_header(value)
    payload = decode_jwt_payload(value)
    return (
        isinstance(header, dict) and bool(header)
        and isinstance(payload, dict) and bool(payload)
    )
