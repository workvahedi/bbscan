#!/usr/bin/env python3
"""Normalize API route candidates without replaying captured query values."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit


DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def valid_domain(value: str) -> bool:
    labels = value.split(".")
    return (
        bool(value)
        and len(value) <= 253
        and len(labels) >= 2
        and all(DOMAIN_LABEL.fullmatch(label) for label in labels)
    )


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def is_ascii_dns_name(host: str) -> bool:
    return host.isascii() and valid_domain(host)


def nested_value(record: dict[str, Any], path: tuple[str, ...]) -> Any:
    value: Any = record
    for key in path:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def extract_source_value(source: str, record: dict[str, Any]) -> tuple[str | None, str | None]:
    if source == "katana":
        for path in (("request", "endpoint"), ("request", "url"), ("url",)):
            value = nested_value(record, path)
            if isinstance(value, str) and value:
                method = nested_value(record, ("request", "method"))
                return value, method if isinstance(method, str) else None
        return None, None
    if source == "gau":
        value = record.get("url")
        return (value, None) if isinstance(value, str) and value else (None, None)
    if source == "swagger":
        value = record.get("matched-at")
        return (value, None) if isinstance(value, str) and value else (None, None)
    raise ValueError(f"unsupported source: {source}")


def safe_redacted_url(raw_value: str) -> str | None:
    try:
        parts = urlsplit(raw_value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not parts.scheme or not host or not host.isascii():
        return None
    scheme = parts.scheme.lower()
    host = host.lower()
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parts.path or "/", "", ""))


def exclusion_record(source: str, reason: str, raw_value: str | None = None) -> dict[str, str]:
    record = {"source": source, "reason": reason}
    if raw_value is not None:
        record["raw_url_sha256"] = hashlib.sha256(raw_value.encode("utf-8")).hexdigest()
        redacted_url = safe_redacted_url(raw_value)
        if redacted_url is not None:
            record["url"] = redacted_url
    return record


def normalized_candidate(
    raw_url: str, domain: str, include_subdomains: bool
) -> tuple[dict[str, Any] | None, str | None]:
    if not raw_url.isascii() or any(character.isspace() or ord(character) < 32 for character in raw_url):
        return None, "invalid-url"
    if INVALID_PERCENT_ESCAPE.search(raw_url):
        return None, "invalid-percent-encoding"

    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return None, "invalid-url"

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None, "unsupported-scheme"
    if parts.username is not None or parts.password is not None:
        return None, "userinfo-not-allowed"

    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None, "invalid-port"

    if host is None:
        return None, "invalid-host"
    host = host.lower()
    if is_ip_literal(host):
        return None, "ip-literal-not-allowed"
    if not is_ascii_dns_name(host):
        return None, "invalid-host"
    if host != domain and not (include_subdomains and host.endswith("." + domain)):
        return None, "out-of-scope"
    if port is not None and not 1 <= port <= 65535:
        return None, "invalid-port"

    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    query_parameters = sorted(
        {name for name, _ in parse_qsl(parts.query, keep_blank_values=True) if name}
    )
    return {
        "url": urlunsplit((scheme, netloc, parts.path or "/", "", "")),
        "query_parameters": query_parameters,
    }, None


def atomic_write_jsonl(path: Path, records: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False
    ) as temporary:
        temporary_path = Path(temporary.name)
        for record in records:
            temporary.write(json.dumps(record, separators=(",", ":"), sort_keys=True))
            temporary.write("\n")
    os.replace(temporary_path, path)


def collect_records(
    source: str,
    path: Path,
    domain: str,
    include_subdomains: bool,
    candidates: dict[str, dict[str, Any]],
    exclusions: list[dict[str, str]],
) -> None:
    with path.open(encoding="utf-8") as source_file:
        for raw_line in source_file:
            if not raw_line.strip():
                continue
            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError:
                exclusions.append(exclusion_record(source, "invalid-json-record", raw_line))
                continue
            if not isinstance(record, dict):
                exclusions.append(exclusion_record(source, "invalid-record", raw_line))
                continue
            raw_url, method = extract_source_value(source, record)
            if raw_url is None:
                exclusions.append(exclusion_record(source, "missing-url"))
                continue
            normalized, reason = normalized_candidate(raw_url, domain, include_subdomains)
            if normalized is None:
                exclusions.append(exclusion_record(source, reason or "invalid-url", raw_url))
                continue

            url = normalized["url"]
            candidate = candidates.setdefault(
                url,
                {
                    "url": url,
                    "query_parameters": set(),
                    "sources": set(),
                    "methods": set(),
                },
            )
            candidate["query_parameters"].update(normalized["query_parameters"])
            candidate["sources"].add(source)
            if method and method.strip():
                candidate["methods"].add(method.strip().upper())


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--include-subdomains", action="store_true")
    parser.add_argument("--katana", required=True, type=Path)
    parser.add_argument("--gau", required=True, type=Path)
    parser.add_argument("--swagger", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--excluded", required=True, type=Path)
    arguments = parser.parse_args()
    arguments.domain = arguments.domain.lower()
    if not valid_domain(arguments.domain):
        parser.error("--domain must be a valid ASCII DNS name")
    return arguments


def main() -> int:
    arguments = parse_arguments()
    candidates: dict[str, dict[str, Any]] = {}
    exclusions: list[dict[str, str]] = []
    for source, path in (
        ("katana", arguments.katana),
        ("gau", arguments.gau),
        ("swagger", arguments.swagger),
    ):
        collect_records(
            source, path, arguments.domain, arguments.include_subdomains, candidates, exclusions
        )

    published_candidates = [
        {
            "url": candidate["url"],
            "query_parameters": sorted(candidate["query_parameters"]),
            "sources": sorted(candidate["sources"]),
            "methods": sorted(candidate["methods"]),
        }
        for _, candidate in sorted(candidates.items())
    ]
    atomic_write_jsonl(arguments.output, published_candidates)
    atomic_write_jsonl(arguments.excluded, exclusions)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OSError as error:
        print(f"bbscan normalizer: {error}", file=sys.stderr)
        raise SystemExit(1)
