#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
normalizer="$project_root/src/normalize_api_candidates.py"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

katana="$tmpdir/katana.jsonl"
gau="$tmpdir/gau.jsonl"
swagger="$tmpdir/swagger.jsonl"
candidates="$tmpdir/candidates.jsonl"
excluded="$tmpdir/excluded.jsonl"
included_candidates="$tmpdir/included-candidates.jsonl"
included_excluded="$tmpdir/included-excluded.jsonl"

printf '%s\n' \
  '{"request":{"endpoint":"https://example.com/v1/users?page=1&token=secret","method":"GET"}}' \
  '{"request":{"endpoint":"https://example.com/v1/users?page=2","method":"POST"}}' \
  >"$katana"
printf '%s\n' \
  '{"url":"https://example.com/v1/users?page=3"}' \
  '{"url":"https://api.example.com/should-not-pass"}' \
  '{"url":"https://outside.example.net/api"}' \
  '{"url":"https://user:pass@api.example.com/private"}' \
  '{"url":"ftp://api.example.com/file"}' \
  '{"url":"https://127.0.0.1/admin"}' \
  '{"url":"https://api%2eexample.com/encoded"}' \
  '{"url":"https://api.example.com/%ZZ"}' \
  '{"url":"https://api.example.com:99999/bad-port"}' \
  >"$gau"
printf '%s\n' '{"matched-at":"https://example.com/swagger.json"}' >"$swagger"

python3 "$normalizer" \
  --domain example.com \
  --katana "$katana" \
  --gau "$gau" \
  --swagger "$swagger" \
  --output "$candidates" \
  --excluded "$excluded"

if [[ $(wc -l <"$candidates") -ne 2 ]]; then
  printf 'FAIL: expected two normalized candidates\n' >&2
  exit 1
fi

if ! jq -e -s '
  any(.[]
    ; .url == "https://example.com/v1/users"
      and .query_parameters == ["page", "token"]
      and .sources == ["gau", "katana"]
      and .methods == ["GET", "POST"]
  )
' "$candidates" >/dev/null; then
  printf 'FAIL: expected merged API candidate with provenance and redacted query values\n' >&2
  exit 1
fi

if ! jq -e -s '
  any(.[]; .url == "https://example.com/swagger.json"
          and .query_parameters == []
          and .sources == ["swagger"]
          and .methods == [])
' "$candidates" >/dev/null; then
  printf 'FAIL: expected normalized Swagger candidate\n' >&2
  exit 1
fi

if rg -q 'secret|page=|token=' "$candidates"; then
  printf 'FAIL: normalized candidates retained query values\n' >&2
  exit 1
fi

for reason in out-of-scope userinfo-not-allowed unsupported-scheme ip-literal-not-allowed invalid-host invalid-percent-encoding invalid-port; do
  if ! jq -e -s --arg reason "$reason" 'any(.[]; .source == "gau" and .reason == $reason)' "$excluded" >/dev/null; then
    printf 'FAIL: missing exclusion reason %s\n' "$reason" >&2
    exit 1
  fi
done

if ! jq -e -s '
  any(.[]; .source == "gau" and .reason == "out-of-scope"
          and .url == "https://api.example.com/should-not-pass")
' "$excluded" >/dev/null; then
  printf 'FAIL: exact-domain mode accepted a subdomain candidate\n' >&2
  exit 1
fi

if ! jq -e -s '
  any(.[]; .source == "gau" and .reason == "out-of-scope"
          and .url == "https://outside.example.net/api"
          and (.raw_url_sha256 | type == "string" and length == 64))
' "$excluded" >/dev/null; then
  printf 'FAIL: excluded URL lacks a safe identity record\n' >&2
  exit 1
fi
if rg -q 'pass@|secret|page=' "$excluded"; then
  printf 'FAIL: exclusion records retained credentials or query values\n' >&2
  exit 1
fi

python3 "$normalizer" \
  --domain example.com \
  --include-subdomains \
  --katana "$katana" \
  --gau "$gau" \
  --swagger "$swagger" \
  --output "$included_candidates" \
  --excluded "$included_excluded"

if ! jq -e -s 'any(.[]; .url == "https://api.example.com/should-not-pass")' "$included_candidates" >/dev/null; then
  printf 'FAIL: subdomain opt-in did not retain a valid subdomain candidate\n' >&2
  exit 1
fi

printf 'PASS: API candidate normalizer enforces scope and preserves safe provenance\n'
