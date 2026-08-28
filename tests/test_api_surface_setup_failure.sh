#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

source "$project_root/src/lib.sh"
source "$project_root/src/api_surface.sh"

run_directory="$tmpdir/run"
live_urls="$tmpdir/live-urls.txt"
mkdir "$run_directory"
: >"$live_urls"
: >"$run_directory/api-headers"

katana_version='katana test'
gau_version='gau test'
nuclei_version='nuclei test'
set +e
run_api_surface example.com "$run_directory" "$live_urls" "$tmpdir/swagger-api.yaml" standard 2>"$tmpdir/setup-error.log"
status=$?
set -e

if [[ $status -ne 1 ]]; then
  printf 'FAIL: setup failure returned %s\n' "$status" >&2
  exit 1
fi
[[ -s $tmpdir/setup-error.log ]] || { printf 'FAIL: setup failure did not report the directory error\n' >&2; exit 1; }
if ! jq -e '.enabled == true and .setup == "failed" and .exit_code == 1 and .accepted_routes == 0 and .katana == "skipped-setup-failed"' <<<"$api_surface_state_json" >/dev/null; then
  printf 'FAIL: setup failure did not publish normalized API state\n' >&2
  exit 1
fi

printf 'PASS: API setup failure preserves normalized state\n'
