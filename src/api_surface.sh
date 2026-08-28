#!/usr/bin/env bash

api_append_exclusion() {
  local file=$1 source=$2 reason=$3 url=${4:-}
  jq -cn --arg source "$source" --arg reason "$reason" --arg url "$url" \
    '{source: $source, reason: $reason} + if $url == "" then {} else {url: $url} end' >>"$file"
}

api_update_json_file() {
  local file=$1 state_json=$2 temporary
  temporary="$file.tmp"
  if jq --argjson api_surface "$state_json" '.api_surface = $api_surface' "$file" >"$temporary"; then
    mv -f -- "$temporary" "$file"
  else
    rm -f -- "$temporary"
    return 1
  fi
}

api_set_setup_failure_state() {
  local scope='exact-domain'
  [[ ${api_include_subdomains:-false} == true ]] && scope='domain-and-subdomains'
  api_surface_state_json=$(jq -cn \
    --arg scope "$scope" \
    --arg katana_version "$katana_version" \
    --arg gau_version "$gau_version" \
    --arg nuclei_version "$nuclei_version" \
    '{enabled: true, scope: $scope, headless: false, route_scan: false, setup: "failed", versions: {katana: $katana_version, gau: $gau_version, nuclei: $nuclei_version}, katana: "skipped-setup-failed", gau: "skipped-setup-failed", swagger: "skipped-setup-failed", normalizer: "skipped-setup-failed", probes: "skipped-setup-failed", exit_code: 1, accepted_routes: 0, probe_attempts: 0}') || api_surface_state_json='{"enabled":true,"setup":"failed","exit_code":1}'
}

api_candidate_location() {
  local url=$1
  python3 - "$url" <<'PY'
import sys
from urllib.parse import urlsplit

parts = urlsplit(sys.argv[1])
port = parts.port or (443 if parts.scheme == "https" else 80)
print(parts.hostname)
print(port)
PY
}

api_katana_scope_patterns() {
  local live_file=$1
  python3 - "$live_file" <<'PY'
import sys
from urllib.parse import urlsplit

hosts = set()
with open(sys.argv[1], encoding="utf-8") as source:
    for raw in source:
        parts = urlsplit(raw.strip())
        if parts.scheme in {"http", "https"} and parts.hostname:
            hosts.add(parts.hostname.lower())
if not hosts:
    raise SystemExit(1)
host_pattern = "|".join(host.replace(".", "[.]") for host in sorted(hosts))
print(f"^https?://({host_pattern})(:[0-9]{{1,5}})?(/|$)")
print(f"^({host_pattern})$")
PY
}

api_scoped_live_urls() {
  local live_file=$1 domain=$2 include_subdomains=$3 output=$4
  python3 - "$live_file" "$domain" "$include_subdomains" "$output" <<'PY'
import sys
from pathlib import Path
from urllib.parse import urlsplit

source_path = Path(sys.argv[1])
domain = sys.argv[2].lower()
include_subdomains = sys.argv[3].lower() == "true"
output_path = Path(sys.argv[4])
urls = set()

with source_path.open(encoding="utf-8") as source:
    for raw in source:
        url = raw.strip()
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        host = parts.hostname.lower() if parts.hostname else None
        if parts.scheme in {"http", "https"} and host and (
            host == domain or (include_subdomains and host.endswith("." + domain))
        ):
            urls.add(url)

with output_path.open("w", encoding="utf-8") as output:
    for url in sorted(urls):
        print(url, file=output)
PY
}

api_print_progress() {
  local completed=$1 total=$2 accepted=$3 percent filled remaining bar filled_bar remaining_bar
  (( total > 0 )) || return 0
  percent=$((completed * 100 / total))
  filled=$((percent * 24 / 100))
  remaining=$((24 - filled))
  printf -v filled_bar '%*s' "$filled" ''
  printf -v remaining_bar '%*s' "$remaining" ''
  bar="${filled_bar// /#}${remaining_bar// /-}"
  if [[ -t 1 ]]; then
    printf '\r[api] Verifying [%s] %d/%d (%d%%) live=%d' "$bar" "$completed" "$total" "$percent" "$accepted"
  else
    printf '[api] Progress: %d/%d (%d%%) live=%d\n' "$completed" "$total" "$percent" "$accepted"
  fi
}

api_print_progress_if_due() {
  local completed=$1 total=$2 accepted=$3 step=$4
  if (( completed % step == 0 || completed == total )); then
    api_print_progress "$completed" "$total" "$accepted"
  fi
}

run_api_surface() {
  local domain=$1 run_dir=$2 live_file=$3 swagger_template=$4 profile=$5 include_subdomains=${6:-false}
  local katana_raw="$run_dir/katana-raw.jsonl"
  local gau_raw="$run_dir/gau-raw.jsonl"
  local nuclei_text="$run_dir/nuclei-api-discovery.txt"
  local nuclei_jsonl="$run_dir/nuclei-api-discovery.jsonl"
  local nuclei_errors="$run_dir/nuclei-api-discovery-errors.log"
  local nuclei_database="$run_dir/nuclei-api-discovery-report.db"
  local api_candidates="$run_dir/api-candidates.jsonl"
  local api_excluded="$run_dir/api-excluded.jsonl"
  local api_dns="$run_dir/api-dns.jsonl"
  local api_probes="$run_dir/api-probes.jsonl"
  local api_live="$run_dir/api-live-urls.txt"
  local api_headers="$run_dir/api-headers"
  local api_targets="$run_dir/api-targets.txt"
  local katana_state='skipped-no-live-targets'
  local gau_state='pending'
  local swagger_state='skipped-no-live-targets'
  local normalizer_state='pending'
  local probe_state='pending'
  local api_errors=0
  local scope_url_regex scope_host_regex
  local candidate candidate_url host port curl_raw curl_status curl_json evidence_error probe_record
  local headers_relative headers_file digest addresses_csv
  local katana_records gau_records swagger_records candidate_total target_count
  local processed=0 accepted_routes=0 progress_step=1
  local scope='exact-domain'
  local -a addresses vetted_addresses location gau_args normalizer_args
  [[ $include_subdomains == true ]] && scope='domain-and-subdomains'

  if ! : >"$katana_raw" || ! : >"$gau_raw" || ! : >"$nuclei_text" || \
    ! : >"$nuclei_jsonl" || ! : >"$nuclei_errors" || ! : >"$api_candidates" || \
    ! : >"$api_excluded" || ! : >"$api_dns" || ! : >"$api_probes" || \
    ! : >"$api_live" || ! : >"$api_targets" || ! mkdir -p "$nuclei_database" "$api_headers"; then
    api_set_setup_failure_state
    return 1
  fi

  if ! api_scoped_live_urls "$live_file" "$domain" "$include_subdomains" "$api_targets"; then
    api_set_setup_failure_state
    printf 'bbscan: failed to derive API targets\n' >&2
    return 1
  fi

  if [[ -s $api_targets ]]; then
    mapfile -t katana_scope_patterns < <(api_katana_scope_patterns "$api_targets")
    scope_url_regex=${katana_scope_patterns[0]:-}
    scope_host_regex=${katana_scope_patterns[1]:-}
    if [[ -z $scope_url_regex || -z $scope_host_regex ]]; then
      katana_state='failed'
      api_errors=1
      printf 'bbscan: failed to derive Katana scope from vetted live URLs\n' >&2
    else
      run_interruptible_command katana -list "$api_targets" -cs "$scope_url_regex" -fs "$scope_host_regex" -e private-ips \
      -d 3 -ct 2m -mrs 1048576 -timeout 10 -retry 0 -dr \
      -c 5 -p 1 -rl 5 -mdp 100 -jc -jsl -kf all -j -ob -or -nc -duc -o "$katana_raw"
      if [[ $? -eq 0 ]]; then
        katana_state='completed'
      else
        katana_state='failed'
        api_errors=1
        printf 'bbscan: Katana API collection failed\n' >&2
      fi
    fi
  fi

  gau_args=(--json --timeout 15 --retries 0 --threads 2)
  [[ $include_subdomains == true ]] && gau_args=(--subs "${gau_args[@]}")
  run_interruptible_command gau "${gau_args[@]}" --o "$gau_raw" "$domain"
  if [[ $? -eq 0 ]]; then
    gau_state='completed'
  else
    gau_state='failed'
    api_errors=1
    printf 'bbscan: gau API collection failed\n' >&2
  fi

  if [[ -s $api_targets ]]; then
    configure_nuclei_profile "$profile" api
    run_interruptible_command nuclei -im list -no-stdin -lna -dr -ni -dut -etags intrusive,fuzzing,ddos,dos \
      -timeout 10 -retries 0 -rl 25 -c 10 -bs 10 -prc 10 -stats -si 5 -nc -duc \
      -pt http,ssl "${nuclei_profile_args[@]}" -or -t "$swagger_template" -l "$api_targets" \
      -o "$nuclei_text" -jle "$nuclei_jsonl" -elog "$nuclei_errors" -rdb "$nuclei_database"
    if [[ $? -eq 0 ]]; then
      swagger_state='completed'
    else
      swagger_state='failed'
      api_errors=1
      printf 'bbscan: API-document Nuclei scan failed\n' >&2
    fi
  fi

  normalizer_args=(--domain "$domain")
  [[ $include_subdomains == true ]] && normalizer_args+=(--include-subdomains)
  if python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/normalize_api_candidates.py" \
    "${normalizer_args[@]}" --katana "$katana_raw" --gau "$gau_raw" --swagger "$nuclei_jsonl" \
    --output "$api_candidates" --excluded "$api_excluded"; then
    if jq -e -s 'any(.[]; .reason == "invalid-json-record" and (.source == "katana" or .source == "gau" or .source == "swagger"))' "$api_excluded" >/dev/null; then
      normalizer_state='failed'
      api_errors=1
      printf 'bbscan: API collector emitted malformed JSON evidence\n' >&2
    else
      normalizer_state='completed'
    fi
  else
    normalizer_state='failed'
    api_errors=1
    printf 'bbscan: API candidate normalization failed\n' >&2
  fi

  katana_records=$(wc -l <"$katana_raw")
  gau_records=$(wc -l <"$gau_raw")
  swagger_records=$(wc -l <"$nuclei_jsonl")
  candidate_total=$(wc -l <"$api_candidates")
  target_count=$(wc -l <"$api_targets")
  printf '[api] Mid-run summary: scope=%s; targets=%s; candidates=%s; sources: katana=%s gau=%s swagger=%s\n' \
    "$scope" "$target_count" "$candidate_total" "$katana_records" "$gau_records" "$swagger_records"
  if (( candidate_total > 100 )); then
    progress_step=$(((candidate_total + 99) / 100))
  fi
  api_print_progress 0 "$candidate_total" 0

  probe_state='completed'
  while IFS= read -r candidate; do
    processed=$((processed + 1))
    if ! candidate_url=$(jq -er '.url | select(type == "string")' <<<"$candidate" 2>/dev/null); then
      api_append_exclusion "$api_excluded" verification 'invalid-normalized-candidate' || api_errors=1
      api_errors=1
      api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
      continue
    fi
    if ! mapfile -t location < <(api_candidate_location "$candidate_url"); then
      api_append_exclusion "$api_excluded" verification 'invalid-normalized-candidate' "$candidate_url" || api_errors=1
      api_errors=1
      api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
      continue
    fi
    host=${location[0]:-}
    port=${location[1]:-}
    if [[ -z $host || -z $port ]]; then
      api_append_exclusion "$api_excluded" verification 'invalid-normalized-candidate' "$candidate_url" || api_errors=1
      api_errors=1
      api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
      continue
    fi
    mapfile -t addresses < <(
      {
        getent ahostsv4 "$host" 2>/dev/null || true
        getent ahostsv6 "$host" 2>/dev/null || true
      } | awk '{print $1}' | sort -u
    )
    if ! jq -cn --arg url "$candidate_url" --arg host "$host" \
      '$ARGS.positional as $addresses | {url: $url, host: $host, addresses: $addresses}' \
      --args "${addresses[@]}" >>"$api_dns"; then
      api_errors=1
      api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
      continue
    fi
    mapfile -t vetted_addresses < <(printf '%s\n' "${addresses[@]}" | vetted_global_addresses)
    if [[ ${#vetted_addresses[@]} -eq 0 ]]; then
      api_append_exclusion "$api_excluded" verification 'no-global-address' "$candidate_url" || api_errors=1
      api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
      continue
    fi
    addresses_csv=$(IFS=,; printf '%s' "${vetted_addresses[*]}")
    build_resolve_args "$host" "$port" "$addresses_csv"
    digest=$(printf '%s' "$candidate_url" | sha256sum | awk '{print $1}')
    headers_relative="api-headers/$digest.headers"
    headers_file="$run_dir/$headers_relative"
    curl_raw=$(curl -q --head --silent --show-error --globoff --disallow-username-in-url \
      --proto '=http,https' --noproxy '*' --connect-timeout 5 --max-time 10 --max-redirs 0 \
      "${resolve_args[@]}" --dump-header "$headers_file" --output /dev/null --write-out '%{json}\n' "$candidate_url")
    curl_status=$?
    evidence_error=''
    curl_json=''
    probe_record=''
    if ! curl_json=$(jq -ce -s 'if length == 1 and (.[0] | type == "object") then .[0] else error("expected one object") end' <<<"$curl_raw" 2>/dev/null); then
      evidence_error='malformed-or-non-object-curl-json'
    elif ! jq -e '(.exitcode | type == "number" and . >= 0 and . <= 255 and . == floor)' >/dev/null <<<"$curl_json"; then
      evidence_error='invalid-curl-exitcode'
    elif ! jq -e 'if has("response_code") then (.response_code | type == "number" and . >= 0 and . <= 999 and . == floor) elif has("http_code") then (.http_code | type == "number" and . >= 0 and . <= 999 and . == floor) else false end' >/dev/null <<<"$curl_json"; then
      evidence_error='invalid-curl-response-code'
    elif [[ $(jq -r '.exitcode' <<<"$curl_json") -ne $curl_status ]]; then
      evidence_error='curl-exitcode-mismatch'
    fi
    if [[ -n $evidence_error ]]; then
      probe_record=$(jq -cn --arg url "$candidate_url" --arg headers "$headers_relative" --arg raw "$curl_raw" --arg error "$evidence_error" --argjson process_exit "$curl_status" '{url: $url, curl_raw: $raw, curl_process_exit: $process_exit, headers: $headers, evidence_error: $error}')
      api_errors=1
      probe_state='failed'
    else
      probe_record=$(jq -cn --arg url "$candidate_url" --arg headers "$headers_relative" --argjson curl "$curl_json" --argjson process_exit "$curl_status" '{url: $url, curl: $curl, curl_process_exit: $process_exit, headers: $headers}')
    fi
    if [[ -z $probe_record ]] || ! printf '%s\n' "$probe_record" >>"$api_probes"; then
      api_errors=1
      probe_state='failed'
      api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
      continue
    fi
    if [[ -z $evidence_error && $curl_status -eq 0 ]] && jq -e '((.curl.response_code // .curl.http_code) == 200 or (.curl.response_code // .curl.http_code) == 301 or (.curl.response_code // .curl.http_code) == 401 or (.curl.response_code // .curl.http_code) == 403 or (.curl.response_code // .curl.http_code) == 405)' >/dev/null <<<"$probe_record"; then
      if printf '%s\n' "$candidate_url" >>"$api_live"; then
        accepted_routes=$((accepted_routes + 1))
      else
        api_errors=1
        probe_state='failed'
      fi
    fi
    api_print_progress_if_due "$processed" "$candidate_total" "$accepted_routes" "$progress_step"
  done <"$api_candidates"
  if [[ -t 1 && $candidate_total -gt 0 ]]; then
    printf '\n'
  fi
  sort -u "$api_live" -o "$api_live"

  api_surface_state_json=$(jq -cn \
    --arg katana "$katana_state" \
    --arg gau "$gau_state" \
    --arg swagger "$swagger_state" \
    --arg normalizer "$normalizer_state" \
    --arg probes "$probe_state" \
    --arg scope "$scope" \
    --arg katana_version "$katana_version" \
    --arg gau_version "$gau_version" \
    --arg nuclei_version "$nuclei_version" \
    --argjson exit_code "$api_errors" \
    --argjson target_urls "$target_count" \
    --argjson candidates "$candidate_total" \
    --argjson accepted_routes "$(wc -l <"$api_live")" \
    --argjson probe_attempts "$(wc -l <"$api_probes")" \
    '{enabled: true, scope: $scope, headless: false, route_scan: false, setup: "completed", versions: {katana: $katana_version, gau: $gau_version, nuclei: $nuclei_version}, katana: $katana, gau: $gau, swagger: $swagger, normalizer: $normalizer, probes: $probes, exit_code: $exit_code, target_urls: $target_urls, candidates: $candidates, accepted_routes: $accepted_routes, probe_attempts: $probe_attempts}') || return 1
  return "$api_errors"
}
