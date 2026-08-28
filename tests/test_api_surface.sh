#!/usr/bin/env bash
set -euo pipefail

project_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bbscan='/home/ahvahedy/.local/bin/bbscan'
tmpdir=$(mktemp -d)
fake_path="$tmpdir/bin"
fake_log="$tmpdir/log"
original_path=$PATH
mkdir -p "$fake_path" "$fake_log"
trap 'rm -rf "$tmpdir"' EXIT

cat >"$fake_path/subfinder" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 1 && $1 == -version ]]; then
  printf 'subfinder fake-api-1.0\n'
  exit 0
fi
while [[ $# -gt 0 ]]; do
  case $1 in
    -o) printf '%s\n' api.example.com >"$2"; exit 0 ;;
    *) shift ;;
  esac
done
exit 2
EOF

cat >"$fake_path/getent" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == ahostsv4 || $1 == ahostsv6 ]] || exit 2
[[ $1 == ahostsv4 ]] || exit 0
if [[ ${BBSCAN_FAKE_API_NO_GLOBAL_ONCE:-false} == true && $2 == example.com ]]; then
  counter_file="${BBSCAN_FAKE_LOG:?}/example-getent-count"
  count=0
  [[ -e $counter_file ]] && count=$(<"$counter_file")
  count=$((count + 1))
  printf '%s\n' "$count" >"$counter_file"
  [[ $count -eq 2 ]] && exit 0
fi
case $2 in
  example.com|api.example.com) printf '93.184.216.34 STREAM %s\n' "$2" ;;
  history.example.com) printf '8.8.8.8 STREAM %s\n' "$2" ;;
esac
EOF

cat >"$fake_path/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 1 && $1 == --version ]]; then
  printf 'curl fake-api-1.0\n'
  exit 0
fi

headers=''
url=''
resolve=''
head=false
silent=false
show_error=false
globoff=false
disallow_username=false
proto=''
noproxy=''
connect_timeout=''
max_time=''
max_redirs=''
write_out=''

[[ ${1:-} == -q ]] || exit 90
shift
while [[ $# -gt 0 ]]; do
  case $1 in
    --head) head=true; shift ;;
    --silent) silent=true; shift ;;
    --show-error) show_error=true; shift ;;
    --globoff) globoff=true; shift ;;
    --disallow-username-in-url) disallow_username=true; shift ;;
    --proto) proto=$2; shift 2 ;;
    --noproxy) noproxy=$2; shift 2 ;;
    --connect-timeout) connect_timeout=$2; shift 2 ;;
    --max-time) max_time=$2; shift 2 ;;
    --max-redirs) max_redirs=$2; shift 2 ;;
    --resolve) resolve=$2; shift 2 ;;
    --dump-header) headers=$2; shift 2 ;;
    --output) [[ $2 == /dev/null ]] || exit 91; shift 2 ;;
    --write-out) write_out=$2; shift 2 ;;
    http://*|https://*) url=$1; shift ;;
    *) exit 92 ;;
  esac
done

[[ $head == true && -n $url && -n $headers && -n $resolve ]] || exit 93
[[ $silent == true && $show_error == true && $globoff == true && $disallow_username == true ]] || exit 94
[[ $proto == '=http,https' && $noproxy == '*' && $connect_timeout == 5 && $max_time == 10 && $max_redirs == 0 && $write_out == '%{json}\n' ]] || exit 95

case $url in
  https://example.com/v1/users) code=401 ;;
  https://example.com/v2/search) code=405 ;;
  https://example.com/swagger.json) code=200 ;;
  https://api.example.com/admin) code=403 ;;
  https://history.example.com/v2/search) code=405 ;;
  https://example.com|http://example.com|https://api.example.com|http://api.example.com) code=200 ;;
  *) code=404 ;;
esac
printf 'HTTP/1.1 %s Fake\r\n\r\n' "$code" >"$headers"
printf '{"response_code":%s,"exitcode":0}\n' "$code"
EOF

cat >"$fake_path/naabu" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ $# -eq 1 && $1 == -version ]] && { printf 'naabu fake-api-1.0\n'; exit 0; }
exit 2
EOF

cat >"$fake_path/katana" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 1 && $1 == -version ]]; then
  printf 'katana fake-api-1.0\n'
  exit 0
fi
printf '%s\n' "$@" >"${BBSCAN_FAKE_LOG:?}/katana-arguments"
output=''
while [[ $# -gt 0 ]]; do
  case $1 in
    -o) output=$2; shift 2 ;;
    *) shift ;;
  esac
done
[[ -n $output ]] || exit 2
case ${BBSCAN_FAKE_KATANA_MODE:-success} in
  failure) exit 23 ;;
  malformed) printf 'not-json\n' >"$output"; exit 0 ;;
esac
printf '%s\n' \
  '{"request":{"endpoint":"https://example.com/v1/users?page=1","method":"GET"}}' \
  '{"request":{"endpoint":"https://api.example.com/admin","method":"GET"}}' \
  >"$output"
EOF

cat >"$fake_path/gau" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 1 && $1 == --version ]]; then
  printf 'gau fake-api-1.0\n'
  exit 0
fi
printf '%s\n' "$@" >"${BBSCAN_FAKE_LOG:?}/gau-arguments"
output=''
while [[ $# -gt 0 ]]; do
  case $1 in
    --o) output=$2; shift 2 ;;
    *) shift ;;
  esac
done
[[ -n $output ]] || exit 2
if [[ ${BBSCAN_FAKE_GAU_MODE:-success} == failure ]]; then
  exit 24
fi
printf '%s\n' \
  '{"url":"https://example.com/v2/search?q=needle"}' \
  '{"url":"https://history.example.com/v2/search?q=needle"}' \
  '{"url":"https://lookalikeexample.com/should-not-pass"}' \
  >"$output"
EOF

cat >"$fake_path/nuclei" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $# -eq 1 && $1 == -version ]]; then
  printf 'nuclei fake-api-1.0\n'
  exit 0
fi

input=''
text_output=''
jsonl_output=''
error_output=''
report_directory=''
template=''
arguments=()
while [[ $# -gt 0 ]]; do
  arguments+=("$1")
  case $1 in
    -l|-o|-jle|-elog|-rdb|-t|-pt|-etags|-timeout|-retries|-rl|-c|-bs|-prc|-si|-mt)
      [[ $# -ge 2 ]] || exit 2
      arguments+=("$2")
      case $1 in
        -l) input=$2 ;;
        -o) text_output=$2 ;;
        -jle) jsonl_output=$2 ;;
        -elog) error_output=$2 ;;
        -rdb) report_directory=$2 ;;
        -t) template=$2 ;;
      esac
      shift 2
      ;;
    *) shift ;;
  esac
done
[[ -n $input && -n $text_output && -n $jsonl_output && -n $error_output && -n $report_directory ]] || exit 3
if [[ -n $template ]]; then
  printf '%s\n' "${arguments[@]}" >"${BBSCAN_FAKE_LOG:?}/api-nuclei-arguments"
  if [[ ${BBSCAN_FAKE_NUCLEI_API_MODE:-success} == failure ]]; then
    exit 25
  fi
  printf 'fake Swagger discovery\n' >"$text_output"
  printf '%s\n' '{"template-id":"swagger-api","matched-at":"https://example.com/swagger.json"}' >"$jsonl_output"
else
  printf 'fake base web scan\n' >"$text_output"
  printf '%s\n' '{"template-id":"base-web"}' >"$jsonl_output"
fi
: >"$error_output"
printf 'fake report\n' >"$report_directory/REPORT"
EOF

chmod +x "$fake_path"/*

help_output=$("$bbscan" --help)
grep -Fq -- --api-surface <<<"$help_output" || { printf 'FAIL: help does not advertise API mode\n' >&2; exit 1; }
grep -Fq -- --api-include-subdomains <<<"$help_output" || { printf 'FAIL: help does not advertise API subdomain mode\n' >&2; exit 1; }
[[ $(grep -c '^  --' <<<"$help_output") -eq 10 ]] || { printf 'FAIL: help did not list ten options\n' >&2; exit 1; }

set +e
"$bbscan" --yes --api-include-subdomains example.com >"$tmpdir/subdomain-without-api.log" 2>&1
subdomain_without_api_status=$?
set -e
[[ $subdomain_without_api_status -eq 2 ]] || { printf 'FAIL: subdomain option without API mode returned %s\n' "$subdomain_without_api_status" >&2; exit 1; }
grep -Fq -- '--api-include-subdomains requires --api-surface' "$tmpdir/subdomain-without-api.log" || { printf 'FAIL: subdomain option requirement was not reported\n' >&2; exit 1; }

missing_api_path="$tmpdir/missing-api-bin"
mkdir "$missing_api_path"
for tool in subfinder getent curl naabu nuclei; do
  ln -s "$fake_path/$tool" "$missing_api_path/$tool"
done
set +e
BBSCAN_FAKE_LOG="$fake_log" PATH="$missing_api_path:/usr/bin:/bin" "$bbscan" --yes --api-surface --output "$tmpdir/missing-api" example.com >"$tmpdir/missing-api.log" 2>&1
missing_api_status=$?
set -e
[[ $missing_api_status -eq 2 ]] || { printf 'FAIL: missing API tool returned %s\n' "$missing_api_status" >&2; exit 1; }
grep -Fq 'required command not found: katana' "$tmpdir/missing-api.log" || { printf 'FAIL: missing Katana was not reported before scanning\n' >&2; exit 1; }

rm -f "$fake_log/katana-arguments" "$fake_log/gau-arguments" "$fake_log/api-nuclei-arguments"
BBSCAN_FAKE_LOG="$fake_log" PATH="$fake_path:$original_path" "$bbscan" --yes --output "$tmpdir/no-api" example.com >"$tmpdir/no-api.log" 2>&1
[[ ! -e $fake_log/katana-arguments && ! -e $fake_log/gau-arguments && ! -e $fake_log/api-nuclei-arguments ]] || { printf 'FAIL: regular bbscan invoked API tooling\n' >&2; exit 1; }

output_root="$tmpdir/output"
set +e
BBSCAN_FAKE_LOG="$fake_log" BBSCAN_FAKE_API_NO_GLOBAL_ONCE=true PATH="$fake_path:$original_path" "$bbscan" --yes --api-surface --output "$output_root" example.com >"$tmpdir/output.log" 2>&1
status=$?
set -e
if [[ $status -ne 0 ]]; then
  printf 'FAIL: expected API surface run to succeed, got %s\n' "$status" >&2
  cat "$tmpdir/output.log" >&2
  exit 1
fi

run_directory=$(find "$output_root" -mindepth 1 -maxdepth 1 -type d -print -quit)
for artifact in katana-raw.jsonl gau-raw.jsonl api-candidates.jsonl api-excluded.jsonl api-dns.jsonl api-probes.jsonl api-live-urls.txt nuclei-api-discovery.txt nuclei-api-discovery.jsonl nuclei-api-discovery-errors.log nuclei-api-discovery-report.db; do
  [[ -e $run_directory/$artifact ]] || { printf 'FAIL: missing API artifact %s\n' "$artifact" >&2; exit 1; }
done

for route in https://example.com/v1/users https://example.com/v2/search; do
  grep -Fqx -- "$route" "$run_directory/api-live-urls.txt" || { printf 'FAIL: missing accepted route %s\n' "$route" >&2; exit 1; }
done
if rg -q 'https://(api|history)[.]example[.]com' "$run_directory/api-candidates.jsonl" "$run_directory/api-live-urls.txt"; then
  printf 'FAIL: API artifacts retained subdomain candidates in exact-domain mode\n' >&2
  exit 1
fi
if rg -q 'needle|page=' "$run_directory/api-candidates.jsonl"; then
  printf 'FAIL: API candidates retained query values\n' >&2
  exit 1
fi
if ! jq -e -s 'any(.[]; .source == "gau" and .reason == "out-of-scope")' "$run_directory/api-excluded.jsonl" >/dev/null; then
  printf 'FAIL: lookalike historical URL was not excluded\n' >&2
  exit 1
fi
for expected_status in 401 405; do
  jq -e -s --argjson expected "$expected_status" 'any(.[]; .curl.response_code == $expected)' "$run_directory/api-probes.jsonl" >/dev/null || { printf 'FAIL: missing API probe status %s\n' "$expected_status" >&2; exit 1; }
done

jq -e '.api_surface.enabled == true and .api_surface.scope == "exact-domain" and .api_surface.target_urls == 2 and .api_surface.candidates == 3 and .api_surface.headless == false and .api_surface.route_scan == false and .api_surface.exit_code == 0 and .api_surface.accepted_routes == 2' "$run_directory/metadata.json" >/dev/null || { printf 'FAIL: API metadata state is incomplete\n' >&2; exit 1; }
jq -e '.api_surface.scope == "exact-domain" and .api_surface.target_urls == 2 and .api_surface.candidates == 3 and .api_surface.katana == "completed" and .api_surface.gau == "completed" and .api_surface.swagger == "completed" and .api_surface.exit_code == 0 and .api_surface.accepted_routes == 2' "$run_directory/summary.json" >/dev/null || { printf 'FAIL: API summary state is incomplete\n' >&2; exit 1; }

grep -Fq '[api] Mid-run summary: scope=exact-domain; targets=2; candidates=3; sources: katana=2 gau=3 swagger=1' "$tmpdir/output.log" || { printf 'FAIL: API mid-run summary is missing or inaccurate\n' >&2; cat "$tmpdir/output.log" >&2; exit 1; }
grep -Fq '[api] Progress: 3/3 (100%) live=2' "$tmpdir/output.log" || { printf 'FAIL: API progress completion is missing or inaccurate\n' >&2; exit 1; }

for required in -list -cs -fs -e private-ips -d 3 -ct 2m -mrs 1048576 -timeout 10 -retry 0 -dr -c 5 -p 1 -rl 5 -mdp 100 -jc -jsl -kf all -j -ob -or -nc -duc; do
  grep -Fqx -- "$required" "$fake_log/katana-arguments" || { printf 'FAIL: Katana missing %s\n' "$required" >&2; exit 1; }
done
scope_after() {
  local flag=$1
  awk -v flag="$flag" '$0 == flag {getline; print; exit}' "$fake_log/katana-arguments"
}
[[ $(scope_after -cs) == '^https?://(example[.]com)(:[0-9]{1,5})?(/|$)' ]] || { printf 'FAIL: Katana crawl scope was not restricted to the exact domain\n' >&2; exit 1; }
[[ $(scope_after -fs) == '^(example[.]com)$' ]] || { printf 'FAIL: Katana field scope was not the exact domain\n' >&2; exit 1; }
for forbidden in -hl -xhr -aff -fx -al -sr -up; do
  if grep -Fqx -- "$forbidden" "$fake_log/katana-arguments"; then
    printf 'FAIL: Katana used forbidden option %s\n' "$forbidden" >&2
    exit 1
  fi
done
for required in --json --timeout 15 --retries 0 --threads 2 example.com; do
  grep -Fqx -- "$required" "$fake_log/gau-arguments" || { printf 'FAIL: gau missing %s\n' "$required" >&2; exit 1; }
done
if grep -Fqx -- --subs "$fake_log/gau-arguments"; then
  printf 'FAIL: exact-domain API discovery invoked gau with --subs\n' >&2
  exit 1
fi
if grep -Fqx -- -severity "$fake_log/api-nuclei-arguments"; then
  printf 'FAIL: Swagger discovery inherited a severity filter\n' >&2
  exit 1
fi
grep -Fqx -- -or "$fake_log/api-nuclei-arguments" || { printf 'FAIL: Swagger discovery retained raw request/response data\n' >&2; exit 1; }
grep -Fqx -- -mt "$fake_log/api-nuclei-arguments" && grep -Fqx -- 60m "$fake_log/api-nuclei-arguments" || { printf 'FAIL: Swagger discovery lacks the standard duration cap\n' >&2; exit 1; }

subdomain_output_root="$tmpdir/include-subdomains"
set +e
BBSCAN_FAKE_LOG="$fake_log" PATH="$fake_path:$original_path" "$bbscan" --yes --api-surface --api-include-subdomains --output "$subdomain_output_root" example.com >"$tmpdir/include-subdomains.log" 2>&1
subdomain_status=$?
set -e
if [[ $subdomain_status -ne 0 ]]; then
  printf 'FAIL: expected subdomain API surface run to succeed, got %s\n' "$subdomain_status" >&2
  cat "$tmpdir/include-subdomains.log" >&2
  exit 1
fi
subdomain_run=$(find "$subdomain_output_root" -mindepth 1 -maxdepth 1 -type d -print -quit)
for route in https://api.example.com/admin https://history.example.com/v2/search; do
  grep -Fqx -- "$route" "$subdomain_run/api-live-urls.txt" || { printf 'FAIL: subdomain opt-in omitted accepted route %s\n' "$route" >&2; exit 1; }
done
jq -e '.api_surface.scope == "domain-and-subdomains" and .api_surface.target_urls == 4 and .api_surface.candidates == 5 and .api_surface.accepted_routes == 5' "$subdomain_run/summary.json" >/dev/null || { printf 'FAIL: subdomain API summary state is incomplete\n' >&2; exit 1; }
grep -Fqx -- --subs "$fake_log/gau-arguments" || { printf 'FAIL: subdomain API discovery did not invoke gau with --subs\n' >&2; exit 1; }
[[ $(scope_after -cs) == '^https?://(api[.]example[.]com|example[.]com)(:[0-9]{1,5})?(/|$)' ]] || { printf 'FAIL: subdomain Katana crawl scope was incomplete\n' >&2; exit 1; }
[[ $(scope_after -fs) == '^(api[.]example[.]com|example[.]com)$' ]] || { printf 'FAIL: subdomain Katana field scope was incomplete\n' >&2; exit 1; }

run_failed_case() {
  local label=$1 state_field=$2 environment_name=$3 environment_value=$4 failure_output failure_run failure_status
  failure_output="$tmpdir/$label"
  set +e
  export "$environment_name=$environment_value"
  BBSCAN_FAKE_LOG="$fake_log" PATH="$fake_path:$original_path" "$bbscan" --yes --api-surface --output "$failure_output" example.com >"$tmpdir/$label.log" 2>&1
  failure_status=$?
  unset "$environment_name"
  set -e
  if [[ $failure_status -ne 1 ]]; then
    printf 'FAIL: %s should return 1, got %s\n' "$label" "$failure_status" >&2
    cat "$tmpdir/$label.log" >&2
    exit 1
  fi
  failure_run=$(find "$failure_output" -mindepth 1 -maxdepth 1 -type d -print -quit)
  [[ -e $failure_run/summary.json && -e $failure_run/katana-raw.jsonl && -e $failure_run/gau-raw.jsonl ]] || { printf 'FAIL: %s did not retain partial API artifacts\n' "$label" >&2; exit 1; }
  jq -e --arg field "$state_field" '.exit_code == 1 and .api_surface.exit_code == 1 and .api_surface[$field] == "failed"' "$failure_run/summary.json" >/dev/null || { printf 'FAIL: %s did not record a failed API stage\n' "$label" >&2; exit 1; }
}

run_failed_case katana-failure katana BBSCAN_FAKE_KATANA_MODE failure
run_failed_case gau-failure gau BBSCAN_FAKE_GAU_MODE failure
run_failed_case swagger-failure swagger BBSCAN_FAKE_NUCLEI_API_MODE failure
run_failed_case malformed-katana normalizer BBSCAN_FAKE_KATANA_MODE malformed

printf 'PASS: API surface discovery preserves bounded, verified route evidence\n'
