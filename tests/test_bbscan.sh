#!/usr/bin/env bash
set -u
bbscan='/home/ahvahedy/.local/bin/bbscan'
tmpdir=$(mktemp -d)
fake_path="$tmpdir/bin"
fake_log="$tmpdir/fake-log"
curl_rejection_marker="$fake_log/curl-contract-rejected"
original_path=$PATH
mkdir -p "$fake_path" "$fake_log"
trap 'rm -rf "$tmpdir"' EXIT
cat >"$fake_path/subfinder" <<'EOF'
#!/usr/bin/env bash
set -u
if [[ $# -eq 1 && $1 == -version ]]; then
  printf 'subfinder fake-1.0\n'
  exit 0
fi
: >"${BBSCAN_FAKE_LOG:?}/subfinder-invoked"
output=''
printf '%s\t' "$@" >"${BBSCAN_FAKE_LOG:?}/subfinder-command"
printf '\n' >>"${BBSCAN_FAKE_LOG:?}/subfinder-command"
while [[ $# -gt 0 ]]; do
  case $1 in
    -o) output=$2; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s\n' api.example.com WWW.Example.com. outside.example.net private.example.com ipv6.example.com multi.example.com reserved.example.com multicast.example.com mapped.example.com mapped-public.example.com >"$output"
EOF
cat >"$fake_path/getent" <<'EOF'
#!/usr/bin/env bash
set -u
[[ $1 == ahostsv4 || $1 == ahostsv6 ]] || exit 2
host=$2
if [[ $1 == ahostsv4 ]]; then
  case $host in
    example.com|api.example.com|www.example.com|multi.example.com) printf '93.184.216.34 STREAM %s\n' "$host" ;;
    private.example.com) printf '10.0.0.8 STREAM %s\n' "$host" ;;
    reserved.example.com) printf '192.0.0.8 STREAM %s\n' "$host" ;;
  esac
else
  case $host in
    ipv6.example.com|multi.example.com) printf '2001:4860:4860::8888 STREAM %s\n' "$host" ;;
    multicast.example.com) printf 'ff02::1 STREAM %s\n' "$host" ;;
    mapped.example.com) printf '::ffff:10.0.0.8 STREAM %s\n' "$host" ;;
    mapped-public.example.com) printf '::ffff:8.8.8.8 STREAM %s\n' "$host" ;;
  esac
fi
EOF
cat >"$fake_path/curl" <<'EOF'
#!/usr/bin/env bash
set -u
if [[ $# -eq 1 && $1 == --version ]]; then
  printf 'curl fake-1.0\n'
  exit 0
fi
fake_log=${BBSCAN_FAKE_LOG:?}
rejection_marker="$fake_log/curl-contract-rejected"
reject_contract() {
  local status=$1 reason=$2 marker_tmp
  marker_tmp=$(mktemp "$fake_log/.curl-contract-rejected.XXXXXX") || exit 99
  if ! printf '%s\n' "$reason" >"$marker_tmp" || ! mv -f -- "$marker_tmp" "$rejection_marker"; then
    rm -f -- "$marker_tmp"
    exit 99
  fi
  exit "$status"
}
headers=''; output=''; request_value=''; url=''; resolve_value=''; proto=''; noproxy=''
connect_timeout=''; max_time=''; max_redirs=''; range=''; max_filesize=''; write_out=''
head_count=0; request_count=0; url_count=0; resolve_count=0; range_count=0
max_filesize_count=0; dump_header_count=0; output_count=0; write_out_count=0
silent=false; show_error=false; globoff=false; disallow_username=false
printf '%s\t' "$@" >>"$fake_log/curl-commands.log"
printf '\n' >>"$fake_log/curl-commands.log"
[[ $# -gt 0 ]] || reject_contract 90 'first argument must be -q'
[[ $1 == -q ]] || reject_contract 90 'first argument must be -q'
shift
while [[ $# -gt 0 ]]; do
  case $1 in
    --dump-header) [[ $# -ge 2 ]] || reject_contract 97 'missing --dump-header value'; dump_header_count=$((dump_header_count + 1)); headers=$2; shift 2 ;;
    --output) [[ $# -ge 2 ]] || reject_contract 97 'missing --output value'; output_count=$((output_count + 1)); output=$2; shift 2 ;;
    --head) head_count=$((head_count + 1)); shift ;;
    --request) [[ $# -ge 2 ]] || reject_contract 97 'missing --request value'; request_count=$((request_count + 1)); request_value=$2; shift 2 ;;
    --write-out) [[ $# -ge 2 ]] || reject_contract 97 'missing --write-out value'; write_out_count=$((write_out_count + 1)); write_out=$2; shift 2 ;;
    --silent) silent=true; shift ;;
    --show-error) show_error=true; shift ;;
    --globoff) globoff=true; shift ;;
    --disallow-username-in-url) disallow_username=true; shift ;;
    --proto) [[ $# -ge 2 ]] || reject_contract 97 'missing --proto value'; proto=$2; shift 2 ;;
    --noproxy) [[ $# -ge 2 ]] || reject_contract 97 'missing --noproxy value'; noproxy=$2; shift 2 ;;
    --connect-timeout) [[ $# -ge 2 ]] || reject_contract 97 'missing --connect-timeout value'; connect_timeout=$2; shift 2 ;;
    --max-time) [[ $# -ge 2 ]] || reject_contract 97 'missing --max-time value'; max_time=$2; shift 2 ;;
    --max-redirs) [[ $# -ge 2 ]] || reject_contract 97 'missing --max-redirs value'; max_redirs=$2; shift 2 ;;
    --range) [[ $# -ge 2 ]] || reject_contract 97 'missing --range value'; range_count=$((range_count + 1)); range=$2; shift 2 ;;
    --max-filesize) [[ $# -ge 2 ]] || reject_contract 97 'missing --max-filesize value'; max_filesize_count=$((max_filesize_count + 1)); max_filesize=$2; shift 2 ;;
    --resolve) [[ $# -ge 2 ]] || reject_contract 97 'missing --resolve value'; resolve_count=$((resolve_count + 1)); resolve_value=$2; shift 2 ;;
    -k|-L) reject_contract 91 "forbidden option: $1" ;;
    http://*|https://*) url_count=$((url_count + 1)); url=$1; shift ;;
    *) reject_contract 98 "unexpected argument: $1" ;;
  esac
done
[[ $url_count -eq 1 ]] || reject_contract 92 'exactly one URL is required'
if [[ $url == https://* ]]; then port=443; else port=80; fi
host=${url#*://}
case $host in
  example.com|api.example.com|www.example.com) expected_addresses='93.184.216.34' ;;
  ipv6.example.com) expected_addresses='[2001:4860:4860::8888]' ;;
  multi.example.com) expected_addresses='93.184.216.34,[2001:4860:4860::8888]' ;;
  *) reject_contract 92 "unexpected host: $host" ;;
esac
[[ $proto == '=http,https' && $noproxy == '*' && $connect_timeout == 5 && $max_time == 10 && $max_redirs == 0 ]] || reject_contract 93 'common Curl contract mismatch'
[[ $silent == true && $show_error == true && $globoff == true && $disallow_username == true ]] || reject_contract 96 'required Curl flag missing'
[[ $resolve_count -eq 1 && $resolve_value == "$host:$port:$expected_addresses" ]] || reject_contract 94 'resolve contract mismatch'
if [[ $head_count -eq 1 && $request_count -eq 0 && $range_count -eq 0 && $max_filesize_count -eq 0 && $dump_header_count -eq 1 && -n $headers && $output_count -eq 1 && $output == /dev/null && $write_out_count -eq 1 && $write_out == '%{json}\n' ]]; then
  method='HEAD'
elif [[ $head_count -eq 0 && $request_count -eq 1 && $request_value == GET && $dump_header_count -eq 0 && $write_out_count -eq 0 && $output_count -eq 1 && -n $output && $output != /dev/null && $range_count -eq 1 && $range == 0-262143 && $max_filesize_count -eq 1 && $max_filesize == 262144 ]]; then
  method='GET'
else
  reject_contract 95 'HEAD/GET method contract mismatch'
fi
case $url in
  https://api.example.com) code=200 ;;
  http://www.example.com) code=301 ;;
  *) code=404 ;;
esac
if [[ $method == HEAD && $url == https://api.example.com ]]; then
  case ${BBSCAN_FAKE_CURL_HEAD_EVIDENCE:-valid} in
    malformed) printf 'not-json\n'; exit 0 ;;
    mismatch) printf '{"url_effective":"%s","response_code":200,"exitcode":0}\n' "$url"; exit 28 ;;
  esac
elif [[ $method == HEAD && $url == https://ipv6.example.com ]]; then
  printf '{"url_effective":"%s","response_code":0,"exitcode":28}\n' "$url"
  exit 28
fi
if [[ $method == GET && ${BBSCAN_FAKE_CURL_FAIL_GET:-0} == 1 && $url == https://api.example.com ]]; then
  printf 'partial body for %s\n' "$url" >"$output"
  exit 28
elif [[ $method == GET ]]; then
  printf 'body for %s\n' "$url" >"$output"
else
  printf 'HTTP/1.1 %s Fake\r\n\r\n' "$code" >"$headers"
  printf '{"url_effective":"%s","response_code":%s,"exitcode":0}\n' "$url" "$code"
fi
EOF
cat >"$fake_path/naabu" <<'EOF'
#!/usr/bin/env bash
set -u
if [[ $# -eq 1 && $1 == -version ]]; then
  printf 'naabu fake-1.0\n'
  exit 0
fi
fake_log=${BBSCAN_FAKE_LOG:?}
reject_contract() {
  printf '%s\n' "$1" >"$fake_log/naabu-contract-rejected"
  exit 90
}
: >"$fake_log/naabu-invoked"
printf '%s\t' "$@" >"$fake_log/naabu-command"
printf '\n' >>"$fake_log/naabu-command"
input=''; output=''
expected=(
  -l __INPUT__ -top-ports __PORTS__ -json -silent -nc -rate 100
  -timeout 3s -retries 1 -verify -o __OUTPUT__
)
actual=("$@")
[[ ${#actual[@]} -eq ${#expected[@]} ]] || reject_contract 'wrong argument count'
input=${actual[1]:-}
ports=${actual[3]:-}
output=${actual[15]:-}
[[ -n $input && -n $output ]] || reject_contract 'missing input or output'
expected[1]=$input
expected[3]=$ports
expected[15]=$output
for ((index = 0; index < ${#expected[@]}; index++)); do
  [[ ${actual[index]} == "${expected[index]}" ]] || reject_contract "argument mismatch at $index: ${actual[index]}"
done
[[ -f $input ]] || reject_contract 'input file missing'
while IFS= read -r target; do
  case $target in
    93.184.216.34|2001:4860:4860::8888) ;;
    *[!0-9a-fA-F:.]*) reject_contract "hostname supplied: $target" ;;
    *) reject_contract "non-global fixture address supplied: $target" ;;
  esac
done <"$input"
cat >"$output" <<'RESULTS'
{"ip":"93.184.216.34","port":8443,"protocol":"tcp"}
{"ip":"10.0.0.8","port":443,"protocol":"tcp"}
RESULTS
EOF
cat >"$fake_path/nuclei" <<'EOF'
#!/usr/bin/env bash
set -u
if [[ $# -eq 1 && $1 == -version ]]; then
  printf 'nuclei fake-1.0\n'
  exit 0
fi
fake_log=${BBSCAN_FAKE_LOG:?}
reject_contract() {
  printf '%s\n' "$1" >"$fake_log/nuclei-contract-rejected"
  exit 91
}
: >"$fake_log/nuclei-invoked"
printf '%s\t' "$@" >>"$fake_log/nuclei-commands.log"
printf '\n' >>"$fake_log/nuclei-commands.log"
input=''; text_output=''; jsonl_output=''; errors_output=''; database_output=''
protocol_type=''; image_mode=''; excluded_tags=''
timeout=''; retries=''; rate_limit=''; concurrency=''; bulk_size=''; payload_concurrency=''; stats_interval=''
protocol_type_count=0
no_stdin=0; list_network_addresses=0; disable_redirects=0; no_interactsh=0
disable_unsigned=0; stats=0; no_color=0; disable_update_check=0
while [[ $# -gt 0 ]]; do
  case $1 in
    -im) image_mode=${2:-}; shift 2 ;;
    -l) input=${2:-}; shift 2 ;;
    -o) text_output=${2:-}; shift 2 ;;
    -jle) jsonl_output=${2:-}; shift 2 ;;
    -elog) errors_output=${2:-}; shift 2 ;;
    -rdb) database_output=${2:-}; shift 2 ;;
    -pt) protocol_type_count=$((protocol_type_count + 1)); protocol_type=${2:-}; shift 2 ;;
    -etags) excluded_tags=${2:-}; shift 2 ;;
    -timeout) timeout=${2:-}; shift 2 ;;
    -retries) retries=${2:-}; shift 2 ;;
    -rl) rate_limit=${2:-}; shift 2 ;;
    -c) concurrency=${2:-}; shift 2 ;;
    -bs) bulk_size=${2:-}; shift 2 ;;
    -prc) payload_concurrency=${2:-}; shift 2 ;;
    -as) shift ;;
    -severity|-mt) shift 2 ;;
    -si) stats_interval=${2:-}; shift 2 ;;
    -no-stdin) no_stdin=$((no_stdin + 1)); shift ;;
    -lna) list_network_addresses=$((list_network_addresses + 1)); shift ;;
    -dr) disable_redirects=$((disable_redirects + 1)); shift ;;
    -ni) no_interactsh=$((no_interactsh + 1)); shift ;;
    -dut) disable_unsigned=$((disable_unsigned + 1)); shift ;;
    -stats) stats=$((stats + 1)); shift ;;
    -nc) no_color=$((no_color + 1)); shift ;;
    -duc) disable_update_check=$((disable_update_check + 1)); shift ;;
    -fr|-fhr|-dast|-code|-headless|-file|-sresp|-iserver|-itoken|-interactions-*) reject_contract "prohibited option: $1" ;;
    *) reject_contract "unexpected argument: $1" ;;
  esac
done
[[ $image_mode == list ]] || reject_contract 'missing -im list'
[[ $no_stdin -eq 1 && $list_network_addresses -eq 1 && $disable_redirects -eq 1 && $no_interactsh -eq 1 && $disable_unsigned -eq 1 ]] || reject_contract 'missing common isolation option'
[[ $excluded_tags == intrusive,fuzzing,ddos,dos ]] || reject_contract 'wrong excluded tags'
[[ $timeout == 10 && $retries == 0 && $rate_limit == 25 && $concurrency == 10 && $bulk_size == 10 && $payload_concurrency == 10 ]] || reject_contract 'wrong execution bounds'
[[ $stats -eq 1 && $stats_interval == 5 && $no_color -eq 1 && $disable_update_check -eq 1 ]] || reject_contract 'missing visibility/update option'
[[ -n $input && -n $text_output && -n $jsonl_output && -n $errors_output && -d $database_output ]] || reject_contract 'missing artifact path or report directory'
[[ $protocol_type_count -eq 1 ]] || reject_contract 'exactly one protocol type is required'
case ${input##*/} in
  live-urls.txt)
    mode=web
    [[ $protocol_type == http,ssl ]] || reject_contract 'wrong web protocol type'
    finding=web-finding
    ;;
  open-host-ports.txt)
    mode=service
    [[ $protocol_type == tcp,ssl ]] || reject_contract 'wrong service protocol type'
    finding=service-finding
    ;;
  *) reject_contract "wrong input file: $input" ;;
esac
[[ -s $input ]] || reject_contract 'input file is empty'
printf 'fake %s finding\n' "$mode" | tee "$text_output"
printf '{"template-id":"%s","type":"%s"}\n' "$finding" "$mode" >"$jsonl_output"
: >"$errors_output"
printf 'fake report database for %s\n' "$mode" >"$database_output/REPORT"
if [[ $mode == web && ${BBSCAN_FAKE_NUCLEI_FAIL_WEB:-0} == 1 ]]; then
  printf 'fake web Nuclei failure\n' >&2
  exit 23
fi
EOF
chmod +x "$fake_path"/*
failures=0
set +e
BBSCAN_FAKE_LOG="$fake_log" "$fake_path/curl" -q --head --request POST --silent --show-error --globoff --disallow-username-in-url --proto '=http,https' --noproxy '*' --connect-timeout 5 --max-time 10 --max-redirs 0 --resolve 'api.example.com:443:93.184.216.34' --dump-header "$tmpdir/oracle.headers" --output /dev/null --write-out '%{json}\n' https://api.example.com >/dev/null
oracle_status=$?
set -e
if [[ $oracle_status -eq 0 ]]; then
  printf 'FAIL: fake curl accepted a non-GET --request value\n' >&2
  failures=$((failures + 1))
fi
if [[ ! -s $curl_rejection_marker ]]; then
  printf 'FAIL: fake curl rejection did not write its contract marker\n' >&2
  failures=$((failures + 1))
fi
rm -f "$curl_rejection_marker"
run_bbscan() {
  BBSCAN_FAKE_LOG="$fake_log" PATH="$fake_path:$original_path" "$bbscan" "$@" >"$tmpdir/output" 2>&1
}
expect_exit() {
  local expected=$1
  shift
  local status
  set +e
  run_bbscan "$@"
  status=$?
  set -e
  if [[ $status -ne $expected ]]; then
    printf 'FAIL: expected exit %s, got %s: %s\n' "$expected" "$status" "$*" >&2
    cat "$tmpdir/output" >&2
    failures=$((failures + 1))
  fi
}
assert_file_contains() { if ! grep -Fqx -- "$2" "$1"; then printf 'FAIL: %s missing line %s\n' "$1" "$2" >&2; failures=$((failures + 1)); fi; }
assert_file_not_contains() { if grep -Fqx -- "$2" "$1"; then printf 'FAIL: %s unexpectedly contains line %s\n' "$1" "$2" >&2; failures=$((failures + 1)); fi; }
assert_line_count() { local actual; if [[ ! -f $1 ]]; then printf 'FAIL: cannot count missing file %s\n' "$1" >&2; failures=$((failures + 1)); return; fi; actual=$(wc -l <"$1"); if [[ $actual -ne $2 ]]; then printf 'FAIL: %s expected %s lines, got %s\n' "$1" "$2" "$actual" >&2; failures=$((failures + 1)); fi; }
assert_file_exists() { if [[ ! -e $1 ]]; then printf 'FAIL: expected artifact %s\n' "$1" >&2; failures=$((failures + 1)); fi; }
assert_file_absent() { if [[ -e $1 ]]; then printf 'FAIL: %s unexpectedly exists\n' "$1" >&2; failures=$((failures + 1)); fi; }
assert_no_marker() { if [[ -e $1 ]]; then printf 'FAIL: unexpected command marker %s\n' "$1" >&2; failures=$((failures + 1)); fi; }
assert_dns_record() { if ! jq -e -s --arg host "$2" --arg address "$3" 'any(.[]; .host == $host and (.addresses | index($address)))' "$1" >/dev/null; then printf 'FAIL: DNS record %s does not contain %s / %s\n' "$1" "$2" "$3" >&2; failures=$((failures + 1)); fi; }
assert_json_value() { local actual; actual=$(jq -r "$2" "$1" 2>/dev/null) || actual='__INVALID_JSON__'; if [[ $actual != "$3" ]]; then printf 'FAIL: %s %s expected %s, got %s\n' "$1" "$2" "$3" "$actual" >&2; failures=$((failures + 1)); fi; }
assert_probe_evidence_failure() {
  local mode=$1 reason=$2 evidence_out evidence_run digest; evidence_out="$tmpdir/evidence-$1"
  export BBSCAN_FAKE_CURL_HEAD_EVIDENCE=$mode; expect_exit 1 --yes --save-bodies --output "$evidence_out" example.com; unset BBSCAN_FAKE_CURL_HEAD_EVIDENCE
  evidence_run=$(find "$evidence_out" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true); assert_json_value "$evidence_run/summary.json" '.exit_code' '1'
  assert_file_not_contains "$evidence_run/live-urls.txt" 'https://api.example.com'
  digest=$(printf '%s' 'https://api.example.com' | sha256sum | awk '{print $1}'); assert_file_absent "$evidence_run/bodies/$digest.body"
  if ! jq -e -s --arg reason "$reason" 'any(.[]; .url == "https://api.example.com" and .evidence_error == $reason)' "$evidence_run/probe-results.jsonl" >/dev/null; then printf 'FAIL: %s evidence failure was not recorded\n' "$mode" >&2; failures=$((failures + 1)); fi
  if ! grep -Fq -- "bbscan: probe evidence invalid for https://api.example.com: $reason" "$tmpdir/output"; then printf 'FAIL: %s evidence failure was not visible\n' "$mode" >&2; failures=$((failures + 1)); fi
}
expect_exit 0 --help
for required_text in DOMAIN --yes --output --ports --all-ports --profile --save-bodies --scan-resolved-ips --api-surface --api-include-subdomains; do
  if ! grep -Fq -- "$required_text" "$tmpdir/output"; then printf 'FAIL: help missing %s\n' "$required_text" >&2; failures=$((failures + 1)); fi
done
if [[ $(grep -c '^  --' "$tmpdir/output") -ne 10 ]]; then printf 'FAIL: help did not list exactly ten options\n' >&2; failures=$((failures + 1)); fi
for invalid_domain in 'https://example.com' '127.0.0.1' '127.1' '0177.0.0.1' '1.2.3' '0x7f.0.0.1' '0x7f.0x0.0x0.0x1' 'example.com:443' '*.example.com' 'example.com/path' '.example.com' 'example.com.' 'example..com' '-example.com' 'example-.com' 'localhost' 'bad domain.com' ''; do
  expect_exit 2 --yes "$invalid_domain"
  assert_no_marker "$fake_log/subfinder-invoked"
done
expect_exit 2 --yes example.com --ports 42
assert_no_marker "$fake_log/subfinder-invoked"
expect_exit 2 --unknown example.com
assert_no_marker "$fake_log/subfinder-invoked"
set +e
printf 'no\n' | BBSCAN_FAKE_LOG="$fake_log" PATH="$fake_path:$original_path" "$bbscan" example.com >"$tmpdir/output" 2>&1
status=$?
set -e
if [[ $status -ne 2 ]]; then printf 'FAIL: decline should exit 2, got %s\n' "$status" >&2; failures=$((failures + 1)); fi
assert_no_marker "$fake_log/subfinder-invoked"
web_only_out="$tmpdir/web-only-out"
expect_exit 0 --yes --output "$web_only_out" example.com
web_only_run=$(find "$web_only_out" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true)
assert_no_marker "$fake_log/naabu-invoked"
assert_json_value "$web_only_run/metadata.json" '.scan_resolved_ips' 'false'
assert_json_value "$web_only_run/summary.json" '.port_scan' 'skipped-no-ip-authorization'
assert_json_value "$web_only_run/summary.json" '.service_scan' 'skipped-no-ip-authorization'
assert_json_value "$web_only_run/summary.json" '.port_targets' '0'
assert_file_contains "$web_only_run/nuclei-web.jsonl" '{"template-id":"web-finding","type":"web"}'
assert_line_count "$web_only_run/nuclei-service.jsonl" 0
for skip_message in '[3/5] Discovering open TCP ports (skipped: --scan-resolved-ips not enabled)' '[5/5] Scanning discovered network services with Nuclei (skipped: --scan-resolved-ips not enabled)'; do
  if ! grep -Fq -- "$skip_message" "$tmpdir/output"; then printf 'FAIL: missing opt-in skip message %s\n' "$skip_message" >&2; failures=$((failures + 1)); fi
done
rm -f "$fake_log/nuclei-invoked" "$fake_log/nuclei-commands.log"
out="$tmpdir/out"
expect_exit 0 --yes --scan-resolved-ips --output "$out" example.com
assert_no_marker "$curl_rejection_marker"
if ! grep -Fq 'port profile: 1000' "$tmpdir/output"; then printf 'FAIL: default port profile was not represented as 1000\n' >&2; failures=$((failures + 1)); fi
run=$(find "$out" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true)
if [[ -z $run ]]; then
  printf 'FAIL: no run directory was created\n' >&2
  failures=$((failures + 1))
else
  assert_file_contains "$run/subdomains.txt" 'api.example.com'
  assert_file_contains "$run/subdomains.txt" 'www.example.com'
  assert_file_contains "$run/subdomains.txt" 'ipv6.example.com'
  assert_file_contains "$run/subdomains.txt" 'multi.example.com'
  assert_file_not_contains "$run/subdomains.txt" 'outside.example.net'
  assert_file_not_contains "$run/subdomains.txt" 'private.example.com'
  assert_file_not_contains "$run/subdomains.txt" 'reserved.example.com'
  assert_file_not_contains "$run/subdomains.txt" 'multicast.example.com'
  assert_file_not_contains "$run/subdomains.txt" 'mapped.example.com'
  assert_file_not_contains "$run/subdomains.txt" 'mapped-public.example.com'
  assert_line_count "$run/probe-results.jsonl" 10
  assert_file_contains "$run/live-urls.txt" 'https://api.example.com'
  assert_file_contains "$run/live-urls.txt" 'http://www.example.com'
  assert_line_count "$run/live-urls.txt" 2
  assert_file_contains "$run/port-targets.txt" '93.184.216.34'
  assert_file_contains "$run/port-targets.txt" '2001:4860:4860::8888'
  assert_line_count "$run/port-targets.txt" 2
  assert_file_contains "$run/open-host-ports.txt" '93.184.216.34:8443'
  assert_line_count "$run/open-host-ports.txt" 1
  if ! jq -e -s 'any(.[]; .ip == "10.0.0.8" and .port == 443)' "$run/excluded-ports.jsonl" >/dev/null; then
    printf 'FAIL: invalid/private Naabu result was not recorded in excluded-ports.jsonl\n' >&2
    failures=$((failures + 1))
  fi
  assert_file_contains "$run/nuclei-web.jsonl" '{"template-id":"web-finding","type":"web"}'
  assert_file_contains "$run/nuclei-service.jsonl" '{"template-id":"service-finding","type":"service"}'
  for artifact in metadata.json summary.json open-ports.jsonl excluded-ports.jsonl nuclei-web.txt nuclei-web.jsonl nuclei-web-errors.log nuclei-web-report.db nuclei-service.txt nuclei-service.jsonl nuclei-service-errors.log nuclei-service-report.db; do
    assert_file_exists "$run/$artifact"
  done
  if ! jq -e . "$run/metadata.json" >/dev/null 2>&1; then printf 'FAIL: metadata.json is not valid JSON\n' >&2; failures=$((failures + 1)); fi
  if ! jq -e . "$run/summary.json" >/dev/null 2>&1; then printf 'FAIL: summary.json is not valid JSON\n' >&2; failures=$((failures + 1)); fi
  assert_json_value "$run/metadata.json" '.domain' 'example.com'
  assert_json_value "$run/metadata.json" '.ports' '1000'
  assert_json_value "$run/metadata.json" '.save_bodies' 'false'
  assert_json_value "$run/metadata.json" '.authorized' 'true'
  assert_json_value "$run/metadata.json" '.scan_resolved_ips' 'true'
  assert_json_value "$run/metadata.json" '.versions.subfinder' 'subfinder fake-1.0'
  assert_json_value "$run/metadata.json" '.versions.curl' 'curl fake-1.0'
  assert_json_value "$run/metadata.json" '.versions.naabu' 'naabu fake-1.0'
  assert_json_value "$run/metadata.json" '.versions.nuclei' 'nuclei fake-1.0'
  assert_json_value "$run/summary.json" '.subdomains' '5'
  assert_json_value "$run/summary.json" '.probe_attempts' '10'
  assert_json_value "$run/summary.json" '.live_urls' '2'
  assert_json_value "$run/summary.json" '.port_targets' '2'
  assert_json_value "$run/summary.json" '.open_ports' '1'
  assert_json_value "$run/summary.json" '.port_scan' 'completed'
  assert_json_value "$run/summary.json" '.web_scan' 'completed'
  assert_json_value "$run/summary.json" '.service_scan' 'completed'
  assert_json_value "$run/summary.json" '.exit_code' '0'
  if ! jq -e -s 'any(.[]; .url == "https://ipv6.example.com" and .curl_process_exit == 28 and .curl.exitcode == 28 and (.evidence_error | not))' "$run/probe-results.jsonl" >/dev/null; then printf 'FAIL: consistent Curl timeout was not retained as a nonfatal miss\n' >&2; failures=$((failures + 1)); fi
  assert_file_absent "$run/bodies"
  while IFS= read -r dns_record; do
    if ! jq -e . >/dev/null <<<"$dns_record"; then printf 'FAIL: invalid DNS JSONL record %s\n' "$dns_record" >&2; failures=$((failures + 1)); fi
  done <"$run/dns.jsonl"
  assert_dns_record "$run/dns.jsonl" 'api.example.com' '93.184.216.34'
  assert_dns_record "$run/dns.jsonl" 'ipv6.example.com' '2001:4860:4860::8888'
  for excluded_host in private.example.com reserved.example.com multicast.example.com mapped.example.com mapped-public.example.com; do
    if ! jq -e -s --arg host "$excluded_host" 'any(.[]; .host == $host and .reason == "no-global-address")' "$run/excluded-hosts.jsonl" >/dev/null; then printf 'FAIL: missing no-global-address exclusion for %s\n' "$excluded_host" >&2; failures=$((failures + 1)); fi
  done
fi
assert_no_marker "$fake_log/naabu-contract-rejected"
assert_no_marker "$fake_log/nuclei-contract-rejected"
for progress in '[1/5] Enumerating subdomains' '[2/5] Probing HTTP(S) endpoints' '10/10' '[3/5] Discovering open TCP ports' '[4/5] Scanning HTTP(S) targets with Nuclei' '[5/5] Scanning discovered network services with Nuclei' 'fake web finding' 'fake service finding' 'bbscan: complete'; do
  if ! grep -Fq -- "$progress" "$tmpdir/output"; then printf 'FAIL: progress output missing %s\n' "$progress" >&2; failures=$((failures + 1)); fi
done
if ! grep -Fqx -- $'-d\texample.com\t-silent\t-nc\t-duc\t-timeout\t10\t-max-time\t10\t-rl\t10' <(cut -f1-11 "$fake_log/subfinder-command") 2>/dev/null; then
  printf 'FAIL: subfinder command did not use the exact passive contract\n' >&2
  failures=$((failures + 1))
fi
if ! awk -F '\t' '$12 == "-o" && $13 != "" { found = 1 } END { exit !found }' "$fake_log/subfinder-command"; then
  printf 'FAIL: subfinder command did not provide an output file\n' >&2
  failures=$((failures + 1))
fi
if grep -Fq -- $'\t-all\t' "$fake_log/subfinder-command"; then printf 'FAIL: subfinder used -all\n' >&2; failures=$((failures + 1)); fi
if awk -F '\t' '$1 != "-q" { exit 1 }' "$fake_log/curl-commands.log"; then :; else printf 'FAIL: curl did not use -q as its first argument\n' >&2; failures=$((failures + 1)); fi
for curl_flag in $'\t--head\t' $'\t--proto\t=http,https\t' $'\t--noproxy\t*\t' $'\t--connect-timeout\t5\t' $'\t--max-time\t10\t' $'\t--max-redirs\t0\t' $'\t--resolve\t'; do
  if ! grep -Fq -- "$curl_flag" "$fake_log/curl-commands.log"; then printf 'FAIL: curl command missing contract flag %s\n' "$curl_flag" >&2; failures=$((failures + 1)); fi
done
if grep -Eq $'\t(-k|-L)\t' "$fake_log/curl-commands.log"; then printf 'FAIL: curl used forbidden -k or -L\n' >&2; failures=$((failures + 1)); fi
if ! grep -Fq -- $'\t--resolve\tipv6.example.com:443:[2001:4860:4860::8888]\t' "$fake_log/curl-commands.log"; then printf 'FAIL: public IPv6 target was not pinned for HTTPS\n' >&2; failures=$((failures + 1)); fi
if ! grep -Fq -- $'\t--resolve\tmulti.example.com:443:93.184.216.34,[2001:4860:4860::8888]\t' "$fake_log/curl-commands.log"; then printf 'FAIL: dual-stack target was not pinned in one portable resolve entry\n' >&2; failures=$((failures + 1)); fi
for prohibited_host in private.example.com reserved.example.com multicast.example.com mapped.example.com mapped-public.example.com; do
  if grep -Fq -- "$prohibited_host" "$fake_log/curl-commands.log"; then printf 'FAIL: curl targeted non-global host %s\n' "$prohibited_host" >&2; failures=$((failures + 1)); fi
done
bodies_out="$tmpdir/bodies-out"
expect_exit 0 --yes --save-bodies --output "$bodies_out" example.com
assert_no_marker "$curl_rejection_marker"
bodies_run=$(find "$bodies_out" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true)
if [[ -z $bodies_run || ! -d $bodies_run/bodies ]]; then
  printf 'FAIL: save-bodies did not create bodies directory\n' >&2
  failures=$((failures + 1))
else
  mapfile -t body_files < <(find "$bodies_run/bodies" -maxdepth 1 -type f -name '*.body' -print)
  if [[ ${#body_files[@]} -ne 2 ]]; then
    printf 'FAIL: save-bodies expected exactly two stored bodies\n' >&2
    failures=$((failures + 1))
  fi
  for body_file in "${body_files[@]}"; do
    if [[ ! -s $body_file ]]; then
      printf 'FAIL: saved body is empty: %s\n' "$body_file" >&2
      failures=$((failures + 1))
    fi
  done
fi
failed_bodies_out="$tmpdir/failed-bodies-out"
export BBSCAN_FAKE_CURL_FAIL_GET=1
expect_exit 1 --yes --save-bodies --output "$failed_bodies_out" example.com
unset BBSCAN_FAKE_CURL_FAIL_GET
failed_bodies_run=$(find "$failed_bodies_out" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true)
failed_body_digest=$(printf '%s' 'https://api.example.com' | sha256sum | awk '{print $1}')
assert_file_absent "$failed_bodies_run/bodies/$failed_body_digest.body"
if find "$failed_bodies_run/bodies" -type f -name '*.download' -print -quit | grep -q .; then printf 'FAIL: failed body download left a temporary file\n' >&2; failures=$((failures + 1)); fi
assert_json_value "$failed_bodies_run/summary.json" '.exit_code' '1'
if ! grep -Fq -- 'bbscan: body download failed for https://api.example.com with exit 28' "$tmpdir/output"; then printf 'FAIL: body download failure was not visible\n' >&2; failures=$((failures + 1)); fi
assert_probe_evidence_failure malformed 'malformed-or-non-object-curl-json'
assert_probe_evidence_failure mismatch 'curl-exitcode-mismatch'
failure_out="$tmpdir/failure-out"
export BBSCAN_FAKE_NUCLEI_FAIL_WEB=1
expect_exit 1 --yes --scan-resolved-ips --output "$failure_out" example.com
unset BBSCAN_FAKE_NUCLEI_FAIL_WEB
assert_no_marker "$fake_log/naabu-contract-rejected"
assert_no_marker "$fake_log/nuclei-contract-rejected"
failure_run=$(find "$failure_out" -mindepth 1 -maxdepth 1 -type d -print -quit 2>/dev/null || true)
if [[ -z $failure_run ]]; then
  printf 'FAIL: no failed-scan run directory was created\n' >&2
  failures=$((failures + 1))
else
  assert_file_contains "$failure_run/nuclei-web.jsonl" '{"template-id":"web-finding","type":"web"}'
  assert_file_contains "$failure_run/nuclei-service.jsonl" '{"template-id":"service-finding","type":"service"}'
  assert_file_exists "$failure_run/summary.json"
  assert_json_value "$failure_run/summary.json" '.web_scan' 'failed'
  assert_json_value "$failure_run/summary.json" '.service_scan' 'completed'
  assert_json_value "$failure_run/summary.json" '.exit_code' '1'
fi
if ! grep -Fq -- 'bbscan: completed with scan errors' "$tmpdir/output"; then
  printf 'FAIL: failed scan did not emit its final completion line\n' >&2
  failures=$((failures + 1))
fi
if [[ $failures -gt 0 ]]; then printf '%s bbscan test assertion(s) failed\n' "$failures" >&2; exit 1; fi
printf 'PASS: bbscan CLI validation, scoped enumeration, HTTP probing, port discovery, and Nuclei scans\n'
