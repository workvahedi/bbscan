#!/usr/bin/env bash
set -u

app='/home/ahvahedy/.local/bin/bbscan'
tmpdir=$(mktemp -d)
fake_path="$tmpdir/bin"
fake_log="$tmpdir/log"
original_path=$PATH
mkdir -p "$fake_path" "$fake_log"
trap 'rm -rf "$tmpdir"' EXIT

make_fake() {
  local name=$1
  shift
  printf '%s\n' '#!/usr/bin/env bash' 'set -u' "$@" >"$fake_path/$name"
  chmod +x "$fake_path/$name"
}

make_fake subfinder '
if [[ $1 == -version ]]; then printf "subfinder fake\n"; exit 0; fi
while [[ $# -gt 0 ]]; do
  if [[ $1 == -o ]]; then printf "api.example.com\n" >"$2"; exit 0; fi
  shift
done
'
make_fake getent '
[[ $1 == ahostsv4 ]] && printf "93.184.216.34 STREAM %s\n" "$2"
'
make_fake curl '
if [[ $1 == --version ]]; then printf "curl fake\n"; exit 0; fi
headers=""; url=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --dump-header) headers=$2; shift 2 ;;
    --write-out) shift 2 ;;
    --output|--resolve|--proto|--noproxy|--connect-timeout|--max-time|--max-redirs) shift 2 ;;
    http://*|https://*) url=$1; shift ;;
    *) shift ;;
  esac
done
printf "HTTP/1.1 200 Fake\r\n\r\n" >"$headers"
printf "{\"response_code\":200,\"exitcode\":0}\n"
'
make_fake naabu '
if [[ $1 == -version ]]; then printf "naabu fake\n"; exit 0; fi
while [[ $# -gt 0 ]]; do
  if [[ $1 == -o ]]; then printf "{\"ip\":\"93.184.216.34\",\"port\":443}\n" >"$2"; exit 0; fi
  shift
done
'
make_fake nuclei '
if [[ $1 == -version ]]; then printf "nuclei fake\n"; exit 0; fi
input=""; template=false
while [[ $# -gt 0 ]]; do
  case $1 in
    -l) input=$2; shift 2 ;;
    -t) template=true; shift 2 ;;
    *) shift ;;
  esac
done
if [[ $template == true ]]; then
  : >"${BBSCAN_FAKE_LOG:?}/api-nuclei-started"
elif [[ ${input##*/} == live-urls.txt && ${BBSCAN_INTERRUPT_API:-false} == true ]]; then
  : >"${BBSCAN_FAKE_LOG:?}/web-completed"
elif [[ ${input##*/} == live-urls.txt ]]; then
  : >"${BBSCAN_FAKE_LOG:?}/web-started"
  sleep 30
elif [[ ${input##*/} == open-host-ports.txt ]]; then
  : >"${BBSCAN_FAKE_LOG:?}/service-started"
fi
'
make_fake katana '
if [[ $1 == -version ]]; then printf "katana fake\n"; exit 0; fi
: >"${BBSCAN_FAKE_LOG:?}/katana-started"
sleep "${BBSCAN_FAKE_KATANA_SLEEP:-30}"
'
make_fake gau '
if [[ $1 == --version ]]; then printf "gau fake\n"; exit 0; fi
: >"${BBSCAN_FAKE_LOG:?}/gau-started"
'

run_output="$tmpdir/run-output"
BBSCAN_FAKE_LOG="$fake_log" PATH="$fake_path:$original_path" \
  setsid bash -c 'trap - INT TERM; exec "$@"' bash "$app" --yes --scan-resolved-ips --output "$tmpdir/out" example.com >"$run_output" 2>&1 &
scan_pid=$!

for _ in {1..50}; do
  [[ -e $fake_log/web-started ]] && break
  sleep 0.1
done
if [[ ! -e $fake_log/web-started ]]; then
  printf 'FAIL: web Nuclei stage did not start\n' >&2
  exit 1
fi

kill -TERM -- "-$scan_pid"
set +e
wait "$scan_pid"
status=$?
set -e

if [[ $status -ne 130 ]]; then
  printf 'FAIL: expected interruption exit 130, got %s\n' "$status" >&2
  cat "$run_output" >&2
  exit 1
fi
if [[ -e $fake_log/service-started ]]; then
  printf 'FAIL: service Nuclei started after Ctrl-C\n' >&2
  exit 1
fi

run_api_interrupt() {
  local signal=$1 api_output api_pid api_status
  api_output="$tmpdir/api-$signal-output"
  rm -f "$fake_log/katana-started" "$fake_log/gau-started" "$fake_log/api-nuclei-started"
  BBSCAN_FAKE_LOG="$fake_log" BBSCAN_INTERRUPT_API=true PATH="$fake_path:$original_path" \
    setsid env --default-signal=INT bash -c 'trap - INT TERM; exec "$@"' bash "$app" --yes --api-surface --output "$tmpdir/api-$signal" example.com >"$api_output" 2>&1 &
  api_pid=$!
  for _ in {1..50}; do
    [[ -e $fake_log/katana-started ]] && break
    sleep 0.1
  done
  if [[ ! -e $fake_log/katana-started ]]; then
    printf 'FAIL: Katana did not start before %s\n' "$signal" >&2
    cat "$api_output" >&2
    exit 1
  fi
  kill -"$signal" -- "-$api_pid"
  set +e
  wait "$api_pid"
  api_status=$?
  set -e
  if [[ $api_status -ne 130 ]]; then
    printf 'FAIL: API %s interruption returned %s\n' "$signal" "$api_status" >&2
    cat "$api_output" >&2
    exit 1
  fi
  if [[ -e $fake_log/gau-started || -e $fake_log/api-nuclei-started ]]; then
    printf 'FAIL: later API stages started after %s\n' "$signal" >&2
    exit 1
  fi
}

run_api_interrupt INT
run_api_interrupt TERM

rm -f "$fake_log/katana-started" "$fake_log/gau-started" "$fake_log/api-nuclei-started"
parent_output="$tmpdir/api-parent-term-output"
BBSCAN_FAKE_LOG="$fake_log" BBSCAN_INTERRUPT_API=true BBSCAN_FAKE_KATANA_SLEEP=8 PATH="$fake_path:$original_path" \
  setsid env --default-signal=INT bash -c 'trap - INT TERM; exec "$@"' bash "$app" --yes --api-surface --output "$tmpdir/api-parent-term" example.com >"$parent_output" 2>&1 &
parent_pid=$!
for _ in {1..50}; do
  [[ -e $fake_log/katana-started ]] && break
  sleep 0.1
done
[[ -e $fake_log/katana-started ]] || { printf 'FAIL: Katana did not start before direct TERM\n' >&2; cat "$parent_output" >&2; exit 1; }
parent_started=$(date +%s)
kill -TERM "$parent_pid"
set +e
wait "$parent_pid"
parent_status=$?
set -e
parent_elapsed=$(( $(date +%s) - parent_started ))
if [[ $parent_status -ne 130 || $parent_elapsed -ge 5 ]]; then
  printf 'FAIL: direct parent TERM returned %s after %ss\n' "$parent_status" "$parent_elapsed" >&2
  cat "$parent_output" >&2
  exit 1
fi
if [[ -e $fake_log/gau-started || -e $fake_log/api-nuclei-started ]]; then
  printf 'FAIL: later API stages started after direct parent TERM\n' >&2
  exit 1
fi
printf 'PASS: bbscan stops the complete scan on interruption\n'
