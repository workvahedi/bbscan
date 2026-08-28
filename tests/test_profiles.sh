#!/usr/bin/env bash
set -euo pipefail

source "$(cd "$(dirname "${BASH_SOURCE[0]}")/../src" && pwd)/lib.sh"

assert_array() {
  local label=$1
  shift
  local -a expected=("$@")
  if [[ ${#nuclei_profile_args[@]} -ne ${#expected[@]} ]]; then
    printf 'FAIL: %s expected %s arguments, got %s\n' "$label" "${#expected[@]}" "${#nuclei_profile_args[@]}" >&2
    exit 1
  fi
  local index
  for ((index = 0; index < ${#expected[@]}; index++)); do
    if [[ ${nuclei_profile_args[index]} != "${expected[index]}" ]]; then
      printf 'FAIL: %s argument %s expected %s, got %s\n' "$label" "$index" "${expected[index]}" "${nuclei_profile_args[index]}" >&2
      exit 1
    fi
  done
}

configure_nuclei_profile quick web
assert_array 'quick web' -as -severity critical,high -mt 15m
configure_nuclei_profile quick service
assert_array 'quick service' -severity critical,high -mt 15m

configure_nuclei_profile standard web
assert_array 'standard web' -as -severity critical,high,medium -mt 60m
configure_nuclei_profile standard service
assert_array 'standard service' -severity critical,high,medium -mt 60m

configure_nuclei_profile deep web
assert_array 'deep web'
configure_nuclei_profile deep service
assert_array 'deep service'

configure_nuclei_profile quick api
assert_array 'quick api' -mt 15m
configure_nuclei_profile standard api
assert_array 'standard api' -mt 60m
configure_nuclei_profile deep api
assert_array 'deep api'

if configure_nuclei_profile unknown web; then
  printf 'FAIL: unknown profile was accepted\n' >&2
  exit 1
fi
printf 'PASS: bbscan scan profiles\n'
