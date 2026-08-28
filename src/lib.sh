#!/usr/bin/env bash

bbscan_active_child_pid=''

interrupted() {
  if [[ -n ${bbscan_active_child_pid:-} ]]; then
    kill -TERM "$bbscan_active_child_pid" 2>/dev/null || true
    wait "$bbscan_active_child_pid" 2>/dev/null || true
    bbscan_active_child_pid=''
  fi
  printf 'bbscan: interrupted; partial artifacts retained\n' >&2
  exit 130
}

run_interruptible_command() {
  "$@" &
  bbscan_active_child_pid=$!
  wait "$bbscan_active_child_pid"
  local status=$?
  bbscan_active_child_pid=''
  return "$status"
}

valid_domain() {
  local domain=$1 label
  [[ -n $domain && ${#domain} -le 253 && $domain == *.* ]] || return 1
  [[ $domain != .* && $domain != *. && $domain =~ ^[a-z0-9.-]+$ ]] || return 1
  [[ ! $domain =~ ^((0x[0-9a-f]+|[0-9]+)\.)+(0x[0-9a-f]+|[0-9]+)$ ]] || return 1
  local labels=()
  IFS='.' read -r -a labels <<< "$domain"
  for label in "${labels[@]}"; do
    [[ -n $label && ${#label} -le 63 && $label != -* && $label != *- ]] || return 1
  done
}

tool_version() {
  local command_name=$1 version_flag=$2 version
  version=$("$command_name" "$version_flag" 2>&1 | sed -n '1p')
  printf '%s' "${version:-unknown}"
}

vetted_global_addresses() {
  python3 -c '
import ipaddress
import sys

accepted = []
for raw_address in sys.stdin:
    try:
        address = ipaddress.ip_address(raw_address.strip())
    except ValueError:
        continue
    if (address.is_multicast or address.is_unspecified or address.is_loopback
            or address.is_link_local or address.is_private or address.is_reserved):
        continue
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        continue
    if address.is_global:
        accepted.append(address)
for address in sorted(accepted, key=lambda item: (item.version, int(item))):
    print(address.compressed)
 '
}

build_resolve_args() {
  local host=$1 port=$2 addresses_csv=$3 address joined
  local -a addresses formatted
  IFS=, read -r -a addresses <<<"$addresses_csv"
  formatted=()
  for address in "${addresses[@]}"; do
    if [[ $address == *:* ]]; then
      formatted+=("[$address]")
    else
      formatted+=("$address")
    fi
  done
  joined=$(IFS=,; printf '%s' "${formatted[*]}")
  resolve_args=(--resolve "$host:$port:$joined")
}

api_swagger_template_path() {
  printf '%s\n' "${HOME}/nuclei-templates/http/exposures/apis/swagger-api.yaml"
}

verify_api_swagger_template() {
  local template_path=$1 actual_digest
  [[ -f $template_path ]] || return 1
  actual_digest=$(sha256sum "$template_path" | awk '{print $1}') || return 1
  [[ $actual_digest == cec7f8c8ec22fb44852701c360c960e1c71ee8292f197750a34eb1408ae5a911 ]]
}

declare -a nuclei_profile_args=()

configure_nuclei_profile() {
  local profile=$1 scan_kind=$2
  nuclei_profile_args=()
  case "$profile:$scan_kind" in
    quick:web) nuclei_profile_args=(-as -severity critical,high -mt 15m) ;;
    quick:service) nuclei_profile_args=(-severity critical,high -mt 15m) ;;
    standard:web) nuclei_profile_args=(-as -severity critical,high,medium -mt 60m) ;;
    standard:service) nuclei_profile_args=(-severity critical,high,medium -mt 60m) ;;
    deep:web|deep:service|deep:api) ;;
    quick:api) nuclei_profile_args=(-mt 15m) ;;
    standard:api) nuclei_profile_args=(-mt 60m) ;;
    *) return 1 ;;
  esac
}
