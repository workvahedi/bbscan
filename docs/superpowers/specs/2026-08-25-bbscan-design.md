# bbscan Design

## Goal

Provide a local, interactive command for bug-bounty researchers to enumerate a root domain, retain verified HTTP 200/301 endpoints, identify open TCP ports, run bounded non-intrusive Nuclei checks, and preserve artifacts for later investigation.

## Command contract

```text
bbscan DOMAIN [--yes] [--output DIRECTORY] [--ports 100|1000|full]
       [--all-ports] [--profile quick|standard|deep] [--save-bodies]
       [--scan-resolved-ips] [--api-surface] [--help]
```

`DOMAIN` is a single ASCII DNS name (including Punycode), never a URL, IP address, wildcard, port, or path. `--yes` acknowledges that the target and discovered in-scope subdomains are permitted by the relevant bug-bounty policy. Without it, `bbscan` asks interactively and fails closed on any response except `y` or `yes`. `--scan-resolved-ips` is a separate explicit acknowledgement for TCP port scanning the public IPs behind scoped hostnames; it is off by default because shared CDN or provider IPs may not be within a program's allowed infrastructure scope.

The default port set is Naabu's top 1,000 TCP ports. `--all-ports` is an alias for `--ports full`. `--save-bodies` performs a second, size-capped (256 KiB) download only for accepted endpoints; it is off by default because responses may contain sensitive data.

### Current command amendment

`--profile` is part of the current command contract and selects bounded Nuclei coverage. `--api-surface` is an opt-in, static-only API route-discovery mode. Its architecture, authorization boundaries, artifacts, and validation contract are defined in [the 2026-08-28 API-surface design](2026-08-28-bbscan-api-surface-design.md); this original design remains the record for the base pipeline.

## Pipeline

1. Validate dependencies (`subfinder`, `curl`, `naabu`, `nuclei`, `jq`, `getent`, `sha256sum`) and the root domain before any target command runs.
2. Passively enumerate with Subfinder. Normalize names, include the supplied apex, and retain only `DOMAIN` or `*.DOMAIN` names that resolve to at least one globally routable address.
3. Resolve hosts using Python 3's standard `ipaddress` parser. Retain only globally routable addresses (with explicit multicast and IPv4-mapped IPv6 rejection), and pin Curl's `https://HOST` and `http://HOST` probes to those validated addresses using `--resolve`. Curl uses `--connect-timeout 5 --max-time 10`, no redirects, normal TLS verification, no inherited proxy, and one per-url evidence file. Retain only Curl-successful 200 or 301 responses.
4. Use Naabu to find open TCP ports only on the globally routable addresses already vetted during DNS handling, not on hostnames that would trigger a fresh resolution. Save raw JSONL, the IP target list, and normalized `IP:PORT` input; `dns.jsonl` retains the hostname-to-address association for investigation.
5. Run Nuclei once against retained HTTP URLs and, only after `--scan-resolved-ips`, once against discovered host-port services. Both passes disable local/private network access, redirects, Interactsh/OAST, unsigned templates, intrusive/fuzzing/DoS template tags, and automatic updates. The command prints Nuclei's five-second progress statistics and discovery findings.
6. Generate a machine-readable summary and leave every intermediate artifact in the run directory, even when a later stage fails.

## Safety and scope

The tool is for domains explicitly covered by a bug-bounty or other authorized security-testing policy. It does not perform exploitation, use headless/code/DAST templates, follow redirects, use OAST callbacks, or scan local/private addresses. The scanner does not treat a loose hostname substring as scope: a discovered name must be exactly the root domain or end in `.` plus the root domain.

All subprocesses use positional arguments, never evaluated command strings. The run directory is created with `umask 077` under `${XDG_STATE_HOME:-$HOME/.local/state}/bbscan` unless `--output` is supplied. Python 3 is a required local dependency only for standards-based IP address handling; it receives DNS address text and performs no network activity.

## Artifact layout

```text
<run-directory>/
  metadata.json
  subdomains.txt
  excluded-hosts.jsonl
  dns.jsonl
  probe-results.jsonl
  headers/<sha256>.headers
  bodies/<sha256>.body              # only with --save-bodies
  live-urls.txt
  open-ports.jsonl
  open-host-ports.txt
  nuclei-web.txt
  nuclei-web.jsonl
  nuclei-service.txt
  nuclei-service.jsonl
  nuclei-*.errors.log
  nuclei-*.report.db
  summary.json
```

`probe-results.jsonl` preserves the requested URL, Curl's JSON write-out result, and the header artifact path. It is the authoritative record of every HTTP(S) attempt. `live-urls.txt` contains only valid 200/301 results and is the sole HTTP input to Nuclei.

## Failure behaviour

Input, dependency, authorization, and output-directory failures stop before enumeration. An empty live URL list or empty port list is a successful partial run with its relevant Nuclei pass skipped. A Nuclei error ends the command nonzero but preserves the lists, results, errors, and summary for reruns. SIGINT terminates child work and leaves artifacts intact.

## Verification

The test suite stubs every external scanner and network utility. It proves that invalid input makes no scanner invocation, root scope filtering excludes outside hosts, only 200/301 Curl results reach the web scan, Naabu output reaches the service scan, evidence artifacts exist, and interactive authorization fails closed. It never contacts a real domain.
