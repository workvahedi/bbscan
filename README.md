# bbscan

`bbscan` is a local, authorization-gated wrapper for passive subdomain discovery, DNS-vetted HTTP probing, bounded TCP port discovery, non-intrusive Nuclei checks, and optional static API-surface discovery.

Only scan domains and systems you are authorized to test. A bug-bounty program's published scope, prohibited-testing rules, and rate policy always override this tool's defaults.

## Installation and requirements

The user command is installed at:

```text
/home/ahvahedy/.local/bin/bbscan
```

Its implementation and documentation live under `/home/ahvahedy/.local/share/bbscan`. The command expects `subfinder`, `curl`, `naabu`, `nuclei`, `jq`, `getent`, `sha256sum`, and `python3` on `PATH`. `--api-surface` additionally requires `katana` and `gau`, plus the locally verified Swagger template at `${HOME}/nuclei-templates/http/exposures/apis/swagger-api.yaml`.

Show the built-in help:

```bash
bbscan --help
```

## Usage

```text
Usage: bbscan [OPTIONS] DOMAIN

Options:
  --yes                 Skip the confirmation prompt
  --output DIRECTORY    Write results to DIRECTORY
  --ports 100|1000|full Select the port profile
  --all-ports           Equivalent to --ports full
  --profile NAME        quick, standard, or deep (default: standard)
  --save-bodies         Save HTTP response bodies
  --scan-resolved-ips   Allow port scans of vetted resolved IPs
  --api-surface         Collect and verify exact-domain API route candidates
  --api-include-subdomains  Include vetted subdomains in API route discovery
  --help                Show the help text
```

`DOMAIN` must be one valid ASCII DNS name, not a URL, wildcard, path, port-qualified name, localhost name, or IP address. The domain is normalized to lowercase.

Defaults:

- Confirmation is required unless `--yes` is supplied.
- The port profile is `1000`.
- The scan profile is `standard`.
- Output is written below `${XDG_STATE_HOME:-$HOME/.local/state}/bbscan` unless `--output` is supplied.
- HTTP response bodies are not saved.
- Resolved-IP port discovery and service scanning are disabled unless `--scan-resolved-ips` is supplied.

`--ports 100` selects Naabu's top 100 ports. `--ports 1000` selects its top 1000 ports. `--ports full` and `--all-ports` select the full profile. `--all-ports` is slower and should be used only when the program permits that scan breadth and duration.

`--profile quick` runs automatic technology-targeted checks for critical/high findings, with a 15-minute limit per Nuclei pass. `--profile standard` adds medium severity and uses a 60-minute limit. `--profile deep` preserves full signed-template coverage with no profile time limit; use it deliberately for long-running authorized assessments.

## Examples

Prompt before scanning the default top 1000 ports:

```bash
bbscan example.com
```

Use the smaller port profile and a dedicated output directory:

```bash
bbscan --yes --scan-resolved-ips --ports 100 --output "$HOME/bbscan-results" example.com
```

Save size-limited bodies for successful live URLs:

```bash
bbscan --yes --save-bodies example.com
```

Run the bounded quick profile:

```bash
bbscan --yes --profile quick example.com
```

Collect static API route evidence for the exact supplied domain after confirming that bounded crawling and historical URL collection are permitted:

```bash
bbscan --yes --api-surface --profile quick example.com
```

To explicitly include vetted subdomains in API collection and verification:

```bash
bbscan --yes --api-surface --api-include-subdomains --profile quick example.com
```

Run the slower full-port profile and opt in to scanning resolved IPs only when both are explicitly allowed:

```bash
bbscan --yes --scan-resolved-ips --all-ports example.com
```

`--scan-resolved-ips` is separate from `--yes`: accepting the command prompt does not authorize IP-port scanning. A scoped hostname can resolve to shared CDN, cloud, or provider infrastructure that is outside a program's authorized IP scope. Enable this option only after confirming the resolved infrastructure is permitted.

The command prints the unique run directory at startup. Every invocation creates a private `run.*` directory instead of overwriting an earlier run.

## Scan constraints

- Input validation and authorization finish before any scanner command runs.
- Subfinder uses passive sources only; active `-all` enumeration is not enabled.
- DNS results are vetted before probing. Private, loopback, link-local, multicast, reserved, unspecified, non-global, and every IPv4-mapped IPv6 address are excluded.
- Curl uses `--resolve` with the vetted addresses, bypasses proxies, permits only HTTP/HTTPS, and does not follow redirects. A live URL requires process exit `0`, schema-valid `%{json}`, matching JSON/process exit codes, and response `200` or `301`. A consistent timeout/nonzero result is an ordinary miss; malformed or contradictory evidence fails the run and is never scanned downstream.
- Naabu runs only with `--scan-resolved-ips` and receives only the deduplicated vetted public IP list, never hostnames. Its rate is capped at 100 with a three-second timeout, one retry, and verification enabled.
- Nuclei receives the wrapper's list files through `-im list` and stdin is disabled. Web checks are limited to `http,ssl`; opted-in service checks are limited to `tcp,ssl`.
- Nuclei disables redirects, Interactsh/OAST, unsigned templates, and automatic update downloads. Intrusive, fuzzing, DDoS, and DoS tags are excluded.
- Nuclei is bounded to a rate limit of 25, concurrency/bulk/payload concurrency of 10, a ten-second timeout, and zero retries.
- Headless, code, DAST, file, workflow, raw-response saving, redirect-following, and template-download modes are not enabled.
- Findings and Nuclei's native statistics remain visible in the terminal while artifacts are written.
- `--save-bodies` downloads only already-accepted live URLs, pins the same vetted addresses, does not follow redirects, and limits each saved body to 256 KiB. A final `.body` is published atomically only after Curl and local truncation succeed.
- `--api-surface` filters the already DNS-vetted `live-urls.txt` to the exact supplied domain before giving targets to Katana or the API-document Nuclei pass. It excludes private IPs and enables bounded static JavaScript/known-file discovery only for that host. It does not enable redirects, headless/XHR/form/login modes, or static crawling of newly discovered hosts. Its gau collection does not request subdomains.
- API candidates are strict HTTP(S) URLs for the exact supplied domain. Subdomains, userinfo, IP-literal hosts, malformed URLs, out-of-scope names, and invalid DNS answers are excluded. Query values are removed before candidates are verified or published.
- `--api-include-subdomains` requires `--api-surface`. It deliberately re-enables gau subdomain collection, uses all DNS-vetted in-scope URLs for Katana and API-document discovery, and accepts dot-subdomain candidates. It can produce a much larger serial verification workload.
- API verification uses the same DNS-pinned, non-mutating Curl `HEAD` evidence contract. Successful `200`, `301`, `401`, `403`, and `405` responses are retained because authentication or unsupported-HEAD responses can still prove a route exists. Source-discovered POST, PUT, PATCH, and DELETE methods are recorded as metadata and are never replayed.
- The API-document Nuclei pass omits raw request/response pairs from its finding artifacts. `--api-surface` does not enable LinkFinder, Kiterunner, ProjectDiscovery httpx, headless/XHR extraction, or route guessing. Those are separate authorization boundaries, not implied by `--yes`.
- After collection and normalization, API mode prints a mid-run summary with the selected-scope target and candidate counts. In an interactive terminal, verification updates one progress bar; redirected output receives periodic plain-text progress lines instead.

These controls reduce accidental scope expansion; they do not grant authorization or replace a program's rules.

## Artifacts

Each run directory can contain:

| Artifact | Description |
| --- | --- |
| `metadata.json` | Domain, UTC start time, selected port profile, authorization/body/resolved-IP-scan flags, scanner versions, and nested API-mode state. |
| `subfinder-raw.txt` | Raw passive Subfinder output. |
| `candidates.txt` | Normalized root-domain plus Subfinder candidates before scope/DNS filtering. |
| `selected-hosts.txt` | In-scope hostnames with at least one vetted global address. |
| `subdomains.txt` | Sorted unique selected hostnames used for probing. |
| `dns.jsonl` | One JSON record per candidate hostname and all observed resolver addresses. |
| `excluded-hosts.jsonl` | Out-of-scope or no-global-address hostname exclusions and reasons. |
| `probe-results.jsonl` | Curl result, URL, and stored-header reference for every HTTP(S) attempt. |
| `headers/` | Response headers from the bounded Curl probes. |
| `live-urls.txt` | Sorted unique Curl-successful `200`/`301` URLs supplied to web Nuclei. |
| `bodies/` | Optional size-limited bodies created only with `--save-bodies`. |
| `port-targets.txt` | Sorted unique vetted public IP addresses supplied to Naabu; empty without resolved-IP opt-in. |
| `open-ports.jsonl` | Raw Naabu JSONL, retained even when Naabu exits nonzero. |
| `open-host-ports.txt` | Sorted unique validated `host:port` service targets supplied to Nuclei. IPv6 addresses are bracketed. |
| `excluded-ports.jsonl` | Naabu records excluded because the host was not supplied or the port/record was invalid. |
| `nuclei-web.txt` | Human-readable web Nuclei findings. |
| `nuclei-web.jsonl` | Web Nuclei findings as JSONL. |
| `nuclei-web-errors.log` | Web Nuclei error log. |
| `nuclei-web-report.db/` | Web Nuclei report-database directory. |
| `nuclei-service.txt` | Human-readable network-service Nuclei findings. |
| `nuclei-service.jsonl` | Network-service Nuclei findings as JSONL. |
| `nuclei-service-errors.log` | Network-service Nuclei error log. |
| `nuclei-service-report.db/` | Network-service Nuclei report-database directory. |
| `api-targets.txt` | DNS-vetted HTTP(S) URLs for the selected API scope, used by Katana and API-document discovery. |
| `katana-raw.jsonl` | Raw bounded static-crawl and JavaScript-discovery evidence, created only with `--api-surface`. |
| `gau-raw.jsonl` | Raw historical URL evidence, created only with `--api-surface`. |
| `nuclei-api-discovery.*` | Fixed-template Swagger/OpenAPI discovery findings, errors, and report database. |
| `api-candidates.jsonl` | Normalized route candidates with merged source provenance and query parameter names, but no query values. |
| `api-excluded.jsonl` | API candidates rejected during normalization or DNS validation, with reasons plus a query-safe URL and stable raw-URL hash when available. |
| `api-dns.jsonl` | API candidate hostnames and observed DNS addresses. |
| `api-probes.jsonl` | DNS-pinned Curl evidence for every verified API candidate. |
| `api-live-urls.txt` | Sorted unique API routes proven by `200`, `301`, `401`, `403`, or `405` evidence. |
| `api-headers/` | Response headers from API candidate probes. |
| `summary.json` | Final counts, explicit port/web/service scan states, normalized process exit code, and nested API-mode scope, target/candidate counts, and stage/exit state. |

If a scanner fails, `bbscan` retains completed artifacts, continues independent Nuclei passes where possible, writes `summary.json`, prints `bbscan: completed with scan errors`, and returns nonzero. A successful run prints `bbscan: complete` and returns zero.
