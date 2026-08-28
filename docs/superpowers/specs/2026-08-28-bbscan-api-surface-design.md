# bbscan API-Surface Discovery Design

## Goal

Add an authorization-gated API-surface discovery mode to the existing local
`bbscan` command. The mode collects currently reachable and historical API
candidate URLs, discovers exposed Swagger/OpenAPI documentation, verifies
candidate routes using the existing DNS-pinned HTTP evidence model, and
preserves provenance for authorized follow-up investigation.

The feature extends `bbscan`; it does not create a second executable or change
the behavior of existing invocations.

## Non-goals

- Do not enable browser automation, login, form filling, XHR execution, code
  execution, or headless crawling.
- Do not guess routes, enumerate wordlists, or send POST, PUT, PATCH, DELETE,
  or other mutation-capable methods.
- Do not add LinkFinder, Kiterunner, or ProjectDiscovery httpx as dependencies
  in this slice. LinkFinder and Kiterunner are not installed. The local
  `httpx` executable is a different Python tool, not ProjectDiscovery httpx.
- Do not loosen the existing domain, DNS, private-address, redirect, or output
  permission boundaries.

## Command contract

```text
bbscan [OPTIONS] DOMAIN

Additional option:
  --api-surface        Collect and verify exact-domain API route candidates
  --api-include-subdomains  Include vetted subdomains in API route discovery
```

Examples:

```bash
bbscan --yes --api-surface example.com
bbscan --yes --api-surface --profile quick --output "$HOME/bbscan-results" example.com
```

`--api-surface` is an explicit acknowledgement that bounded application
crawling and historical-URL collection are permitted for the exact supplied
domain. The command retains the normal confirmation prompt unless `--yes` is
given. Existing `bbscan --yes example.com` behavior remains unchanged and
never invokes API-surface tools.

`--api-include-subdomains` requires `--api-surface` and is a separate
authorization acknowledgement for the supplied domain's DNS-vetted
subdomains. It changes API scope to `domain-and-subdomains`, restores gau's
subdomain collection, and can substantially increase serial verification time.

The API mode requires `katana` and `gau` in addition to the normal `bbscan`
dependencies. Dependency validation occurs before a run directory is created
or any collection command is invoked.

## Architecture

The existing `src/bbscan` remains the command and run-lifecycle owner. It will
source a focused `src/api_surface.sh` module after the normal public-DNS-vetted
HTTP probe stage. A small Python-standard-library helper, for example
`src/normalize_api_candidates.py`, owns strict URL parsing and normalized JSONL
production. This keeps shell orchestration, URL parsing, and evidence handling
separate and keeps each source file focused.

```text
normal bbscan scope and DNS validation
  -> live-urls.txt
  -> selected API targets
  -> Katana static crawl and JavaScript endpoint collection
  -> gau historical URL collection
  -> bounded Swagger/OpenAPI Nuclei discovery
  -> URL normalization and source-provenance merge
  -> selected-scope DNS validation and pinned Curl HEAD verification
  -> API artifacts and additive metadata/summary state
```

All subprocesses receive fixed positional arguments in arrays. No raw URL or
domain value is evaluated as shell code.

## Collection stages

### Katana static collection

By default, Katana receives only the DNS-vetted `live-urls.txt` entries whose
hostname is exactly the supplied domain and uses that single host for both its
URL crawl scope and hostname field scope. With `--api-include-subdomains`, it
receives every DNS-vetted in-scope host. It excludes private IPs before
fetching, so a newly discovered host is not a static crawl target. It uses static crawling and JavaScript endpoint
extraction (`-jc`, `-jsl`, and known-file discovery), depth 3, bounded crawl
duration, response size, pages per domain, concurrency, parallelism, retries,
and request rate. Redirects, headless mode, XHR extraction, form filling,
automatic login, raw response saving, and automatic update checks are disabled.

Katana output is retained as JSONL evidence. Its output is not trusted as an
authorization boundary: every candidate must have a hostname exactly matching
the supplied domain, unless `--api-include-subdomains` was explicitly enabled.

### gau historical collection

gau collects historical HTTP(S) URLs for the supplied domain without its
subdomain-expansion option by default, with bounded timeout, retry, and thread
settings. `--api-include-subdomains` explicitly enables its subdomain option. Its raw output is
kept separate from current-crawl output. A historical URL is evidence of past
visibility, not proof that the route is live or currently in scope; it must
pass the same parser, exact-host scope check, DNS validation, and pinned probe
as every other candidate.

### Swagger/OpenAPI discovery

API-document discovery runs as its own bounded Nuclei pass using the installed
signed Swagger template. It does not inherit the regular quick or standard
severity filter, because the template is informational severity. The pass is
limited to the selected API target list and uses the same
non-intrusive Nuclei controls: no stdin, local-network access disabled, no
redirects, no OAST, no unsigned templates, no automatic template updates, and
bounded rate/concurrency/timeout/retries. Its results feed the candidate merge
with `swagger` provenance where an API specification URL is identified.

## Candidate normalization and verification

The normalizer consumes raw Katana, gau, and Swagger records and produces one
record per normalized candidate. It:

1. accepts only absolute HTTP or HTTPS URLs;
2. rejects URL userinfo, malformed or out-of-range ports, IP-literal hosts,
   malformed percent encodings, and non-ASCII or otherwise invalid hostnames;
3. requires the hostname to equal `DOMAIN` exactly, unless the explicit
   subdomain option is enabled, in which case dot-subdomains are also allowed;
4. strips fragments and canonicalizes the URL's scheme, host, and default
   ports;
5. retains source names and any non-mutating request-method metadata; and
6. emits a concrete exclusion record for every rejected candidate.

Normalized public-facing artifacts omit query values to avoid making token-like
data convenient to reuse. Raw collector artifacts remain private under the
existing `umask 077` run directory for the authorized operator's investigation.
Deduplication occurs only after a candidate has been normalized, and source
provenance is merged rather than discarded.

Each accepted candidate host is resolved and vetted with the existing global
address logic. The verifier uses pinned Curl `HEAD` requests with the current
proxy bypass, TLS verification, no-redirect, connection-timeout, total-timeout,
header-evidence, and JSON-evidence contract. It accepts a successful process
exit with response status `200`, `301`, `401`, `403`, or `405` as route
evidence. A discovered non-GET method is recorded only; it is never replayed.

## Artifacts and state

The feature adds the following artifacts only when `--api-surface` is used:

```text
api-targets.txt
katana-raw.jsonl
gau-raw.jsonl
nuclei-api-discovery.txt
nuclei-api-discovery.jsonl
nuclei-api-discovery-errors.log
nuclei-api-discovery-report.db/
api-candidates.jsonl
api-excluded.jsonl
api-dns.jsonl
api-probes.jsonl
api-live-urls.txt
api-headers/<sha256>.headers
```

`api-candidates.jsonl` includes the normalized route identity and all source
provenance. `api-excluded.jsonl` gives each rejected raw URL a stable hash and,
where it can be safely parsed, a query-redacted URL. `api-probes.jsonl` is the
authoritative record of every pinned probe. `api-live-urls.txt` contains only
the accepted API-route evidence URLs.

`metadata.json` and `summary.json` gain nested `api_surface` objects recording
the selected `exact-domain` or `domain-and-subdomains` scope, disabled
higher-risk modes, tool versions, per-stage status, target/candidate/route
counts, and the normalized final API exit status. Existing JSON fields are
neither renamed nor reinterpreted.

## Failure and interruption behavior

- Invalid input, declined authorization, missing API dependencies, or an
  unavailable verified Swagger template exit `2` before collection starts.
- An empty collector result is a successful partial API run with zero
  candidates; later independent stages follow their documented empty-input
  behavior.
- A collector, normalizer, probe-evidence, or API-Nuclei failure preserves raw
  and completed artifacts, records its stage state, permits independent safe
  stages to continue, writes the summary, and returns `1`.
- `SIGINT` or `SIGTERM` terminates the active API collector, preserves partial
  artifacts, blocks later API stages, and returns `130`.

## Validation

All validation is offline and uses the existing fake-binary test harness. No
real target is scanned as part of implementation verification.

The test suite will prove that:

- ordinary invocations do not invoke Katana, gau, or the API-document pass;
- API mode supplies bounded static Katana and gau contracts and never enables
  headless/XHR or route-guessing modes;
- malformed, out-of-scope, userinfo, non-HTTP, IP-literal, bad-port, and
  encoded-hostname candidates are excluded with reasons;
- duplicate candidates preserve complete provenance;
- `200`, `301`, `401`, `403`, and `405` evidence is retained, while other
  responses do not enter `api-live-urls.txt`;
- missing dependencies and collector failures retain existing exit semantics
  and do not run later unsafe stages;
- Swagger discovery runs under quick and standard profiles despite its
  informational severity;
- an interrupt during API collection returns `130`; and
- the updated help text, README, syntax checks, and full existing regression
  suite agree with the implementation.

## Future explicit modes

If later authorized, headless/XHR extraction can be introduced behind an
additional `--api-headless` flag. Route-dataset scanning can be introduced only
behind a separate `--api-route-scan` flag after Kiterunner is installed and its
version, dataset, request-method, rate, timeout, and output contracts have
been reviewed. Neither mode is implied by `--api-surface` or `--yes`.
