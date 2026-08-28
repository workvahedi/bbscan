# bbscan API-Surface Discovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add a bounded, authorization-gated `--api-surface` mode to `bbscan` that collects, normalizes, DNS-vets, and verifies in-scope API routes while preserving evidence provenance.

**Architecture:** Keep `src/bbscan` as the CLI, authorization, lifecycle, and summary owner. Put URL parsing in a Python-standard-library program and API-tool orchestration in a sourced Bash module. The API mode writes additive artifacts and state only when explicitly requested; existing invocations retain their current stages, artifacts, and exit behavior.

**Tech Stack:** Bash 5, Python 3 standard library, jq, Curl, Katana 1.7.0, gau 2.2.4, Nuclei 3.11.1, existing fake-executable shell tests.

**Spec:** `docs/superpowers/specs/2026-08-28-bbscan-api-surface-design.md`

## File structure

| Path | Responsibility |
| --- | --- |
| `src/normalize_api_candidates.py` | Parse source-specific JSONL, enforce URL and hostname rules, redact query values, merge provenance, and write candidate/exclusion JSONL atomically. |
| `src/api_surface.sh` | Run bounded collectors, check the pinned Swagger template, resolve/probe accepted candidates, create API artifacts, and expose final API state JSON to the main command. |
| `src/lib.sh` | Hold shared DNS address filtering, pinned-Curl resolution arguments, and API Nuclei profile limits. |
| `src/bbscan` | Parse `--api-surface`, conditionally validate dependencies, record metadata, call the API module, and merge its state into the final summary. |
| `tests/test_api_candidate_normalizer.sh` | Exercise normalizer input shapes and URL-boundary cases without a network. |
| `tests/test_api_surface.sh` | Fake Katana, gau, Curl, Nuclei, and DNS to assert the end-to-end CLI contract and artifacts. |
| `tests/test_interrupt.sh` | Prove a signal during API collection exits 130 and prevents later API work. |
| `tests/test_profiles.sh` | Prove API Nuclei time limits do not inherit normal severity filters. |
| `README.md` | Describe the option, extra dependencies, safety boundaries, and artifacts. |

## Global constraints

- Preserve `bbscan [existing options] DOMAIN` behavior and artifacts when `--api-surface` is absent.
- Never enable Katana headless, XHR extraction, form extraction/filling, automatic login, raw response storage, LinkFinder, Kiterunner, or ProjectDiscovery httpx.
- Katana uses `-d 3 -ct 2m -mrs 1048576 -timeout 10 -retry 0 -dr -c 5 -p 1 -rl 5 -mdp 100 -jc -jsl -kf all -j -ob -or -nc -duc` and generated exact-domain `-cs` and `-fs` regexes.
- gau uses JSON output, subdomains, 15-second timeout, zero retries, and two threads.
- API verification uses only DNS-pinned Curl `HEAD` requests and accepts successful `200`, `301`, `401`, `403`, and `405` responses. It never replays source-discovered mutation methods.
- Candidates use HTTP(S), have no userinfo or IP-literal host, pass strict ASCII exact apex/dot-subdomain scope, and have query values removed before verification and normalized-artifact publication.
- Use only `${HOME}/nuclei-templates/http/exposures/apis/swagger-api.yaml` with SHA-256 `cec7f8c8ec22fb44852701c360c960e1c71ee8292f197750a34eb1408ae5a911`; reject a missing or changed file before collection.
- API Nuclei runs only that template, without a severity filter, and retains no-stdin, local-network restriction, no-redirect, no-OAST, signed-template, no-update, timeout, retry, rate, concurrency, and report-artifact controls.
- Keep private run artifacts under the existing `umask 077`; do not install tools or scan a real target during verification.
- The source directory is not a Git repository. Do not fabricate commits, branches, pull requests, or deployment status.

---

### Task 1: Deterministic API candidate normalizer

**Files:**
- Create: `src/normalize_api_candidates.py`
- Create: `tests/test_api_candidate_normalizer.sh`

**Interfaces:**
- Consumes: `--domain DOMAIN --katana KATANA_JSONL --gau GAU_JSONL --swagger SWAGGER_JSONL --output CANDIDATES_JSONL --excluded EXCLUSIONS_JSONL`.
- Produces records shaped as `{"url":"https://api.example.com/v1/users","query_parameters":["page"],"sources":["gau","katana"],"methods":["GET"]}` and exclusions shaped as `{"source":"gau","reason":"out-of-scope"}`.
- Katana reads `request.endpoint`, then `request.url`, then top-level `url`; gau reads `url`; Nuclei reads `matched-at`. Katana `request.method` is metadata only.

- [x] **Step 1: Write the failing normalizer contract test**

Create `tests/test_api_candidate_normalizer.sh` with temporary JSONL fixtures:

```bash
printf '%s\n' \
  '{"request":{"endpoint":"https://api.example.com/v1/users?page=1&token=secret","method":"GET"}}' \
  '{"request":{"endpoint":"https://api.example.com/v1/users?page=2","method":"POST"}}' \
  >"$katana"
printf '%s\n' \
  '{"url":"https://api.example.com/v1/users?page=3"}' \
  '{"url":"https://outside.example.net/api"}' \
  '{"url":"https://user:pass@api.example.com/private"}' \
  '{"url":"ftp://api.example.com/file"}' \
  '{"url":"https://127.0.0.1/admin"}' \
  '{"url":"https://api%2eexample.com/encoded"}' \
  '{"url":"https://api.example.com/%ZZ"}' \
  '{"url":"https://api.example.com:99999/bad-port"}' \
  >"$gau"
printf '%s\n' '{"matched-at":"https://api.example.com/swagger.json"}' >"$swagger"
```

Assert exactly two candidates: the merged `/v1/users` record has sources
`["gau","katana"]`, methods `["GET","POST"]`, query parameters
`["page","token"]`, and no query values in `url`; the Swagger record has
`["swagger"]`. Assert invalid gau records are excluded with the precise
reason for out-of-scope, userinfo, unsupported scheme, IP literal, invalid
host, invalid percent encoding, or invalid port.

- [x] **Step 2: Run the isolated test to verify it fails**

Run:

```bash
bash tests/test_api_candidate_normalizer.sh
```

Expected: nonzero exit because `src/normalize_api_candidates.py` does not exist.

- [x] **Step 3: Implement strict parsing and atomic publication**

Create `src/normalize_api_candidates.py` with `argparse`, `json`,
`urllib.parse`, `ipaddress`, and `tempfile` only. Implement source
adapters, explicit malformed-percent and `parts.port` error handling,
lowercased scheme/host, default-port removal, sorted query parameter names,
and sorted source/method provenance. The central parsing rule is:

```python
parts = urllib.parse.urlsplit(raw_url)
host = parts.hostname
if parts.scheme not in {"http", "https"}:
    reject(source, "unsupported-scheme")
elif parts.username or parts.password:
    reject(source, "userinfo-not-allowed")
elif host is None or not is_ascii_dns_name(host) or is_ip_literal(host):
    reject(source, "invalid-host")
elif host != domain and not host.endswith("." + domain):
    reject(source, "out-of-scope")
else:
    normalized_url = urllib.parse.urlunsplit((scheme, netloc, path, "", ""))
```

Write candidates and exclusions to temporary files in their destination
directories, then replace both destinations only after all inputs are parsed.

- [x] **Step 4: Run the normalizer test and syntax check**

Run:

```bash
bash tests/test_api_candidate_normalizer.sh
python3 -m py_compile src/normalize_api_candidates.py
```

Expected: both commands exit 0 with no network process invoked.

- [x] **Step 5: Record the version-control checkpoint truthfully**

Run:

```bash
git rev-parse --is-inside-work-tree
```

Expected: exit 128 because the source directory has no Git metadata. Do not
create a repository or claim a commit.

### Task 2: API CLI contract and shared bounded helpers

**Files:**
- Modify: `src/bbscan:4-101`
- Modify: `src/lib.sh:3-39`
- Modify: `tests/test_api_surface.sh`
- Modify: `tests/test_profiles.sh:1-42`

**Interfaces:**
- Consumes: the optional `--api-surface` flag.
- Produces: `api_surface=false` for ordinary invocations; early exit 2 if API mode lacks Katana, gau, or the verified Swagger template; initial metadata with `api_surface.enabled` and API tool versions.
- Shared helpers: `vetted_global_addresses` and `build_resolve_args HOST PORT ADDRESSES_CSV` are callable by both the main command and API module. `configure_nuclei_profile PROFILE api` yields a duration cap only.

- [x] **Step 1: Add failing CLI/help and dependency tests**

Extend `tests/test_api_surface.sh` so help includes `--api-surface` and exactly
nine listed options. Add a normal-mode run that asserts neither
`$fake_log/katana-invoked` nor `$fake_log/gau-invoked` exists. Add a missing
API-tool run using `PATH="$fake_path:/usr/bin:/bin"`:

```bash
expect_exit 2 --yes --api-surface --output "$tmpdir/missing-api-tools" example.com
assert_no_marker "$fake_log/subfinder-invoked"
```

Extend `tests/test_profiles.sh`:

```bash
configure_nuclei_profile quick api
assert_array 'quick api' -mt 15m
configure_nuclei_profile standard api
assert_array 'standard api' -mt 60m
configure_nuclei_profile deep api
assert_array 'deep api'
```

- [x] **Step 2: Run the focused tests to verify the assertions fail**

Run:

```bash
bash tests/test_api_surface.sh
bash tests/test_profiles.sh
```

Expected: nonzero exit because the new parser, dependency rule, and API profile
case do not exist.

- [x] **Step 3: Add the flag, conditional dependencies, and shared helpers**

In `src/bbscan`, add `api_surface=false`, parse `--api-surface`, and add
the specified help line. Keep normal required commands unchanged; append
`katana` and `gau` only in API mode. Capture `katana -version` and
`gau --version` only in API mode. Add an `api_surface` object to the initial
metadata without renaming existing fields.

Move the current global-address filtering function into `src/lib.sh`. Replace
the main command's resolver helper with this shared contract:

```bash
build_resolve_args() {
  local host=$1 port=$2 addresses_csv=$3
  local address joined
  local -a addresses formatted
  IFS=, read -r -a addresses <<<"$addresses_csv"
  for address in "${addresses[@]}"; do
    [[ $address == *:* ]] && formatted+=("[$address]") || formatted+=("$address")
  done
  joined=$(IFS=,; printf '%s' "${formatted[*]}")
  resolve_args=(--resolve "$host:$port:$joined")
}
```

Use it in the base probe with `"${vetted_by_host[$host]}"`. Add the `api`
case to `configure_nuclei_profile`: quick returns `-mt 15m`, standard
returns `-mt 60m`, and deep returns no arguments. Validate the static Swagger
template and its SHA-256 before run creation; print a clear `bbscan:` error
and exit 2 on a missing or changed file.

- [x] **Step 4: Run the focused regression suite**

Run:

```bash
bash tests/test_api_surface.sh
bash tests/test_profiles.sh
bash -n src/bbscan src/lib.sh
```

Expected: exit 0. Default-mode scanner contracts remain unchanged and API
option/profile assertions pass.

- [x] **Step 5: Record the version-control checkpoint truthfully**

Run `git rev-parse --is-inside-work-tree`; expect exit 128. Do not create or
claim a commit.

### Task 3: Bounded API collection, route verification, and state merge

**Files:**
- Create: `src/api_surface.sh`
- Modify: `src/bbscan:401-484`
- Create: `tests/test_api_surface.sh`
- Modify: `tests/test_interrupt.sh:1-92`

**Interfaces:**
- Exposes: `run_api_surface DOMAIN RUN_DIRECTORY LIVE_URLS_FILE`, which sets global `api_surface_state_json` and returns 0 for complete/empty API runs or 1 for a retained API-stage failure.
- Consumes: verified template, `vetted_global_addresses`, `build_resolve_args`, live URLs, Katana/gau/Nuclei/Curl, and the normalizer.
- Produces: API artifacts from the spec plus nested `api_surface` state in final `metadata.json` and `summary.json`.

- [x] **Step 1: Write failing collector, artifact, and evidence tests**

Add fake Katana and gau binaries to `tests/test_api_surface.sh`. Their version
calls return deterministic values; their collection calls write:

```text
{"request":{"endpoint":"https://api.example.com/v1/users?page=1","method":"GET"}}
{"request":{"endpoint":"https://api.example.com/admin","method":"GET"}}
{"url":"https://history.example.com/v2/search?q=needle"}
{"url":"https://lookalikeexample.com/should-not-pass"}
```

Extend fake DNS with a global address for `history.example.com`. Extend fake
Curl so API HEAD probes return 401 for `/v1/users`, 403 for `/admin`, 405
for `/v2/search`, and 404 for unknown paths while retaining existing base
probe assertions.

Invoke:

```bash
expect_exit 0 --yes --api-surface --output "$tmpdir/api-run" example.com
```

Assert raw collector files, candidates, exclusions, probes, live routes,
headers, API Nuclei text/JSONL/error/report database, and nested metadata and
summary state exist. Assert `api-live-urls.txt` contains the 401/403/405 paths
without query values and excludes the lookalike. Assert the Katana fake
requires every constrained static-crawl flag and rejects `-hl`, `-xhr`,
`-aff`, `-fx`, `-al`, `-sr`, and `-up`. Assert the API Nuclei fake
receives the pinned template path, no severity argument, and the API profile
duration cap.

Add Katana exit 23, gau exit 24, malformed Katana JSONL, and API Nuclei exit 25
cases. Each retains completed artifacts, records a nested failed stage, writes
`summary.json`, and returns 1 after independent safe stages run.

- [x] **Step 2: Run the end-to-end tests to verify they fail**

Run:

```bash
bash tests/test_api_surface.sh
bash tests/test_interrupt.sh
```

Expected: nonzero exit because `src/api_surface.sh` is absent and API collection
is not implemented.

- [x] **Step 3: Implement the API module and invoke it from the main command**

Create `src/api_surface.sh`, source it from `src/bbscan`, and implement
`run_api_surface`. Pre-create every API artifact file and report directory.
Build a regex-escaped exact-domain scope and run Katana with the global
constraint arguments:

```bash
escaped_domain=${domain//./\\.}
scope_regex="^https?://([a-z0-9-]+\\.)*${escaped_domain}(:[0-9]{1,5})?(/|$)"
katana -list "$live_file" -cs "$scope_regex" -fs "$scope_regex" \
  -d 3 -ct 2m -mrs 1048576 -timeout 10 -retry 0 -dr \
  -c 5 -p 1 -rl 5 -mdp 100 -jc -jsl -kf all -j -ob -or -nc -duc -o "$katana_raw"
```

Run gau as `gau --subs --json --timeout 15 --retries 0 --threads 2 --o
"$gau_raw" "$domain"`. Run API Nuclei only against `live-urls.txt`, with
`-t "$swagger_template"`, no normal severity flags, and API profile duration
arguments. Continue independent safe stages after collector failure.

Call the normalizer with all raw inputs. For each candidate, resolve the host
with `getent`, filter every address through `vetted_global_addresses`, write
`api-dns.jsonl`, and issue the same pinned, proxy-bypassed Curl HEAD contract
as the base probe. Store headers under `api-headers/`; accept only successful
200/301/401/403/405 evidence in `api-live-urls.txt`; record invalid Curl
evidence in `api-probes.jsonl` and mark the API run failed.

Build `api_surface_state_json` with `enabled`, `headless:false`,
`route_scan:false`, `versions`, collector states, probe count, and accepted
route count. In `src/bbscan`, call the module only in API mode, add a returned
failure to `scan_errors`, and use a temporary-file jq update to insert the
same state in both metadata and summary. Do not alter non-API stage output.

- [x] **Step 4: Extend interrupt coverage and run focused checks**

Update `tests/test_interrupt.sh` so fake Katana creates `katana-started`
then sleeps. Run the API command in a separate session twice: once send SIGINT
and once send SIGTERM after that marker exists. In both cases assert exit 130,
a retained run directory, and absence of `gau-started` and
`api-nuclei-started`.

Run:

```bash
bash tests/test_api_candidate_normalizer.sh
bash tests/test_bbscan.sh
bash tests/test_interrupt.sh
bash -n src/bbscan src/lib.sh src/api_surface.sh
python3 -m py_compile src/normalize_api_candidates.py
```

Expected: every command exits 0 and all evidence is generated by fakes only.

- [x] **Step 5: Record the version-control checkpoint truthfully**

Run `git rev-parse --is-inside-work-tree`; expect exit 128. Do not create or
claim a commit.

### Task 4: Documentation alignment and complete offline verification

**Files:**
- Modify: `README.md`
- Modify: `docs/superpowers/specs/2026-08-25-bbscan-design.md`
- Modify: `docs/superpowers/specs/2026-08-28-bbscan-api-surface-design.md`
- Modify: `docs/superpowers/plans/2026-08-28-bbscan-api-surface.md`

**Interfaces:**
- Consumes: implemented help text, tested artifact names, template digest, and actual local versions.
- Produces: user documentation aligned with command behavior; an amendment to the legacy design that lists `--profile` and links to the API design; a plan whose checkboxes are complete only after successful validation.

- [x] **Step 1: Compare documentation against tested behavior**

Use `/home/ahvahedy/.local/bin/bbscan --help` and the artifacts asserted by
`tests/test_api_surface.sh` as the documentation source of truth. Do not add a
source-text assertion for human prose; the API integration test already
exercises the command behavior.

- [x] **Step 2: Update user and design documentation from tested behavior**

Update README usage, requirements, examples, scan constraints, and artifact
table. State that API mode is static-only, requires Katana/gau, collects
historical URLs, uses non-mutating HEAD evidence, accepts 401/403/405 route
evidence, and does not imply headless/XHR or route guessing.

Correct the original design's command contract to include the existing
`--profile` option, then add a short amendment linking the 2026-08-28 API
design. Re-read this spec and plan, replacing a technical statement only when
the implementation made a tested and documented adjustment.

- [x] **Step 3: Run complete offline verification and inspect final state**

Run:

```bash
bash tests/test_api_candidate_normalizer.sh
bash tests/test_profiles.sh
bash tests/test_api_surface.sh
bash tests/test_bbscan.sh
bash tests/test_interrupt.sh
bash -n src/bbscan src/lib.sh src/api_surface.sh
python3 -m py_compile src/normalize_api_candidates.py
/home/ahvahedy/.local/bin/bbscan --help
rg -n -- '--profile|--api-surface|Katana|gau|api-candidates.jsonl|api-live-urls.txt' README.md
git status --short
```

Expected: test, syntax, compilation, help, and documentation checks exit 0.
`git status --short` exits 128 because the source is not a repository; report
that fact rather than claiming a clean worktree.

- [x] **Step 4: Record the version-control checkpoint truthfully**

Do not create a repository, branch, commit, push, merge request, or deployment.
Hand off the exact changed-file list and offline verification output.
