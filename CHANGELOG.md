# Changelog

All notable changes to **CATE — Calypso Automated Testing Engine** are documented in this file.
---

## Unreleased

- **Added:** `cate sign-in`, a sign-in attack test that proves the result. You give it test accounts whose correct passwords it knows, and fixed code returns a true verdict: **fail** if any account is opened (early block or not), **inconclusive** if the rules cannot tell a correct sign-in from a wrong one or the attack could never have worked, and **pass** only when the login blocked the guessing in time. It runs against local targets only, stops at the door once a guess works, and never writes a password to any output file. Works as a command, a `[job]`, in `cate ci` and in the app. Includes a practice site and example jobs in `examples/ci/`.
- **Security:** `http-fuzz` now hides the payload too when it lands in a secret field. Spraying passwords with `password={payload}` (or a secret header, or `?token={payload}`) no longer writes the guessed values to the JSONL, the summary, the signals or the report. A path or username fuzz still keeps its payloads, because there they are evidence, not credentials.
- **Added:** `cate app`, a local page for building, checking and running jobs. It saves ordinary job files and runs them through `cate run`, so every safety check still applies. It replaces the earlier UI helper in `ui/`.
- Fixed: when `cate app` refuses a production target it says what to do next and always offers the authorization box, and Preview now respects that box.
- **Added:** a run history page in `cate app`: filter past runs, see what each one found and the settings it used, and compare two. Each run now also keeps what it printed in `output.txt`.
- **Added:** `cate ci`, which runs job files as a pipeline check and writes `junit.xml` and `summary.md`, and a GitHub Action that uses it and puts the summary on the pull request. Production targets are always refused there.
- **Added:** job files. `--save-job PATH` saves a command's settings, and `cate run PATH` runs them, with any options typed after the file winning. Secret header and variable values are saved as `${NAME}` and read from the environment.
- **Added:** safety limits. `max_rps`, `max_concurrency`, `allowed_envs` and `allowed_hosts` in `$CATE_LIMITS`, `~/.config/cate/limits.toml` or `./cate-limits.toml` cannot be exceeded by any job, profile or option; the strictest value wins. `cate limits` shows them.
- `scripts/verify.sh` now runs its check through a job file.
- **Changed:** a public target with no `--env` is now treated as production and refused. Add `--env dev` or `--env stage` to existing commands that test public systems you are authorized to test.
- **Changed:** CATE only contacts hosts named before the run. Redirects and captured values can no longer lead it to another host. Add `--allow-host HOST` where a redirect to another host is expected.
- **Changed:** `--max-rps` now covers retries and redirects, spaces requests evenly, and must be above 0. `retry_count` is limited to 10.
- **Changed:** flags typed on the command line win over the profile.
- **Changed:** a flow with a missing step, a misspelled setting or a wrong type is refused. `--lint` reports the same errors.
- **Changed:** a flow in `--flows-file` wins over one with the same name in a sibling `flows/` folder.
- **Security:** recognized secrets are hidden in all output and files. Reports and logs made by earlier versions may contain tokens and cookies.
- **Security:** response text can no longer add script to the HTML report, or links, images and HTML to the Markdown files. Pages saved by `--save-body` open without running script or loading anything.
- **Security:** secret headers are not passed on when a redirect goes to another host or port.
- Fixed: a missing word list is reported by name instead of as an error trace.
- Fixed: `http-fuzz` counts a timeout as an error, so `--fail-on` no longer passes a target that never answers.
- Fixed: `--mode auth-pressure` no longer raises the severity of a login that throttles correctly.
- `http-fuzz --fail-on low|medium|high` exits with code 3 so a run can gate a release.
- `--mode auth-pressure` now reports logins that never slow down repeated failures.

## v0.3.8 — Recon + Auth Pressure modes (reporting + schema)

- Added: expect_status supports int | list[int] for flows
- Improved: http-flow Markdown summary surfaces Recon Observations (redirect chain, fingerprints)
- Improved: auth-pressure flow mode (your commit message)

---

## v0.3.7 – Retry semantics + flow robustness + Flow linting + TOML diagnostics

# CATE 0.3.7 — Flow linting + TOML diagnostics

## Added
- `cate http-flow --lint` to validate flows without sending network requests:
  - Loads `flows.toml` plus any `flows/*.toml`
  - Validates flow structure and common type issues
  - Exits non-zero when lint errors are found
- Flow collision visibility:
  - Warns when a flow definition is overridden by a later file in `flows/*.toml`

## Improved
- TOML parse errors now include the filename (and preserve line/column context)
- Flow logging robustness:
  - `--save-body` reliably writes `.body.txt` for failing steps
  - Writes `.body.html` when the captured body looks like HTML

## Notes
- `--lint` is designed for CI and pre-commit checks (fast, deterministic, no HTTP traffic).


---

## v0.3.6 – Flow logging controls & robustness

### Added
- Output control flags for `http-flow`:
  - `--no-jsonl` – disable writing `<output>.jsonl`
  - `--no-summary-md` – disable writing `<output>.summary.md`
  - `--no-summary-json` – disable writing `<output>.summary.json`
  - `--quiet` – suppress the “Wrote:” output line (errors still shown)
- `write_flow_logs(...)` now returns the list of files actually written:
  - Enables accurate CLI reporting of generated artifacts.
- Flow summaries now always respect output flags consistently across:
  - JSONL
  - Markdown summary
  - JSON summary

### Fixed
- Crash when using `--save-body` with non-empty response bodies:
  - HTML detection is now safe and correctly writes `.body.html` when applicable.
- `--save-body` now correctly:
  - Writes only for failing steps
  - Skips empty bodies
  - Includes body files in the CLI “Wrote:” output list.
- Output directories are now created **only** for enabled outputs, preventing stray empty directories.

### Improved
- Flow logging behavior is now fully deterministic:
  - Disabled outputs produce no files
  - Enabled outputs are always listed explicitly
- CLI output is clearer and quieter when desired, without losing failure context.

---

## v0.3.1 – Flow polish & logging upgrades

### Added
- `--stop-on-fail` and `--continue-on-fail` flags for `http-flow`:
  - Global fail-fast or “always keep going” behavior for flows.
- `--vars-dump` flag to print extracted variables from `extract_regex` / `store_as` steps.
- `--save-body` flag to write failing response bodies next to flow logs:
  - Saves `<prefix>.stepN_<step>.body.txt`
  - If the body looks like HTML, also saves `<prefix>.stepN_<step>.body.html`.
- `include = [...]` support in `flows.toml`:
  - Allows splitting flows across multiple TOML files, which are merged recursively.
- Tiny template functions for variable interpolation in flows:
  - `{marker}` → direct value
  - `{lower(marker)}`, `{upper(marker)}`, `{strip(marker)}`, `{urlencode(marker)}`
  - Works in URLs, bodies, and headers.

### Improved
- Flow summary markdown now includes:
  - Assertion breakdown (status_ok, latency_ok, body_contains_ok, etc.).
  - Extracted variables per step where applicable.
- Flow JSONL now records response bodies for failing steps when `--save-body` is enabled, to make debugging and security analysis easier.




## [Unreleased]

- Per-step fuzz payloads in flows (shared wordlists across flow steps)
- TUI / GUI front-end for non-CLI users
- Multi-worker / distributed execution
- CI integration examples and GitHub Actions recipes

---

## [0.3.0] – 2025-12-08

**Stateful flows, assertions, and variable extraction.**

### Added

- New `http-flow` subcommand:
  - Runs **multi-step, stateful HTTP flows** defined in `flows.toml`.
  - Maintains a shared cookie jar across steps (e.g., login → about page).
- `flows.toml` support with:
  - Flow-level metadata: `description`, ordered `steps = [...]`.
  - Step definitions under `[flows.<name>.<step>]` tables.
- Per-step **assertions**:
  - `max_latency_ms` – fail a step if latency exceeds this threshold.
  - `body_must_contain` – fail if response body does **not** contain a string.
  - `body_must_not_contain` – fail if response body **does** contain a string.
- **Variable extraction and interpolation**:
  - `extract_regex` – pull a value out of a response body.
  - `store_as` – save the extracted value into a named variable.
  - `require_extracted` – fail the step if extraction fails.
  - Use stored vars in later steps via `{var_name}` placeholders in `url` and `body_template`.
- Flow-level logging:
  - `<prefix>.jsonl` – one JSON object per step with timing, size, ok/error status, and assertion messages.
  - `<prefix>.summary.md` – human-readable Markdown summary:
    - Overall pass/fail status
    - Steps, failures, average latency
    - Per-step table with status, latency, bytes, and errors.

### Changed

- Flow execution safety:
  - `http-flow` now respects `--env` and `--i-understand-prod`, mirroring `http-fuzz`:
    - Refuses to run with `--env prod` unless `--i-understand-prod` is present.
- README:
  - Added **Stateful flows (v0.3)** section with examples for `flows.toml`, variable extraction, and flow reports.
  - Documented example run for `example-login-sequence` and `example-login-sequence-vars`.

---

## [0.2.0] – 2025-12-07

**Richer logging and Markdown summaries.**

### Added

- Summary generation when `--output` is provided to `http-fuzz`:
  - `<name>.jsonl` – one JSON object per payload (unchanged core format).
  - `<name>.summary.json` – machine-readable rollup including:
    - Target (method, URL)
    - Environment and runtime config
    - Total payloads, error counts, error rate
    - Status code histogram
    - Latency stats (min / max / mean / p50 / p90 / p99)
    - Sample error payloads (when any exist).
  - `<name>.summary.md` – Markdown report suitable for GitHub / VS Code:
    - Target details (method, URL, env, wordlist)
    - Totals and error rate
    - Status code table
    - Latency table
    - Error / anomaly samples list.
- `write_run_summaries(...)` helper to keep summary generation logic centralized.

### Changed

- `logging_utils.write_results_jsonl`:
  - Uses `dataclasses.asdict` for `Result`.
  - Ensures timestamps are serialized as ISO 8601 UTC strings.
- README:
  - Added **Logging and reports (v0.2)** section with example `*.summary.json` and `*.summary.md` outputs.
  - Documented how to use `--output` to drive reporting.

---

## [0.1.0] – 2025-12-06

**Initial HTTP fuzzing engine.**

### Added

- `cate` CLI with `http-fuzz` subcommand:
  - Target URL with `{payload}` placeholder support.
  - Supports `GET` and `POST` (and arbitrary HTTP methods).
- Core fuzzing capabilities:
  - Wordlist-driven payload injection.
  - `{payload}` substitution in URL query string or path.
  - `--body-template` to inject `{payload}` into POST bodies
    (e.g., `user=admin&pass={payload}`).
  - `--header` repeated flag for arbitrary HTTP headers.
  - `--concurrency` for async parallel requests.
  - `--timeout` per-request timeout controls.
- Safety features:
  - `--max-rps` global requests-per-second governor.
  - `--stop-on-error-rate` to stop when recent error fraction is too high.
  - `--env` label (`dev`, `stage`, `prod`), with a guardrail:
    - Refuses to run against `--env prod` unless `--i-understand-prod` is provided.
- Profile system (`profiles.toml`):
  - Named profiles under `[profiles.<name>]` with URL, method, wordlist, body template, etc.
  - `--profile` flag to run fuzz jobs from a profile instead of raw CLI flags.
- JSONL output:
  - One line per payload with:
    - `payload`, `status_code`, `elapsed_ms`, `content_length`, `error`, `timestamp`.
- CLI summary:
  - Groups responses by `(status_code, content_length)`.
  - Prints samples and highlights “rare” response shapes as potential outliers.

---

## Versioning

CATE currently uses **semantic-style version labels** (e.g., `0.1.0`, `0.2.0`, `0.3.0`) with:

- **0.x** – early development / experimental
- **PATCH** – bugfixes and minor internal improvements
- **MINOR** – new features and behavior, backwards compatible where possible

