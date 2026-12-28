
⚠️ **Disclaimer (placeholders):** All domains, endpoints, org names, usernames, and credentials below are **examples**.
 Replace them with values for **systems you own or have explicit permission to test**.

# CATE — Calypso Automated Testing Engine

Local-first HTTP fuzzing, brute-force simulation, and behavioral response analysis.  
Part of the Calypso Integrity Platform.

CATE is a lightweight, safety-gated HTTP fuzzing engine for controlled security testing of your own systems.

It currently supports:

- GET and POST fuzzing  
- Payload injection via `{payload}` placeholders  
- Body templating  
- Custom headers  
- Rate limiting  
- Error-rate shutdown  
- Profile-based execution via `profiles.toml`  
- Response grouping and outlier detection  

This is v0.1, intentionally simple, fast, and local-first.

## Design Principles

CATE is built around a strict set of reasoning guarantees that govern how observations,
signals, and verdicts are produced.

These guarantees are defined in the formal invariants document:

➡️ **[CATE Formal Invariants](docs/invariants.md)**

## Get CATE (clone + install)

### 1) Clone the repo
```bash
git clone https://github.com/sorenessen/cate.git
cd cate
```
### 2) Create virtual environment
```bash
python3 -m venv .venv
source .venv/bin/activate          # macOS/Linux
# .\.venv\Scripts\activate         # Windows (PowerShell)
```
### 3) Install dependencies + CATE
```bash
python -m pip install -U pip
pip install -r requirements.txt
pip install -e .
```
### 4) Confirm it works
```bash
python -m cate.cli --help
python -m cate.cli http-fuzz --help
python -m cate.cli http-flow --help
python -m cate.cli sign-in --help
```
### 5) Update to latest version
```bash
cd cate
git pull
pip install -r requirements.txt
pip install -e .
```
### 6) Reporting with Chromium (required for interactive HTML offline reports)
```bash
pip install playwright
playwright install chromium
```

### Verify (repo self-check)
From the repo root:
```bash
./scripts/verify.sh
```
This writes `logs/verify/pass.report.html`, `pass.summary.md`, `pass.exit.pass.png`, etc.


## Table of Contents
- [Features](#features)
  - [Safe by default](#safe-by-default)
  - [GET / POST fuzzing](#get--post-fuzzing)
  - [Sign-in tests (`cate sign-in`)](#sign-in-tests-cate-sign-in)
  - [Custom headers](#custom-headers)
  - [Rate limiting and error controls](#rate-limiting-and-error-controls)
- [Interactive Reports (HTML)](#interactive-reports-html)
- [The app (`cate app`)](#the-app-cate-app)
- [Job files (`cate run`)](#job-files-cate-run)
- [Pull request checks (`cate ci` and the GitHub Action)](#pull-request-checks-cate-ci-and-the-github-action)
- [Safety limits (`cate limits`)](#safety-limits-cate-limits)
- [Profiles (`profiles.toml`)](#profiles-profilestoml)
- [Output format (JSONL)](#output-format-jsonl)
- [Logging and reports (v0.2)](#logging-and-reports-v02)
  - [Example](#example)
- [Stateful flows (v0.3)](#stateful-flows-v03)
  - [Flow definitions (`flows.toml`)](#flow-definitions-flowstoml)
  - [Optional assertions (v0.3.0)](#optional-assertions-v030)
  - [Running a flow](#running-a-flow)
  - [Flow logs & Markdown reports](#flow-logs--markdown-reports)
  - [Flow variables and interpolation (v0.3.1)](#flow-variables-and-interpolation-v031)
- [Safety flags](#safety-flags)
- [Project structure](#project-structure)
- [Roadmap](#roadmap)
- [Maintainer](#maintainer)


---

## Features

### Safe by default

- Any target that is not on this machine or a private network is treated as production.
- Refuses production unless you say otherwise: `--env dev` or `--env stage` for a public test system you are authorized to test, or `--i-understand-prod`.
- Designed for local and dev environments first.

---

### GET / POST fuzzing

Inject `{payload}` into URLs:

```text
https://example.com/?q={payload}
```

Use body templates for POST:

```text
user=admin&pass={payload}
```

---

### Sign-in tests (`cate sign-in`)

`http-fuzz` judges a login by its response codes. `cate sign-in` answers a sharper question, because
you give it test accounts whose correct passwords it knows:

> If someone guesses passwords against this login, do they get in before it blocks them?

Fixed code decides the verdict and the exit code — **pass** (0), **fail** (3) or **inconclusive** (1):

1. It first signs in with a correct test password and then a wrong one. If it cannot tell the two
   apart, the run is **inconclusive**: the rules are wrong, so nothing was really tested.
2. If more test accounts are opened than `--max-opened` allows, the test **fails** — even if a block
   stopped the guessing later.
3. If the attack could never have worked (no account's real password was in the guess list), or a
   correct password was tried but not accepted, the run is **inconclusive**.
4. If nobody got in and the login blocked the guessing in time, the test **passes**.

```bash
python -m cate.cli sign-in \
  --url http://127.0.0.1:8901/login \
  --accounts examples/ci/signin-accounts.csv \
  --passwords examples/ci/signin-passwords.txt \
  --success-when "status 200" --wrong-when "status 401" --blocked-when "status 429" \
  --output runs/login
```

- **Local targets only.** Unlike `http-fuzz`, there is no production path and no override.
- **It stops at the door.** Once a guess works, CATE stops trying that account and never uses the session.
- **No password is ever written to an output file.** Results say "guess 9 on account analyst".
- The accounts file is `name,password,role` (role is `target` or `real-person`). Only `target`
  accounts are attacked. The rules accept `status N`, `redirect`, `redirect to <path>`,
  `text <words>`, `no text <words>` and `header <name>`.

Try it against the bundled practice site:

```bash
python3 examples/ci/signin_site.py &
python -m cate.cli run examples/ci/jobs/safe-signin.toml   # passes: the login blocks in time
python -m cate.cli run examples/ci/jobs/weak-signin.toml   # fails: a guess gets in
```

---

### Custom headers

```bash
python -m cate.cli http-fuzz \
  --url "https://example.com/api" \
  --method GET \
  --header "Authorization: Bearer TOKEN" \
  --header "X-Test: 123" \
  --wordlist ./wordlist.txt
```

---

### Rate limiting and error controls

`--max-rps` sets a global requests-per-second limit. Requests are spaced evenly, and redirects and
retries count too. It must be above 0.

`--stop-on-error-rate` stops the run if recent errors exceed a threshold.

---

## Interactive Reports (HTML)

CATE generates a **self-contained, offline HTML report** for every run.
This report is the primary human-facing artifact.

Before anything is printed or written, CATE hides the secrets it recognizes: sensitive headers,
cookie values, `--var` and `--header` values in the recorded command, values with a name such as
`token` or `password`, and those same values wherever they appear again. It cannot recognize every
secret. Fuzz payloads and the response text of failed steps are kept as evidence, so check a report
before you share it. `--vars-dump` prints captured values on screen unchanged.

The HTML report includes:

- Executive summary with severity and confidence
- Key findings and recommended actions
- Linked artifacts (JSON, Markdown, signals)
- Interactive run details (filter, search, expand)
- Embedded raw data (no external dependencies)

### Generate a report (http-flow)

```bash
cate http-flow \
  --flows-file flows/tmp-redirect.toml \
  --flow redirect-demo \
  --output logs/demo \
  --mode recon
  ```

---
## The app (`cate app`)

`cate app` opens a page in your browser where you can build a test, check it and run it, with no
commands to remember:

```bash
cd my-tests          # the folder that holds your word lists and flows.toml
cate app             # opens http://127.0.0.1:8787/
```

- **Jobs** lists the job files in `jobs/`. **New job** starts one.
- **Settings** has a labeled field for each option. Problems appear as you type, and a job
  cannot be saved until they are fixed. A secret header or variable must be written as
  `${NAME}`. The app saves the reference and never the secret.
- For a step-by-step test, pick the flow and the app lists its steps. Steps are edited in
  `flows.toml` for now.
- **Run** has **Preview**, which shows what would be sent and sends nothing, and **Start run**.
  The output appears as it runs, and the report and result files are linked when it finishes.
  Each run is kept in `runs/`.
- **Run history** lists past runs, including those from before the app was last started. Filter by
  job or result, open a run to see what it found, its reports and the settings it used, or tick two
  runs to compare them. **Run this job again** opens the job as it is now, and says so if its
  settings have changed. To remove a run from the list, delete its folder in `runs/`.

The app saves ordinary job files, so a job made in the app runs the same way with `cate run`
and in a build pipeline. Every run goes through `cate run`, so the production guard, the rate
limits and your safety limits apply exactly as they do on the command line. A production target
needs the production box ticked each time.

The app only answers on `127.0.0.1` and only to its own page. It loads nothing from the internet.
Options: `--dir PATH` (default: the current folder), `--port N` (default 8787), `--no-browser`.

Not in this version: editing flow steps in the app and live charts. A run that is stopped keeps
what it printed but no results. History covers runs started in the app, not `cate run` typed on the
command line.

## Job files (`cate run`)

A job file saves everything a test needs, so it can be run again the same way, by a person or a
build pipeline. Save what you just typed by adding `--save-job`:

```bash
cate http-fuzz --url http://127.0.0.1:8000/login --method POST \
  --body-template "username=analyst&password={payload}" --wordlist passwords.txt \
  --header "Authorization: Bearer $TOKEN" --max-rps 20 --mode auth-pressure --fail-on high \
  --dry-run --save-job jobs/login.toml
```

```toml
# jobs/login.toml
[job]
command = "http-fuzz"

[settings]
url = "http://127.0.0.1:8000/login"
method = "POST"
body_template = "username=analyst&password={payload}"
wordlist = "../passwords.txt"
header = ["Authorization: Bearer ${CATE_HEADER_AUTHORIZATION}"]
max_rps = 20.0
fail_on = "high"
mode = "auth-pressure"
```

Run it, adding any options you want to change. Options typed after the file win over it:

```bash
CATE_HEADER_AUTHORIZATION=... cate run jobs/login.toml
cate run jobs/login.toml --dry-run --max-rps 5
```

- **Settings** use the command's own option names (`max_rps` or `max-rps`), so a job can do nothing
  the command line cannot. `[job] command` is `http-fuzz`, `http-flow` or `sign-in`. Flow variables can be a list
  (`var = ["base=http://127.0.0.1:8000"]`) or a table (`var = { base = "http://127.0.0.1:8000" }`).
- **Secrets are never saved.** `--save-job` replaces secret header and variable values with
  `${NAME}`, read from the environment when the job runs, and tells you which variables to set. A
  secret in any other setting, such as a token in the URL, stops the save. A missing variable stops
  the run.
- **Paths** to input files (`wordlist`, `flows_file`) are relative to the job file. Output paths are
  relative to where you run it.
- **Some options must be typed** each time and cannot be saved: `--i-understand-prod` and
  `--dry-run`.

---

## Pull request checks (`cate ci` and the GitHub Action)

The same job files can check every pull request. This workflow starts your app inside the pipeline,
runs two jobs against it, and blocks the pull request if a release gate fails:

```yaml
# .github/workflows/security-check.yml
name: security-check
on: pull_request

permissions:
  contents: read
  pull-requests: write      # for the summary comment

jobs:
  cate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./start-my-app.sh &      # your app, and wait until it answers
      - uses: sorenessen/cate@main    # better: a full commit ID you have reviewed
        with:
          jobs: |
            jobs/login.toml
            jobs/search.toml
```

To make it block merging, add the job as a required check in the repository's branch rules.

| Input | Default | What it does |
|---|---|---|
| `jobs` | required | Job files, one per line. Patterns such as `jobs/*.toml` work. |
| `fail-on` | `high` | Gate for an `http-fuzz` job that sets no `fail_on` of its own. |
| `comment` | `true` | Puts the summary on the pull request and updates it on each run. |
| `results` | `cate-results` | Folder for the results. |
| `artifact-name` | `cate-results` | Name of the saved results. Leave it empty to save nothing. |

The summary is also on the workflow run's own page, so the check still works where the comment is not
allowed, such as pull requests from forks.

**Other pipelines.** The action is a thin wrapper around a command you can run anywhere:

```bash
cate ci jobs/login.toml "jobs/api-*.toml" --results cate-results
```

It writes `junit.xml`, which Jenkins, GitLab and others can read, `summary.md`, and a folder of reports
for each job. It exits with 0 if every job passed, 3 if a job failed, and 1 if a job could not run. A
job that was refused, a missing file, a pattern that matches nothing and a target that never answers all
fail the check. A step-by-step job fails when any step fails.

**Before you use it**

- **Production is always refused.** Confirming a production target needs a person each time, so there is
  no option for it here. Test a copy of your app started in the pipeline, or a test system with
  `env = "dev"` or `"stage"` in the job file.
- **A pull request can change the job files, the limits file and the workflow itself.** Require review for
  those paths, for example with a `CODEOWNERS` file. Do not run this on `pull_request_target`, which
  would give code from a fork your secrets.
- **Results may be public.** In a public repository, anyone signed in to GitHub can download saved results.
  CATE hides the secrets it recognizes, but the files hold text from the tested system.

This repository tests its own action on every pull request, against the practice site in
[`examples/ci`](examples/ci): one login that must pass and one that must fail.

---

## Safety limits (`cate limits`)

A security officer can set limits that no job, profile or option can go above. Copy
[`cate-limits.example.toml`](cate-limits.example.toml) and keep what you need:

```toml
max_rps = 20
max_concurrency = 10
allowed_envs = ["dev", "stage"]
allowed_hosts = ["127.0.0.1", "localhost", "*.staging.example.com"]
```

CATE reads every one of these files that exists, and the strictest value wins, so adding a file can
only tighten the limits:

1. the file named by `CATE_LIMITS` (it must exist if the variable is set);
2. `~/.config/cate/limits.toml`;
3. `cate-limits.toml` in the folder CATE is run from, for limits kept and reviewed with a project.

A run that would go above a limit is refused before anything is sent. `allowed_hosts` also holds
during the run: a redirect to a host that is not listed is not followed, even if `--allow-host` names
it. A limits file that cannot be read or checked stops every run. `cate limits` shows the limits in
effect and the file each one comes from.

These limits stop mistakes and keep a shared machine or pipeline within agreed bounds. Anyone who can
edit the files, or run their own copy of CATE, can change them.

---

## Profiles (`profiles.toml`)

You can define reusable configurations:

```toml
[profiles.example-login-dev]
url = "https://example.com/login.php"
method = "POST"
wordlist = "./cate/tests/test_wordlist.txt"
body_template = "user=admin&pass={payload}"
placeholder = "{payload}"
concurrency = 2
timeout = 10.0
max_rps = 0.5
stop_on_error_rate = 0.5
env = "dev"
```

A flag you type on the command line wins over the same setting in the profile.

Run the profile:

```bash
python -m cate.cli http-fuzz \
  --profile example-login-dev \
  --output ./logs/example-login.jsonl
```

---

## Output format (JSONL)

Each line contains one result:

```json
{
  "payload": "password",
  "status_code": 200,
  "elapsed_ms": 103.4,
  "content_length": 2512,
  "error": null,
  "timestamp": "2025-12-06T21:59:31.471253Z"
}
```

This can be consumed by Elastic, Splunk, Datadog, Loki, pandas, etc.

---

## Logging and reports (v0.2)

When you pass `--output`, CATE writes a structured JSONL log for every payload, and also generates two summary artifacts:

- `run.jsonl` – one JSON object per payload  
- `run.summary.json` – machine-readable rollup (totals, error rate, latency stats, status counts, sample errors)  
- `run.summary.md` – human-friendly Markdown report  

### Example

```bash
python -m cate.cli http-fuzz \
  --profile example-login-dev \
  --output ./logs/example-login.jsonl
```

Creates:

- `logs/example-login.jsonl`  
- `logs/example-login.summary.json`  
- `logs/example-login.summary.md`

### `*.summary.json` example

```json
{
  "generated_at": "2025-12-07T02:03:36.782954Z",
  "target": {
    "method": "POST",
    "url": "https://example.com/login.php"
  },
  "env": "dev",
  "wordlist": "./cate/tests/test_wordlist.txt",
  "concurrency": 2,
  "timeout_seconds": 10.0,
  "max_rps": 0.5,
  "stop_on_error_rate": 0.5,
  "total_payloads": 4,
  "error_count": 0,
  "error_rate": 0.0,
  "status_counts": {
    "200": 4
  },
  "latency": {
    "count": 4,
    "min_ms": 100.43,
    "max_ms": 930.23,
    "mean_ms": 350.12,
    "p50_ms": 210.77,
    "p90_ms": 880.54,
    "p99_ms": 925.00
  },
  "error_examples": []
}
```

### `*.summary.md` includes:

- Target details  
- Totals and error rate  
- Status code table  
- Latency statistics  
- Error/anomaly examples  

---

## Stateful flows (v0.3)

CATE supports **multi-step, stateful HTTP flows** using `flows.toml` and the `http-flow` command.

Example flow:

```toml
[flows.example-login-sequence]
description = "Login as admin, then fetch about page."
steps = ["login", "about"]

[flows.example-login-sequence.login]
method = "POST"
url = "https://example.com/login.php"
body_template = "user=admin&pass={password}"
capture_cookies = true

[flows.example-login-sequence.about]
method = "GET"
url = "https://example.com/about.html"
expect_status = 200
```

### Optional flow assertions

```toml
max_latency_ms = 10.0              # Fails if greater than 10.0
body_must_contain = "about"        # Fails if value is absent
```

---

## Running a flow

Dry run:

```bash
python -m cate.cli http-flow \
  --flow example-login-sequence \
  --dry-run
```

Full run:

```bash
python -m cate.cli http-flow \
  --flow example-login-sequence \
  --output logs/example-flow
```

Produces:

- `logs/example-flow.jsonl`  
- `logs/example-flow.summary.md`

## Flow logs & Markdown reports

```markdown
# ✅ Flow Passed

## Overview

| Metric    | Value      |
|-----------|------------|
| Steps     | 2          |
| Failures  | 0          |
| Avg latency | 259.79 ms |

## All Steps

| Step  | Method | URL                                  | Status | OK  | Latency (ms) | Bytes | Error |
|-------|--------|---------------------------------------|--------|-----|--------------:|------:|-------|
| login | POST   | https://example.com/login.php       | 200    | ✅  | 421.0         | 2512  |       |
| about | GET    | https://example.com/about.html      | 200    | ✅  | 98.6          | 19298 |       |

_Report generated by **CATE v0.3**_
```
---

## Listing available flows

To see what flows are defined in `flows.toml`:

```bash
python -m cate.cli http-flow --list
```
#### Example output:

```[CATE] Available flows:
  - example-login-sequence: Login as admin, then fetch about page.
  - example-login-sequence-vars: Login as admin, then fetch about page (with variable extraction demo).
```
## Using a custom flows.toml file

By default, CATE looks for a file named flows.toml in the current working directory.

You can override this with `--flows-file`:

### List flows from a specific file
`python -m cate.cli http-flow --flows-file ci/flows-ci.toml --list`

### Run a specific flow from that file
```
python -m cate.cli http-flow \
  --flows-file flows.toml \
  --flow example-login-sequence-vars \
  --output logs/dev-flow-safe-flowsfile
```

A flow in the file you name always wins over a flow with the same name in a `flows/` folder beside it.

Check flows without sending anything with `--lint`. It reports missing steps, misspelled settings and
wrong types. A flow with any of these errors is refused instead of being run in part.

This is useful when you:

- Keep separate flow definitions for local vs CI.

- Want to ship example flows with the repo, but use a different file in your own environment.

---

## Flow variables and interpolation (v0.3.1)

Flows can extract values from one step and reuse them later using simple
**regex capture + `{name}` interpolation**.

Example:

```toml
[flows.example-login-sequence-vars]
description = "Login as admin, then fetch about page (with variable extraction demo)."
steps = ["login", "about", "echo"]

[flows.example-login-sequence-vars.login]
method = "POST"
url = "https://example.com/login.php"
body_template = "user=admin&pass={password}"
capture_cookies = true

# Pull a marker out of the login page and store it as 'marker'
extract_regex = "Login or Sign Up"
store_as = "marker"
require_extracted = true

[flows.example-login-sequence-vars.about]
method = "GET"
url = "https://example.com/about.html?m={marker}"
expect_status = 200
body_must_contain = "About"

[flows.example-login-sequence-vars.echo]
method = "GET"
url = "https://example.com/about.html?marker={marker}&step=echo"
expect_status = 200
```
### Example Run (3-Step Variable Flow)
#### Below is a real execution of the variable-enabled flow:
```
python -m cate.cli http-flow \
  --flow example-login-sequence-vars \
  --output logs/example-flow-vars
```
#### Produces console output:
```
[CATE] Loaded flow 'example-login-sequence-vars'
[CATE] Description: Login as admin, then fetch about page (with variable extraction demo).
[CATE] Steps:
  1. login -> POST https://example.com/login.php       (capture_cookies=True, expect_status=None)
  2. about -> GET  https://example.com/about.html?m={marker}
  3. echo  -> GET  https://example.com/about.html?marker={marker}&step=echo

[CATE] Executing flow (v0.3.0 stateful HTTP run) in env=dev (timeout=10.0s, max_rps=2.0)…

[CATE] Flow results:
[OK] login: POST https://example.com/login.php
     → status=200, 355.9 ms, 2512 bytes

[OK] about: GET https://example.com/about.html?m=Login or Sign Up
     → status=200, 92.5 ms, 19298 bytes

[OK] echo: GET https://example.com/about.html?marker=Login or Sign Up&step=echo
     → status=200, 101.7 ms, 19298 bytes

[CATE] Flow logs written to:
  logs/example-flow-vars.jsonl
  logs/example-flow-vars.summary.md

[CATE] Flow completed successfully.
```
#### And the generated Markdown report (example-flow-vars.summary.md) looks like:

✅ Flow Passed

## Overview

| Metric | Value    |
|--------|----------|
| Steps  | 3        |
| Failures | 0      |
| Avg latency | 399.60 ms |

## All Steps

| Step  | Method | URL                                                                | Status | OK  | Latency (ms) | Bytes | Error |
|-------|--------|--------------------------------------------------------------------|--------|-----|--------------:|-------:|-------|
| login | POST   | https://example.com/login.php                                   | 200    | ✅  | 1008.6       | 2512  |       |
| about | GET    | https://example.com/about.html?m=Login or Sign Up               | 200    | ✅  |   88.6       | 19298 |       |
| echo  | GET    | https://example.com/about.html?marker=Login or Sign Up&step=echo | 200    | ✅  |  101.7       | 19298 |       |

_Report generated by **CATE v0.3 — Calypso Automated Testing Engine**_


How it works:

- extract_regex is run against the response body of login.

- The first match is stored under the key given by store_as
(here: marker).

- Later steps can use {marker} anywhere in url or body_template.

- If require_extracted = true and no match is found, the step fails.

This lets you chain flows like:

1. Log in and grab a CSRF token, marker, or one-time link.

2. Feed that value into a follow-up request.

3. Assert that the flow as a whole behaved as expected.

---



---

## Safety flags

| Flag | Description |
|------|-------------|
| `--env dev` | Environment label. Without it, local targets are `dev` and everything else is `prod` |
| `--fail-on high` | `http-fuzz`: exit with code 3 at or above this severity, to gate a release |
| `--mode auth-pressure` | Reports a login that refuses 20 or more attempts without ever slowing the caller |
| `--i-understand-prod` | Required to run on prod |
| `--allow-host HOST` | Also allow requests to this host, for example one the target redirects to |
| `--max-rps` | Requests-per-second governor, including redirects and retries |
| `--stop-on-error-rate` | Auto-shutdown on high error rate |

CATE only contacts the hosts you name before the run: the target, the hosts in the flow, and any
`--allow-host`. A run against local targets may also reach other local hosts. Redirects and captured
values cannot add a host. A redirect to any other host is not followed: `http-fuzz` records the
redirect response, and `http-flow` fails the step. When an allowed redirect goes to another host or
port, secret headers such as `Authorization` and `X-Api-Key` are left out.

---

## Project structure

```text
cate/
  cli.py
  engine.py
  models.py
  logging_utils.py
  profiles.py
  flows.py
  jobs.py         # job files
  ceilings.py     # safety limits
  app/            # cate app: server.py and the page in static/
  tests/
jobs/             # job files (cate app saves here)
profiles.toml
flows.toml
logs/
```

---

# Start lab
colima start
docker compose -f lab/docker-compose.yml up -d --build

# Run WAF burst
cate http-fuzz \
  --url "http://localhost:8080/login?b={payload}" \
  --wordlist /tmp/payloads_safe.txt \
  --concurrency 20 \
  --max-rps 100 \
  --timeout 2 \
  --output logs/waf-burst-safe.jsonl

# Inspect artifacts
tail -n 5 logs/waf-burst-safe.jsonl
cat logs/waf-burst-safe.summary.md
---

### URL encoding

If your payloads contain spaces, quotes, or path separators and you want safe URL substitution, use:

```
cate http-fuzz \
  --url "http://localhost:8080/login?b={payload}" \
  --wordlist /tmp/payloads_raw.txt \
  --urlencode-payload \
  --output logs/encode.jsonl
Notes:

--urlencode-payload only affects {payload} substitution in the URL.

It does not encode --body-template content.

Example: %00 becomes %2500 because % is encoded as %25.

```

---
## Roadmap

### v0.2  
~~Richer logging & Markdown reports.~~ ✅
### v0.3  
~~Stateful flows, cookie/session support.~~ ✅
### v0.4  
Distributed workers, queues, GUI dashboard. 🛠️

### v0.5  
Calypso Labs ecosystem integration. 🛠️

---

from root directory, run the verify script command:

./scripts/verify.sh
This writes logs/verify/pass.report.html, pass.summary.md, pass.exit.pass.png, etc

Review the file to see what is happening under the hood.


---

## Maintainer

**Soren Essen**  
Principal Engineer & Product Architect, Calypso Labs
