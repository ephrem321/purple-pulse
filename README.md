# purple-pulse

purple-pulse is a command-line lab for testing Windows detections. It generates synthetic process, network, file and registry events, runs a detector over them, and exports matching rules as Sigma YAML. The target identifies the lab host in the records. Simulation and analysis happen locally.

The `full_chain` scenario generates seven events. The regression command checks the detections against labeled attack fixtures and a baseline of 40 benign events. A hash-chained ledger records the run.

## Setup and first run

Use Python 3.11 or newer. From the directory containing `main.py`, create a virtual environment using one of the following commands.

**Windows PowerShell** (use `py -3.11` if you have Python 3.11)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS or Linux**

```sh
python3 -m venv .venv
. .venv/bin/activate
```

With the environment active, install the dependencies and run the tests first. Then run the scenario, regression and ledger check.

```sh
python -m pip install -r requirements.txt
python -m pytest
python main.py --lab-mode --target 127.0.0.1 --scenario full_chain
python main.py --lab-mode --run-regression
python main.py --verify-ledger
```

If PowerShell blocks activation, use `.\.venv\Scripts\python.exe` in place of `python` for each command.

## Example output

Selected lines from a regression run with the included fixtures and default thresholds follow. The full output also gives hit counts for each rule.

```text
  telemetry events: 47   alerts: 7
  detector: recall 100% (7/7 attack events) | false positives 0/40 benign events | precision 100%
  sigma rules exported: 7
  regression: PASSED
```

| Path | Contents |
| --- | --- |
| `output/telemetry.jsonl` | Input events, one JSON object per line |
| `output/alerts.json` | Detection IDs, affected events and reasons for each alert |
| `output/sigma/*.yml` | Experimental Sigma rules exported from confirmed detections |
| `output/report.json` | Run verdict, detector metrics and per-rule evaluations |
| `output/audit_ledger.jsonl` | Hash-linked records spanning runs that share this ledger |

Use a fresh `--output-dir` to preserve a run on its own. Reusing a directory updates the report and event files and can leave Sigma files from earlier scenarios. Use `--ledger PATH` to share audit history across output directories.

## Run in Docker

From the repository root, use Docker with the Compose plugin. The build downloads the base image and dependencies. Both services run with networking disabled, a read-only root filesystem, dropped Linux capabilities and an unprivileged user.

```sh
docker compose build
docker compose run --rm purple-pulse
docker compose --profile test run --rm purple-pulse-tests
docker compose run --rm purple-pulse --lab-mode --run-regression
docker compose run --rm purple-pulse --verify-ledger
```

The default service runs `full_chain` on `127.0.0.1`. Results persist in the Compose project's `pp-output` volume. To retrieve them, create a service container attached to the same volume and copy the files into a fresh host directory. The service name works with a custom Compose project name. [Docker Compose copy reference](https://docs.docker.com/reference/cli/docker/compose/cp/)

```sh
mkdir docker-output
docker compose create purple-pulse
docker compose cp purple-pulse:/app/output/. ./docker-output/
```

## GitHub Actions

On pushes and pull requests, [the workflow](.github/workflows/ci.yml) runs pytest, the detection regression, ledger verification and an independent pySigma check on Ubuntu (Python 3.11) and Windows (Python 3.12). A separate Linux job builds the image, runs the scenario, verifies the persisted ledger and runs the container tests. Download `sigma-rules` under **Artifacts** on the workflow run page to obtain the checked YAML files.

The regression defaults require 100% recall and zero false positives on the fixtures. A missed detection or a benign fixture that triggers an alert fails the check with exit code `1`. Branch protection can make that check a condition of merging.

## Authorized use and scope

Use targets you own or have permission to test. Simulation, replay, regression and fixture generation require `--lab-mode`. The default allowlist contains `localhost`, `127.0.0.1/32` and `10.10.0.0/24`. Regression uses `127.0.0.1` unless you pass `--target`. Hostnames are matched literally, without DNS lookups.

Review changes to `config/scope.json`. Additional networks must fit entirely within loopback, RFC 1918 private IPv4 or IPv6 unique-local space. Public ranges and CIDRs with host bits set are rejected. Listing scenarios and verifying the ledger are read-only actions.

```sh
python main.py --list-scenarios
python main.py --lab-mode --target localhost --replay fixtures/attack_telemetry.jsonl
python main.py --lab-mode --run-regression --output-dir output/ci --json
python main.py --help
```

| Exit code | Meaning |
| --- | --- |
| `0` | Requested action succeeded |
| `1` | Detection, regression or ledger check failed |
| `2` | Invalid arguments or input, or a file operation failed |
| `3` | Missing lab acknowledgment, disallowed target or invalid scope file |

## Threat model and ledger verification

The simulator constructs event data. Command lines are strings, registry entries are fields, and synthetic external destinations use documentation addresses. Tests exercise the simulator with socket creation and DNS resolution blocked. A passing regression measures behavior on the supplied fixtures. Check the exported rules against representative telemetry before using them for alerting.

The ledger links each record to its predecessor with SHA-256. After an important run, save its head hash and entry count in a separate trusted location. A chain check detects broken links and edited records. An external anchor also detects tail deletion or a rewrite that changes the final digest.

```sh
python main.py --verify-ledger --json
```

To verify the **same snapshot** later, substitute the saved values for `HEAD_HASH` and `ENTRY_COUNT`.

```sh
python main.py --verify-ledger --expected-head HEAD_HASH --expected-entries ENTRY_COUNT
```

Appending another run changes both values. Archive a ledger snapshot when you need to verify a particular run after additional entries have been written.

## Architecture

```mermaid
flowchart LR
    CLI[CLI] --> Guard[Lab mode and scope]
    Guard --> Input[Simulator or fixture reader]
    Input --> Detect[Behavioral rules and anomaly scoring]
    Detect --> Export[Sigma export]
    Export --> Evaluate[Fixture checks]
    Evaluate --> Report[Report and exit status]
    Guard --> Ledger[Audit ledger]
    Detect --> Ledger
    Evaluate --> Ledger
```

| Rule | Detection | ATT&CK technique |
| --- | --- | --- |
| PP-001 | Encoded PowerShell command | T1059.001 |
| PP-002 | External connection on a nonstandard port | T1041 |
| PP-003 | Run or RunOnce registry value pointing to a writable path | T1547.001 |
| PP-004 | Scheduled task with risky attributes | T1053.005 |
| PP-005 | Event log cleared with wevtutil | T1070.001 |
| PP-006 | Certutil used to download content | T1105 |
| PP-007 | Certutil or BITSAdmin writing to a writable directory | T1105 |

The benign fixtures include a scheduled backup, a certificate hash operation and internal traffic on port 8080. Anomaly-only alerts can appear in `alerts.json`. Sigma exports come from rules with explicit detection logic.

## Validate and develop rules

After a regression run, check the YAML files with the same independent parser used in CI.

```sh
python -m pip install -r requirements-sigma.txt
python tools/check_sigma.py output/sigma
```

pySigma checks rule syntax and conditions. Verify field mappings and query behavior in your intended SIEM before rollout. [pySigma](https://github.com/SigmaHQ/pySigma)

The detector and its Sigma templates live in `src/blue_detector.py`. Rule evaluation lives in `src/sigma_exporter.py`. When changing coverage, update the matcher, its template and representative attack and benign cases together. The following command regenerates the two committed JSONL fixtures. Review their diff before committing.

```sh
python main.py --lab-mode --write-fixtures fixtures
python -m pytest
python main.py --lab-mode --run-regression
```

## License

[MIT License](LICENSE)
