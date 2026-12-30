# PhishLab test evidence

**350 tests passed** on December 30, 2026 UTC. The application grouped three related messages into one campaign and kept the high-risk comparison message separate.

## Terminal results

[Run 52791946017](https://github.com/vegbiryanni/PhishLab/actions/runs/52791946017) · [Source a6c2c6af2ed2](https://github.com/vegbiryanni/PhishLab/tree/a6c2c6af2ed223cdfa4c9f1d3a2496e315050a7c) · [Job timestamps](test-results/terminal/actions.json) · [Troubleshooting](troubleshooting.md)

**Repeat all five checks** · In **Actions → PhishLab integration evidence → Run workflow**, select the branch. The [workflow](../.github/workflows/integration-evidence.yml) runs two jobs on Ubuntu 24.04. The [terminal script](scripts/terminal.sh) runs each check in xterm and captures its window after the command succeeds. The [Compose runner](scripts/compose.sh) builds the services and waits for them to become healthy before the browser tests.

| Check | Result | Terminal screenshot | Report from the same run |
| --- | --- | --- | --- |
| Bandit | 13,682 lines, zero findings | [Bandit](screenshots/bandit.png) | [JSON](scan-reports/terminal/bandit.json) |
| Backend | 76 passed, one deprecation warning | [pytest](screenshots/backend.png) | [JUnit](test-results/terminal/backend.xml) |
| Frontend | 269 passed in 27 files | [Vitest](screenshots/frontend.png) | [JUnit](test-results/terminal/frontend.xml) |
| Playwright | 5 passed, zero retries | [Chromium](screenshots/playwright.png) | [JUnit](test-results/terminal/browser.xml) |
| Docker Compose | 5 healthy, database OK | [Service and API health](screenshots/compose.png) | [Services](execution-logs/terminal/services.txt) · [JSON](test-results/terminal/health.json) |

The `phishlab-unit` artifact contains Bandit, pytest and Vitest results. The `phishlab-reports` artifact contains Compose, Playwright and the [access and campaign checks](test-results/terminal/investigation.json). The [JUnit export](scripts/clean_junit.py) checks for failed, skipped or empty suites and removes hostnames, properties, console output and embedded URL credentials.

### Repeat individual checks

Start in a clean checkout of the linked source revision. The screenshots show the exact tool versions and arguments. For the first three checks, use Python 3.12 with [development requirements](../backend/requirements-dev.txt), Node 24 with the [package lock](../frontend/package-lock.json), and jq. Install the dependencies with `python -m pip install -r backend/requirements-dev.txt` in a virtual environment and `npm ci --prefix frontend`. Create an empty `capture/` directory at the repository root.

| Inputs | Command from the repository root |
| --- | --- |
| [Python application](../backend/app/) | `bash evidence/scripts/terminal.sh bandit` |
| [Backend tests](../backend/tests/) | `bash evidence/scripts/terminal.sh backend` |
| [Frontend tests](../frontend/src/) and [Vitest configuration](../frontend/vite.config.ts) | `bash evidence/scripts/terminal.sh frontend` |
| [Compose services](../docker-compose.yml) and [Playwright tests](../frontend/e2e/smoke.spec.ts) | `bash evidence/scripts/compose.sh` |

The Compose command starts with a fresh checkout and creates its own `capture/` directory. It checks the service list and API response before running Chromium with retries disabled. The workflow sets `PHISHLAB_CAPTURE_TERMINAL=1` and installs xterm, Xvfb and ImageMagick to generate the screenshots.

## Reproduction notes and earlier results

The commands below describe the original unit checks and [Compose run](https://github.com/vegbiryanni/PhishLab/actions/runs/52689066322) on December 30. The [earlier job record](test-results/actions.json) and screenshots preserve the original investigation. Use the source linked under [Terminal results](#terminal-results) for the rerun.

![Three sample messages connected to their shared campaign and indicators](screenshots/campaign.png)

## 1. Backend suite

**Files** · [Requirements](../backend/requirements-dev.txt), [fixtures](../backend/tests/conftest.py), [tests](../backend/tests/), [sample corpus](../samples/eml/).

Use source [bcf7651b369a2359d73f1c4f380271e9b3480991](https://github.com/vegbiryanni/PhishLab/tree/bcf7651b369a2359d73f1c4f380271e9b3480991) for sections 1–3. Start each block at the repository root. Use Python 3.12.3 in a fresh virtual environment. The run used pytest 9.2.0 and FastAPI 0.168.4.

```sh
cd backend
python -m pip install -r requirements-dev.txt
python -m pytest -q --junitxml=backend.xml
```

The suite covers parsing, risk calculations, access controls, reports, retention, campaigns and migrations. [Execution excerpt](execution-logs/unit-tests.txt) · [76 cases](test-results/backend.xml)

## 2. Frontend suite

**Files** · [Package lock](../frontend/package-lock.json), [Vitest configuration](../frontend/vite.config.ts), [test setup](../frontend/src/test/setup.ts) and tests under [src](../frontend/src/).

Use Node 24.12.0, npm 11.6.2 and Vitest 4.1.12. Two workers keep the run within a smaller memory budget.

```sh
cd frontend
npm ci --no-audit --no-fund
npm run test:ci -- --maxWorkers=2
```

The command writes `reports/junit-frontend.xml`. The [published JUnit](test-results/frontend.xml) retains case names, timings and outcomes.

## 3. Backend security scan

**Files** · [Application package](../backend/app/), [Jenkins scan configuration](../Jenkinsfile), [development requirements](../backend/requirements-dev.txt).

Run Bandit 1.8.3 in the Python environment from section 1. The command follows the Jenkins scope and excludes the application data directory.

```sh
cd backend
python -m bandit -r app -x app/data -f json -o bandit.json
```

The [report](scan-reports/bandit.json) recorded zero errors, zero skipped tests and zero findings.

## 4. Compose health and Chromium journeys

**Files** · [Workflow](../.github/workflows/integration-evidence.yml), [Compose definition](../docker-compose.yml), [runner](scripts/compose.sh), [browser tests](../frontend/e2e/smoke.spec.ts) and [Playwright configuration](../frontend/playwright.config.ts).

Use [268d99306d93b7a82a9d5d278ab9a0e4c70c99d4](https://github.com/vegbiryanni/PhishLab/tree/268d99306d93b7a82a9d5d278ab9a0e4c70c99d4) for sections 4–6. Run **Actions → PhishLab integration evidence → Run workflow** or use a clean Ubuntu runner with Docker Compose, Node, npm, OpenSSL, curl and jq. The captured run used Compose 5.1.3, Node 24.24.0, npm 11.21.3 and Playwright 1.66.1.

```sh
bash evidence/scripts/compose.sh
```

The script generates temporary credentials, uses a distinct Compose project, waits for all five services, and runs the browser and API checks before cleanup. Start with an empty `capture/` path and available ports 18080 and 18000. The [log](execution-logs/compose.txt) records service health, protected-route behavior, sign-in and administration checks. The [health endpoint](test-results/health.json) returned `ok` for both the service and the database.

## 5. Verify CSRF and role restrictions

**Files** · [HTTP checks](scripts/investigate.cjs), [user endpoint](../backend/app/api/v1/endpoints/users.py) and [authorization tests](../backend/tests/test_api_integration.py).

Run `bash evidence/scripts/compose.sh` from the root. The API checks follow the browser tests. Compare the four entries under `access` in [investigation.json](test-results/investigation.json).

| Operation | Expected | Observed |
| --- | ---: | ---: |
| Administrator creates viewer without CSRF header | 403 | 403 |
| Same request with a valid CSRF header | 201 | 201 |
| Viewer reads the user directory | 403 | 403 |
| Administrator reads the user directory | 200 | 200 |

The controls show that the same endpoint accepts authorized requests. The runner retains the action names and response codes.

## 6. Investigate messages and check correlation

**Files** · [Investigation script](scripts/investigate.cjs), [sample messages](../samples/eml/), [expected corpus behavior](../samples/manifest.json) and [campaign tests](../backend/tests/test_api_workflows.py).

Run `bash evidence/scripts/compose.sh`. The script submits the four files below, waits for the worker, checks exact membership and verifies shared URL and SHA-256 indicators.

| Input under `samples/eml/` | Score | Band | In cluster |
| --- | ---: | --- | --- |
| `17-campaign-cluster-a.eml` | 43 | Medium | Yes |
| `17-campaign-cluster-b.eml` | 43 | Medium | Yes |
| `18-campaign-cluster-b.eml` | 43 | Medium | Yes |
| `04-microsoft-credential-phish.eml` | 72 | High | No |

The [machine report](test-results/investigation.json) records three membership edges and 16 graph nodes. The higher-scoring fourth message stayed separate. The screens show the project's sample corpus and a temporary review account.

[![Completed investigation showing score 43 and the campaign link](screenshots/investigation.png)](screenshots/investigation.png)
