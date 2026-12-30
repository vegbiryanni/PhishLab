# Reproducing and diagnosing the runs

## Admin sign-in reached a different route

**Files** · [Sign-in page](../frontend/src/pages/LoginPage.tsx) and [browser journeys](../frontend/e2e/smoke.spec.ts).

Run `bash evidence/scripts/compose.sh`. In [the first run](https://github.com/vegbiryanni/PhishLab/actions/runs/52688664962), all five services were healthy and the three public journeys passed. Two administrator tests waited for `/` after the application opened `/analysis`.

[The test update](https://github.com/vegbiryanni/PhishLab/commit/268d99306d93b7a82a9d5d278ab9a0e4c70c99d4) checks the analysis heading first. One journey opens Security Overview and checks its dashboard. The other opens User & Access. [All five journeys passed](test-results/browser.xml) on the next run.

## Temporary file errors on Windows

**Files** · [pytest fixtures](../backend/tests/conftest.py) and [Vitest configuration](../frontend/vite.config.ts).

If upload tests return HTTP 500 or Vitest reports an `EPERM` rename, use a private writable temporary directory for the test processes. From the repository root in PowerShell, set the following values for the current session and repeat the affected suite.

```powershell
$testTemp = New-Item -ItemType Directory -Path (Join-Path $PWD (New-Guid).Guid)
$env:TEMP = $testTemp.FullName
$env:TMP = $testTemp.FullName
$env:TMPDIR = $testTemp.FullName
```

The recorded reruns passed 76 backend and 269 frontend tests. Keep scratch directories, browser traces, cookies and environment files outside the evidence folder.

## Reading the rejection checks

**Files** · [API checks](scripts/investigate.cjs) and [observed responses](test-results/investigation.json).

A missing CSRF header and a viewer request for the user directory must each return 403. Check the paired administrator requests for 201 and 200. A 401 means the session was absent or expired, so it fails this test.
