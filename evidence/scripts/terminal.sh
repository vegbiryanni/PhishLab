#!/usr/bin/env bash
# Start in the repository root. compose.sh supplies the stack and ephemeral account.
set -euo pipefail
suite=${1:?Choose bandit, backend, frontend, compose or playwright}
out="$PWD/capture"
case "$suite" in
  bandit) rows=42 ;;
  backend) rows=21 ;;
  frontend) rows=27 ;;
  compose) rows=23 ;;
  playwright) rows=25 ;;
  *) exit 2 ;;
esac
if [[ ${PHISHLAB_CAPTURE_TERMINAL:-0} == 1 && ${2:-} != inside ]]; then
  echo "Starting $suite"
  trap 'test ! -f "$RUNNER_TEMP/$suite.problem" || cat "$RUNNER_TEMP/$suite.problem"' EXIT
  xvfb-run -a -s '-screen 0 2048x1440x24' \
    xterm -fa 'DejaVu Sans Mono' -fs 14 -geometry "116x$rows" -b 20 \
    -xrm 'XTerm*color4: #8fbfff' -xrm 'XTerm*color12: #a0c4ff' \
    -bg '#101822' -fg '#e4edf5' -xrm 'XTerm*allowTitleOps: false' \
    -e bash "$0" "$suite" inside
  test -s "$out/$suite.png"
  echo "$suite completed"
  exit 0
fi

if [[ ${2:-} == inside ]]; then
  set -E
  trap 'echo "$suite failed on line $LINENO" > "$RUNNER_TEMP/$suite.problem"' ERR
fi
run() {
  local arg
  {
    printf '\033[1;36m
  "$@"
}
printf '\033[1;37mPhishLab  /  %s\033[0m   %s   %s UTC\n\n' "$suite" "$(git rev-parse --short=12 HEAD)" "$(date -u '+%Y-%m-%d %H:%M:%S')"
case "$suite" in
  bandit)
    run cd backend
    run python -m bandit --version
    run python -m bandit -r app -x app/data -f txt
    run python -m bandit -r app -x app/data -f json -o ../capture/bandit.json
    jq -e '(.metrics._totals.loc > 0) and (.errors == []) and (.results == [])' "$out/bandit.json" >/dev/null
    ;;
  backend)
    run cd backend
    run python --version
    run python -m pytest --version
    run python -m pytest --junitxml=../capture/backend.xml
    ;;
  frontend)
    run cd frontend
    run node --version
    run npx vitest --version
    run npx vitest run --reporter=dot --reporter=junit --outputFile=../capture/frontend.xml --maxWorkers=2 --silent
    ;;
  compose)
    run docker compose version
    run docker compose ps --format '{{.Service}}  {{.State}}  {{.Health}}' | sort | tee "$out/services.txt"
    test "$(grep -cE ' running +healthy$' "$out/services.txt")" = 5
    run curl -fsS "$E2E_BASE_URL/api/v1/system/health" | \
      jq -e '{status,database,version,timestamp} | select(.status=="ok" and .database=="ok")' | tee "$out/health.json"
    ;;
  playwright)
    run cd frontend
    export PLAYWRIGHT_JUNIT_OUTPUT_NAME=../capture/browser.xml
    run npx playwright --version
    run npx playwright test --reporter=list,junit --retries=0
    ;;
esac
printf '\n\033[1;32m%s completed successfully (exit 0)\033[0m\n' "$suite"
if [[ ${2:-} == inside ]]; then
  sleep 1
  import -silent -window "$WINDOWID" "$out/$suite.png"
fi

    for arg in "$@"; do
      if [[ $arg == *' '* ]]; then printf " '%s'" "$arg"; else printf ' %s' "$arg"; fi
    done
    printf '\033[0m\n'
  } | fold -sw 111 >&2
  "$@"
}
printf '\033[1;37mPhishLab  /  %s\033[0m   %s   %s UTC\n\n' "$suite" "$(git rev-parse --short=12 HEAD)" "$(date -u '+%Y-%m-%d %H:%M:%S')"
case "$suite" in
  bandit)
    run cd backend
    run python -m bandit --version
    run python -m bandit -r app -x app/data -f txt
    run python -m bandit -r app -x app/data -f json -o ../capture/bandit.json
    jq -e '(.metrics._totals.loc > 0) and (.errors == []) and (.results == [])' "$out/bandit.json" >/dev/null
    ;;
  backend)
    run cd backend
    run python --version
    run python -m pytest --version
    run python -m pytest --junitxml=../capture/backend.xml
    ;;
  frontend)
    run cd frontend
    run node --version
    run npx vitest --version
    run npx vitest run --reporter=dot --reporter=junit --outputFile=../capture/frontend.xml --maxWorkers=2 --silent
    ;;
  compose)
    run docker compose version
    run docker compose ps --format '{{.Service}}  {{.State}}  {{.Health}}' | sort | tee "$out/services.txt"
    test "$(grep -cE ' running +healthy$' "$out/services.txt")" = 5
    run curl -fsS "$E2E_BASE_URL/api/v1/system/health" | \
      jq -e '{status,database,version,timestamp} | select(.status=="ok" and .database=="ok")' | tee "$out/health.json"
    ;;
  playwright)
    run cd frontend
    export PLAYWRIGHT_JUNIT_OUTPUT_NAME=../capture/browser.xml
    run npx playwright --version
    run npx playwright test --reporter=list,junit --retries=0
    ;;
esac
printf '\n\033[1;32m%s completed successfully (exit 0)\033[0m\n' "$suite"
if [[ ${2:-} == inside ]]; then
  sleep 1
  import -silent -window "$WINDOWID" "$out/$suite.png"
fi
