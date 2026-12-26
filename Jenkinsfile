// PhishLab CI pipeline.
//
// Agent requirements (Linux): Python 3.12 with venv, Node.js 24 with npm,
// Docker Engine with the Compose v2 plugin, curl and openssl. The backend
// unit/integration suite runs against an isolated SQLite database with eager
// Celery tasks; PostgreSQL, Redis and nginx are exercised by the Docker stack
// smoke-test stage, which builds and starts the real Compose services.
//
// No scan, test or build failure is ignored: every step runs without `|| true`
// and no scanner uses an ignore list.

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30', artifactNumToKeepStr: '10'))
        timeout(time: 45, unit: 'MINUTES')
    }

    parameters {
        booleanParam(
            name: 'RUN_PLAYWRIGHT_E2E',
            defaultValue: false,
            description: 'Run the Playwright browser smoke journeys against the Docker Compose stack. Requires Chromium and its system libraries on the agent.'
        )
    }

    stages {
        stage('Toolchain') {
            steps {
                sh '''
                    python3 --version
                    node --version
                    npm --version
                    docker --version
                    docker compose version
                '''
            }
        }

        stage('Backend: install') {
            steps {
                dir('backend') {
                    sh '''
                        python3 -m venv .venv
                        .venv/bin/python -m pip install --upgrade pip
                        .venv/bin/python -m pip install -r requirements-dev.txt
                    '''
                }
            }
        }

        stage('Backend: lint') {
            steps {
                dir('backend') {
                    sh '.venv/bin/ruff check app tests'
                }
            }
        }

        stage('Backend: security scans') {
            steps {
                dir('backend') {
                    sh '''
                        .venv/bin/bandit -r app -x app/data -f txt
                        .venv/bin/pip-audit -r requirements.txt --progress-spinner off
                        .venv/bin/pip-audit -r requirements-dev.txt --progress-spinner off
                    '''
                }
            }
        }

        stage('Backend: tests') {
            steps {
                dir('backend') {
                    sh '''
                        mkdir -p reports
                        .venv/bin/pytest -q \
                            --cov=app \
                            --cov-report=term-missing \
                            --cov-report=xml:reports/coverage.xml \
                            --junitxml=reports/junit-backend.xml
                    '''
                }
            }
        }

        stage('Backend: migration round-trip') {
            steps {
                dir('backend') {
                    sh '''
                        export DATABASE_URL="sqlite:///./ci-migration-check.db"
                        export SECRET_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"
                        export SECRET_FILE="./ci-migration-secret"
                        export ARTIFACT_DIR="./ci-migration-artifacts"
                        export REPORT_DIR="./ci-migration-reports"
                        export BOOTSTRAP_ADMIN_ENABLED=false
                        .venv/bin/alembic upgrade head
                        .venv/bin/alembic downgrade base
                        .venv/bin/alembic upgrade head
                        .venv/bin/alembic current
                    '''
                }
            }
        }

        stage('Frontend: install') {
            steps {
                dir('frontend') {
                    sh 'npm ci --no-audit --no-fund'
                }
            }
        }

        stage('Frontend: lint, audit, typecheck and tests') {
            steps {
                dir('frontend') {
                    sh '''
                        npm run lint
                        npm audit --audit-level=high
                        npm run typecheck
                        mkdir -p reports
                        npm run test:ci
                    '''
                }
            }
        }

        stage('Frontend: production build') {
            steps {
                dir('frontend') {
                    sh 'npm run build'
                }
            }
        }

        stage('Docker: compose config and image builds') {
            steps {
                sh '''
                    umask 077
                    cat > .env.ci <<EOF
                    APP_ENV=production
                    POSTGRES_DB=phishlab
                    POSTGRES_USER=phishlab
                    POSTGRES_PASSWORD=$(openssl rand -hex 24)
                    SECRET_KEY=$(openssl rand -hex 48)
                    FRONTEND_PORT=8080
                    BACKEND_PORT=8000
                    COOKIE_SECURE=false
                    CORS_ORIGINS=http://localhost:8080
                    ALLOWED_HOSTS=localhost,127.0.0.1,backend,frontend
                    BOOTSTRAP_ADMIN_ENABLED=true
                    BOOTSTRAP_ADMIN_USERNAME=admin
                    BOOTSTRAP_ADMIN_EMAIL=admin@phishlab.local
                    DOCS_ENABLED=false
                    RATE_LIMIT_ENABLED=true
                    MAX_UPLOAD_MB=10
                    EOF
                    docker compose --env-file .env.ci config --quiet
                    docker compose --env-file .env.ci build
                '''
            }
        }

        stage('Docker: stack smoke test') {
            steps {
                sh '''
                    docker compose --env-file .env.ci up -d --wait --wait-timeout 240
                    curl --retry 10 --retry-connrefused --retry-delay 2 -fsS http://127.0.0.1:8080/healthz | grep -qx 'ok'
                    curl --retry 10 --retry-connrefused --retry-delay 2 -fsS http://127.0.0.1:8080/ | grep -q '<div id="root"></div>'
                    curl --retry 10 --retry-connrefused --retry-delay 2 -fsS http://127.0.0.1:8080/api/v1/system/health | grep -Eq '"status"[[:space:]]*:[[:space:]]*"ok"'
                    curl --retry 10 --retry-connrefused --retry-delay 2 -fsS http://127.0.0.1:8080/api/v1/system/health | grep -Eq '"database"[[:space:]]*:[[:space:]]*"ok"'
                    test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/docs)" = "404"
                    test "$(docker compose --env-file .env.ci exec -T backend id -u | tr -d '\r')" = "10001"
                    docker compose --env-file .env.ci ps
                '''
            }
        }

        stage('Playwright E2E against Compose stack') {
            when {
                expression { params.RUN_PLAYWRIGHT_E2E == true }
            }
            steps {
                sh '''
                    set +x
                    set -eu
                    cd frontend
                    npx playwright install --with-deps chromium
                    export E2E_BASE_URL=http://127.0.0.1:8080
                    export E2E_ADMIN_USERNAME="$(docker compose --env-file ../.env.ci exec -T backend printenv BOOTSTRAP_ADMIN_USERNAME | tr -d '\r')"
                    export E2E_ADMIN_PASSWORD="$(docker compose --env-file ../.env.ci exec -T backend cat /var/lib/phishlab/bootstrap_admin_password.txt | tr -d '\r\n')"
                    npx playwright test
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'backend/reports/**, frontend/reports/**', allowEmptyArchive: true, fingerprint: true
            junit testResults: 'backend/reports/junit-*.xml, frontend/reports/junit-*.xml', allowEmptyResults: true
            sh '''
                if [ -f .env.ci ]; then
                    docker compose --env-file .env.ci down -v --remove-orphans
                    rm -f .env.ci
                fi
                rm -rf backend/ci-migration-check.db backend/ci-migration-secret \
                    backend/ci-migration-artifacts backend/ci-migration-reports
            '''
        }
    }
}
