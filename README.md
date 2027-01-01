# DepLens

### Python Dependency Intelligence & Vulnerability Prioritization Platform

![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED)
![Streamlit](https://img.shields.io/badge/Streamlit-Dashboard-FF4B4B)
![Tests](https://img.shields.io/badge/Tests-180%20passed-brightgreen)

## Overview

DepLens is an automated dependency intelligence platform that identifies,
enriches, prioritizes and tracks security vulnerabilities in Python projects.

It analyzes pinned Python dependency manifests using real-world vulnerability
intelligence, helping users understand which dependencies require attention
and prioritize remediation based on more than technical severity alone.

The platform integrates vulnerability discovery, exploit probability,
known exploitation status, package metadata, historical persistence,
automated ETL pipelines and interactive reporting.

## Features

- Python dependency manifest upload and validation.
- Vulnerability discovery through the OSV API.
- Advisory deduplication using vulnerability identifiers and aliases.
- CVSS severity and EPSS exploitation probability enrichment.
- CISA Known Exploited Vulnerabilities (KEV) integration.
- Custom vulnerability risk scoring and classification.
- Outdated dependency detection using PyPI metadata.
- Advisory-specific candidate fixed version identification.
- Historical project and scan tracking.
- Interactive vulnerability filtering and sorting.
- Historical risk trend visualization.
- Automated KEV and EPSS intelligence refresh pipelines.
- REST API with interactive Swagger documentation.
- Docker Compose deployment with persistent PostgreSQL storage.

## System Architecture

```mermaid
flowchart TD
    U[User] --> D[Streamlit Dashboard]
    D --> A[FastAPI REST API]

    A --> P[Manifest Parser]
    P --> S[Dependency Scanner]

    S --> O[OSV API]
    S --> Y[PyPI API]
    S --> E[EPSS API]
    S --> K[CISA KEV]

    S --> R[Deduplication and Risk Scoring]
    R --> DB[(PostgreSQL)]

    A --> DB

    T[APScheduler] --> ETL[Intelligence ETL Pipelines]
    ETL --> E
    ETL --> K
    ETL --> DB

    DB --> A
```

The application runs as four Docker Compose services:

| Service | Responsibility |
|---|---|
| FastAPI | Dependency scanning, project management and reporting |
| Streamlit | Interactive user interface |
| PostgreSQL | Intelligence persistence and historical scan storage |
| ETL Scheduler | Periodic intelligence refresh and execution logging |

The three Python services share a single application image.
PostgreSQL uses a persistent named Docker volume.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming | Python 3.12 |
| Backend | FastAPI, Uvicorn, Pydantic |
| Database | PostgreSQL 16, Psycopg 3 |
| External API integration | HTTPX |
| Data processing | Python, Pandas, SQL |
| Scheduling | APScheduler |
| Dashboard | Streamlit |
| Testing | pytest, HTTPX MockTransport |
| Containerization | Docker, Docker Compose |
| Version control | Git, GitHub |

## Intelligence Sources

| Source | Purpose |
|---|---|
| [OSV](https://osv.dev/) | Open-source vulnerability advisories |
| [CVSS](https://www.first.org/cvss/) | Technical vulnerability severity |
| [EPSS](https://www.first.org/epss/) | Estimated exploitation probability |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited |
| [PyPI](https://pypi.org/) | Python package metadata and available versions |

## Risk Scoring Methodology

DepLens implements a custom heuristic risk score ranging from 0 to 100.

The model combines normalized CVSS severity and a square-root
transformation of EPSS exploitation probability.

```text
Risk Score = 100 × [
    0.6 × (CVSS / 10)
    + 0.4 × sqrt(EPSS)
]
```

If a vulnerability is listed in the CISA KEV catalog:

```text
Risk Score = max(Risk Score, 80)
```

### Design decisions

- CVSS contributes 60% of the base risk score.
- EPSS contributes 40%.
- The square-root transformation emphasizes differences between
  relatively small exploitation probabilities.
- Known exploited vulnerabilities receive a minimum score of 80.
- Missing CVSS or EPSS values contribute zero to the calculation,
  but missing intelligence is explicitly tracked.
- If both CVSS and EPSS are unavailable and KEV status is not
  confirmed positive, no numerical risk score is assigned.

### Risk classification

| Risk tier | Condition |
|---|---|
| CRITICAL | Score of 80 or above |
| HIGH | Score from 60 to below 80 |
| MEDIUM | Score from 30 to below 60 |
| LOW | Score below 30 |
| INCOMPLETE | Score available but required intelligence is missing, unless confirmed KEV-listed |
| UNKNOWN | No numerical risk score available |

The score is a project-specific prioritization heuristic, not an
industry-standard risk metric or a calibrated probability of exploitation.

## Quick Start — Docker Compose

### Prerequisites

- Git
- Docker Engine or Docker Desktop
- Docker Compose
- Internet access for vulnerability intelligence retrieval

### 1. Clone the repository

```bash
git clone https://github.com/sahinmerza/deplens-api-dev.git
cd deplens-api-dev
```

### 2. Configure environment variables

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

On Linux or macOS:

```bash
cp .env.example .env
```

Edit `.env` and replace every `YOUR_PASSWORD_HERE` placeholder with
the same URL-safe database password.

Do not commit the `.env` file.

The configuration includes two database connection URLs:

- `DATABASE_URL` for applications running directly on the host.
- `DOCKER_DATABASE_URL` for applications running inside Docker Compose.

### 3. Launch the application

```bash
docker compose up -d --build
```

PostgreSQL automatically initializes the application schema on a fresh
database volume.

Existing database volumes retain their stored data.

### 4. Verify service status

```bash
docker compose ps
```

### 5. Access DepLens

| Service | URL |
|---|---|
| Streamlit dashboard | http://localhost:8501 |
| FastAPI Swagger documentation | http://localhost:8000/docs |
| API readiness endpoint | http://localhost:8000/health/ready |

### Stop the application

```bash
docker compose down
```

This removes the containers while preserving the named database volume.

Avoid using `docker compose down -v` unless you intentionally want to
delete the database volume and its contents.

## Example Usage

1. Launch the Streamlit dashboard.
2. Create a project.
3. Create a separate demonstration requirements manifest.
4. Upload the manifest and execute a vulnerability scan.
5. Review dependency metadata, risk metrics and individual findings.
6. Repeat scans to monitor changes in vulnerability exposure.

Example demonstration manifest:

```text
requests==2.31.0
urllib3==1.26.5
```

A development verification scan identified two dependencies and
13 unique vulnerability findings for this manifest.

Live results may change as external intelligence sources are updated.

Do not overwrite the application's own `requirements.txt` with the
demonstration manifest.

## REST API

Interactive API documentation is available at `/docs`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health/ready` | Check application and database readiness |
| GET | `/projects` | Retrieve projects |
| POST | `/projects` | Create a project |
| GET | `/projects/{project_id}` | Retrieve project details |
| POST | `/projects/{project_id}/scans` | Upload a manifest and execute a scan |
| GET | `/projects/{project_id}/scans` | Retrieve historical scans |
| GET | `/scans/{scan_id}` | Retrieve scan details |
| GET | `/scans/{scan_id}/findings` | Retrieve filtered vulnerability findings |
| GET | `/scans/{scan_id}/dependencies` | Retrieve dependency reports |
| GET | `/scans/{scan_id}/summary` | Retrieve aggregated risk metrics |
| GET | `/projects/{project_id}/trends` | Retrieve historical project trends |

The findings endpoint supports filtering, sorting and server-side
pagination.

## Database Design

The PostgreSQL database separates vulnerability intelligence from
historical scan snapshots.

### Intelligence tables

- `packages`
- `vulnerabilities`
- `vulnerability_aliases`
- `epss_scores`
- `kev_catalog`

### Application and historical tables

- `projects`
- `scans`
- `scan_dependencies`
- `scan_findings`

### Operational tracking

- `pipeline_runs`

The persistence layer implements:

- Idempotent upserts using PostgreSQL `ON CONFLICT`.
- Composite uniqueness constraints.
- Foreign key relationships.
- Historical EPSS score storage.
- Atomic scan persistence and transaction rollback.
- Indexed risk-based reporting.
- Pipeline execution and failure logging.

Historical risk scores are retained as scan-time snapshots, rather
than being retroactively overwritten by newly refreshed intelligence.

## Automated ETL

APScheduler manages daily vulnerability intelligence refreshes.

| Pipeline | Schedule (UTC) |
|---|---|
| CISA KEV catalog refresh | 03:00 |
| Tracked CVE EPSS refresh | 04:00 |

Both jobs also execute on Dockerized scheduler startup through the
`--run-now` option.

The pipelines extract, transform and persist intelligence while recording
execution status, timestamps and the number of processed records.

EPSS refreshes are scoped to tracked CVEs rather than downloading scores
for the entire vulnerability ecosystem.

## Automated Testing

DepLens includes 180 automated tests.

| Test category | Tests passed |
|---|---:|
| Unit, API and dashboard client tests | 166 |
| PostgreSQL integration tests | 14 |
| Total | 180 |

The test suite covers dependency parsing, external API integration,
risk scoring, vulnerability deduplication, remediation, database
repositories, ETL workflows, transaction rollback, REST endpoints,
reporting and dashboard client behaviour.

The final verification completed with all 180 tests passing,
zero failures and zero skipped tests.

### Run tests locally

With Python 3.12 installed, create and activate a virtual environment.

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Ensure `.env` is configured.

Run the standard test suite:

```powershell
python -m pytest -q
```

### PostgreSQL integration tests

Integration tests require a dedicated PostgreSQL database named
`deplens_integration_test`.

Start the database service:

```powershell
docker compose up -d db
```

For a new test environment, create the dedicated database:

```powershell
docker compose exec -T db psql -U depmonitor -d depmonitor -c "CREATE DATABASE deplens_integration_test;"
```

Initialize its schema:

```powershell
docker compose exec -T db psql -U depmonitor -d deplens_integration_test -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/001-schema.sql
```

Skip database creation and initialization if the test database has
already been provisioned with the current schema.

Adjust the PostgreSQL username if using custom credentials.

Enable integration tests and run the complete suite:

```powershell
$env:RUN_DB_TESTS = "1"
python -m pytest -q
Remove-Item Env:RUN_DB_TESTS
```

The integration fixture checks the database identity before truncating
test tables, protecting the main application database.

## Project Structure

```text
deplens-api-dev/
├── app/
│   ├── api/             # REST endpoints and validation
│   ├── clients/         # External intelligence API clients
│   ├── repositories/    # PostgreSQL persistence and reporting
│   ├── services/        # Scanning, enrichment and risk scoring
│   ├── config.py
│   ├── db.py
│   ├── main.py
│   └── parser.py
├── dashboard/
│   ├── api_client.py
│   └── app.py
├── db/
│   ├── migrations/
│   └── schema.sql
├── etl/
│   ├── intelligence.py
│   ├── runner.py
│   └── scheduler.py
├── tests/
│   └── integration/
├── .dockerignore
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## Current Limitations

- Supports explicitly pinned Python dependencies.
- Does not independently resolve the complete transitive dependency graph.
- Vulnerability results depend on the availability and completeness
  of external intelligence sources.
- Candidate fixed versions are advisory-specific and do not guarantee
  compatibility or complete remediation.
- Risk scoring does not account for application-specific exploitability,
  runtime exposure or business impact.
- Scan execution is synchronous.
- Designed for local, single-user deployment without authentication
  or production-grade access control.
- Existing database schema upgrades require migrations.

DepLens is an informational vulnerability prioritization tool, not a
replacement for comprehensive security assessment.

## Author

**Sahin Merza**

Built as an end-to-end software engineering and data engineering project,
with an emphasis on real-world API integration, data pipelines,
relational databases, backend development, automated testing and
containerized deployment.

GitHub: [sahinmerza](https://github.com/sahinmerza)