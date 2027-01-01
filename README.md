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

Traditional vulnerability scanners often report technical severity without
providing sufficient context about exploitation probability or known
exploitation activity. DepLens combines multiple intelligence sources
to help users identify which dependencies require attention and prioritize
remediation.

The platform integrates real-world vulnerability intelligence, custom risk
scoring, historical PostgreSQL persistence, automated ETL pipelines,
REST APIs and interactive reporting.

![DepLens Security Overview](docs/screenshots/dashboard-overview.png)

*Security overview displaying dependency health, vulnerability findings,
risk scores and intelligence completeness for a completed scan.*

## Key Features

### Vulnerability Intelligence

- Python dependency manifest parsing and validation.
- Vulnerability discovery through the OSV API.
- Advisory deduplication using vulnerability identifiers and aliases.
- CVSS severity and EPSS exploitation probability enrichment.
- CISA Known Exploited Vulnerabilities (KEV) integration.
- Outdated dependency detection using PyPI metadata.
- Advisory-specific candidate fixed version identification.

### Risk Prioritization and Reporting

- Custom vulnerability risk scoring and classification.
- Explicit tracking of incomplete vulnerability intelligence.
- Interactive filtering and sorting of vulnerability findings.
- Dependency inventory and security overview metrics.
- Historical project and scan tracking.
- Historical risk trend visualization.

### Backend and Infrastructure

- FastAPI REST endpoints with interactive Swagger documentation.
- PostgreSQL persistence with transactional scan storage.
- Automated KEV and EPSS intelligence refresh pipelines.
- ETL execution and failure logging.
- Docker Compose deployment with automatic database initialization.
- 180 automated tests, including 14 PostgreSQL integration tests.

---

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

### Containerized Deployment

DepLens runs as four Docker Compose services.

| Service | Responsibility |
|---|---|
| FastAPI | Dependency scanning, project management and reporting |
| Streamlit | Interactive dashboard and manifest uploads |
| PostgreSQL | Intelligence persistence and historical scan storage |
| ETL Scheduler | Scheduled intelligence refresh and execution logging |

The three Python services share a single application image.
PostgreSQL uses a persistent named Docker volume.

The architecture separates presentation, application logic,
external API integration and data persistence.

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

---

## Quick Start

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

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Linux or macOS:

```bash
cp .env.example .env
```

Edit `.env` and replace every `YOUR_PASSWORD_HERE` placeholder with
the same URL-safe database password.

The configuration includes two database connection URLs:

- `DATABASE_URL` for applications running directly on the host.
- `DOCKER_DATABASE_URL` for services running inside Docker Compose.

Do not commit the `.env` file.

### 3. Launch DepLens

```bash
docker compose up -d --build
```

PostgreSQL automatically initializes the application schema when
starting with a fresh database volume.

Existing database volumes retain their stored data.

### 4. Verify service status

```bash
docker compose ps
```

Wait until PostgreSQL and FastAPI are healthy.

### 5. Access the application

| Service | Address |
|---|---|
| Streamlit Dashboard | http://localhost:8501 |
| FastAPI Swagger Documentation | http://localhost:8000/docs |
| API Readiness | http://localhost:8000/health/ready |

### Stop the application

```bash
docker compose down
```

This removes the containers while preserving the named database volume.

Avoid running `docker compose down -v` unless you intentionally want
to delete the database volume and its contents.

---

## Application Workflow

A ready-to-use demonstration manifest is available at
[`examples/requirements.txt`](examples/requirements.txt).

### 1. Create a project and execute a scan

Create a project through the Streamlit dashboard and upload a text file
containing explicitly pinned Python dependencies.

Example demonstration manifest:

```text
requests==2.31.0
urllib3==1.26.5
```

Save these requirements in a separate demonstration file rather than
overwriting the application's own `requirements.txt`.

DepLens validates the manifest, retrieves package and vulnerability
intelligence, deduplicates advisory findings, calculates risk scores
and persists the completed scan.

A development verification scan produced:

| Metric | Result |
|---|---:|
| Dependencies scanned | 2 |
| Unique vulnerability findings | 13 |
| Outdated dependencies | 2 |
| High or critical risk findings | 1 |
| Maximum risk score | 60.48 |
| Average risk score | 45.56 |
| Intelligence completeness | 100% |

These values represent a recorded historical scan.
Live results may change as vulnerability intelligence is updated.

### 2. Explore and prioritize vulnerabilities

The vulnerability explorer enables users to filter findings by:

- Package name
- Risk tier
- Minimum risk score
- Known exploitation status

Findings can also be sorted by risk score, CVSS severity,
EPSS probability or package name.

![Vulnerability Explorer](docs/screenshots/vulnerability-explorer.png)

*Ranked vulnerability findings with installed versions, advisory
identifiers, risk classifications and candidate fixed versions.*

### 3. Investigate individual findings

Each vulnerability finding can be inspected to review its associated
advisory, CVE identifiers, aliases, severity, exploitation status,
risk score and potential remediation versions.

![Vulnerability Details](docs/screenshots/vulnerability-details.png)

*Detailed vulnerability intelligence for an individual urllib3 advisory.*

Candidate fixed versions are advisory-specific. They do not guarantee
that upgrading to a particular version resolves every vulnerability
affecting the package.

### 4. Monitor historical risk

DepLens stores completed scans as historical snapshots, enabling users
to examine changes in vulnerability exposure, outdated dependencies
and average risk scores over time.

![Historical Risk Trends](docs/screenshots/historical-trends.png)

*Historical vulnerability counts, outdated dependencies and average
risk scores across completed scans.*

Changes in these metrics may reflect dependency updates, manifest
changes or newly available vulnerability intelligence. A reduction in
findings does not necessarily demonstrate successful patching.

---

## Vulnerability Intelligence Sources

DepLens aggregates publicly available vulnerability and package intelligence.

| Source | Purpose |
|---|---|
| [OSV](https://osv.dev/) | Open-source vulnerability advisories |
| [CVSS](https://www.first.org/cvss/) | Technical vulnerability severity |
| [EPSS](https://www.first.org/epss/) | Estimated exploitation probability |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited |
| [PyPI](https://pypi.org/) | Python package metadata and available versions |

External API clients are separated from the core application logic,
allowing independent testing and maintenance.

---

## Risk Scoring Methodology

DepLens implements a custom heuristic risk score ranging from 0 to 100.

The model combines normalized CVSS severity with a square-root
transformation of EPSS exploitation probability.

```text
Risk Score = 100 × [
    0.6 × (CVSS / 10)
    + 0.4 × sqrt(EPSS)
]
```

For vulnerabilities confirmed to be listed in the CISA KEV catalog:

```text
Risk Score = max(Risk Score, 80)
```

### Design Decisions

- CVSS contributes 60% of the base risk score.
- EPSS contributes 40%.
- The square-root transformation emphasizes differences between
  relatively small exploitation probabilities.
- Known exploited vulnerabilities receive a minimum score of 80.
- Missing CVSS or EPSS values contribute zero to the numerical
  calculation, but missing intelligence is explicitly tracked.
- If both CVSS and EPSS are unavailable and KEV status is not
  confirmed positive, no numerical score is assigned.

### Risk Classification

| Risk tier | Condition |
|---|---|
| CRITICAL | Score >= 80 |
| HIGH | 60 <= Score < 80 |
| MEDIUM | 30 <= Score < 60 |
| LOW | Score < 30 |
| INCOMPLETE | Numerical score is available, but required intelligence is missing and KEV is not confirmed positive |
| UNKNOWN | No numerical risk score is available |

Missing-data classification takes precedence over the numerical
thresholds, except for confirmed KEV-listed vulnerabilities.

The DepLens risk score is a project-specific prioritization heuristic.
It is not an industry-standard risk metric, a trained machine learning
model or a calibrated probability of exploitation.

---

## REST API

DepLens provides REST endpoints for project management, scan execution,
dependency reporting, vulnerability exploration and historical analytics.

Interactive Swagger documentation is available at:

```text
http://localhost:8000/docs
```

![FastAPI Swagger Documentation](docs/screenshots/swagger-api.png)

*Interactive REST API documentation generated by FastAPI.*

### Available Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Application liveness |
| GET | `/health/ready` | Application and database readiness |
| GET | `/projects` | Retrieve projects |
| POST | `/projects` | Create a project |
| GET | `/projects/{project_id}` | Retrieve project details |
| GET | `/projects/{project_id}/scans` | Retrieve historical scans |
| POST | `/projects/{project_id}/scans` | Upload a manifest and execute a scan |
| GET | `/scans/{scan_id}` | Retrieve scan details |
| GET | `/scans/{scan_id}/findings` | Retrieve filtered vulnerability findings |
| GET | `/scans/{scan_id}/dependencies` | Retrieve dependency reports |
| GET | `/scans/{scan_id}/summary` | Retrieve aggregated risk metrics |
| GET | `/projects/{project_id}/trends` | Retrieve historical project trends |

The findings endpoint supports server-side filtering, sorting and
pagination, while the Streamlit dashboard presents findings in a
scrollable table.

### Example API Request

Retrieve up to ten findings for a completed scan, ordered by
descending risk score:

```bash
curl "http://localhost:8000/scans/1/findings?sort_by=risk_score&sort_order=desc&limit=10"
```

Replace `1` with an existing completed scan ID.

---

## Database Design

The PostgreSQL database separates current vulnerability intelligence
from historical scan snapshots.

### Intelligence Tables

| Table | Purpose |
|---|---|
| `packages` | Package metadata |
| `vulnerabilities` | Normalized vulnerability advisories |
| `vulnerability_aliases` | Associated vulnerability identifiers |
| `epss_scores` | Historical exploitation probability scores |
| `kev_catalog` | Known exploited vulnerability records |

### Project and Scan Tables

| Table | Purpose |
|---|---|
| `projects` | Project information |
| `scans` | Historical scan metadata and execution status |
| `scan_dependencies` | Dependency inventory at scan time |
| `scan_findings` | Historical vulnerability findings and risk scores |

### Operational Tracking

| Table | Purpose |
|---|---|
| `pipeline_runs` | ETL execution status, timestamps and processed records |

### Persistence and Data Integrity

- Idempotent upserts using PostgreSQL `ON CONFLICT`.
- Composite uniqueness constraints.
- Foreign key relationships.
- Historical EPSS score storage.
- Atomic scan persistence and transaction rollback.
- Indexed risk-based reporting.
- Pipeline execution and failure logging.

Historical risk scores are retained as scan-time snapshots rather
than being retroactively overwritten when intelligence sources change.

---

## Automated ETL Pipelines

DepLens uses APScheduler to automate vulnerability intelligence refreshes.

```mermaid
flowchart LR
    A[Scheduled Trigger] --> B[Extract Intelligence]
    B --> C[Normalize Records]
    C --> D[PostgreSQL Upsert]
    D --> E[Pipeline Execution Log]
```

### Refresh Schedule

| Pipeline | Schedule UTC |
|---|---|
| CISA KEV catalog refresh | 03:00 daily |
| Tracked CVE EPSS refresh | 04:00 daily |

Both jobs also execute on Dockerized scheduler startup through
the `--run-now` option.

The ETL pipelines retrieve external intelligence, normalize records
and persist them using idempotent database operations.

Each execution records its status, start and finish timestamps,
and the number of records processed. Failed executions are also
recorded for troubleshooting.

EPSS refreshes are restricted to tracked CVEs rather than downloading
scores for the entire vulnerability ecosystem.

During containerized verification, the KEV refresh successfully
processed 1,882 catalog records on December 31, 2026.

---

## Automated Testing

DepLens includes **180 automated tests**.

| Test category | Tests passed |
|---|---:|
| Unit, API and dashboard client tests | 166 |
| PostgreSQL integration tests | 14 |
| Total | 180 |

Final verification:

```text
180 passed in 5.53s
No broken requirements found.
```

The test suite covers:

- Manifest parsing and validation.
- External API clients and HTTP error handling.
- Vulnerability enrichment and deduplication.
- Risk scoring and remediation logic.
- Database repositories and transaction rollback.
- Successful and failed ETL executions.
- REST endpoint validation and reporting.
- Historical scan persistence.
- Dashboard API client behaviour.
- Upload-to-report integration workflow.

### Run Tests Locally

Install Python 3.12 and create a virtual environment.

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

### PostgreSQL Integration Tests

Integration tests require a dedicated PostgreSQL database named
`deplens_integration_test`.

Start PostgreSQL:

```powershell
docker compose up -d db
```

For a new test environment, create the dedicated database:

```powershell
docker compose exec -T db psql -U depmonitor -d depmonitor -c "CREATE DATABASE deplens_integration_test;"
```

Initialize the test database schema:

```powershell
docker compose exec -T db psql -U depmonitor -d deplens_integration_test -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/001-schema.sql
```

Skip database creation and initialization if the dedicated test database
has already been provisioned with the current schema.

Adjust the PostgreSQL username and main database name if using
custom configuration.

Enable integration testing and execute the complete suite:

```powershell
$env:RUN_DB_TESTS = "1"
python -m pytest -q
Remove-Item Env:RUN_DB_TESTS
```

The integration fixture verifies the database identity before
truncating test tables, protecting the main application database.

---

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
├── docs/
│   └── screenshots/
├── .dockerignore
├── .env.example
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements.lock.txt
└── README.md
```

---

## Current Limitations

- Supports explicitly pinned Python dependencies.
- Does not independently resolve complete transitive dependency graphs.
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

DepLens is an informational vulnerability prioritization tool,
not a replacement for comprehensive security assessment.

---

## Additional Application Screenshots

<details>
<summary>View project management, dependency inventory, risk distribution and additional API screenshots</summary>

### Project Management and Manifest Upload

![Project Management](docs/screenshots/project-upload.png)

Create projects and upload pinned Python dependency manifests.

### Risk Distribution

![Risk Distribution](docs/screenshots/risk-distribution.png)

Review the distribution of vulnerability findings across risk tiers
and the completeness of available intelligence.

### Dependency Inventory

![Dependency Inventory](docs/screenshots/dependency-inventory.png)

Compare installed package versions against the latest available
versions and review associated vulnerability counts.

### Scan API Endpoints

![Scan API Endpoints](docs/screenshots/swagger-scan-endpoints.png)

REST endpoints for scan execution, historical retrieval,
dependency reporting and vulnerability findings.

### API Response Schemas

![API Response Schemas](docs/screenshots/swagger-schemas.png)

Structured request and response schemas generated from the
application's API models.

</details>

---

## Author

**Sahin Merza**

Built as an end-to-end software engineering and data engineering
project, with an emphasis on real-world API integration, data pipelines,
relational databases, backend development, automated testing and
containerized deployment.

GitHub: [sahinmerza](https://github.com/sahinmerza)