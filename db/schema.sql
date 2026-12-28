CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS packages (
    id SERIAL PRIMARY KEY,
    ecosystem VARCHAR(32) NOT NULL DEFAULT 'PyPI',
    name VARCHAR(255) NOT NULL,
    latest_version VARCHAR(64),
    summary TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (ecosystem, name)
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id SERIAL PRIMARY KEY,
    advisory_id VARCHAR(64) NOT NULL UNIQUE,
    source VARCHAR(32) NOT NULL DEFAULT 'OSV',
    severity VARCHAR(32),
    cvss_score NUMERIC(4, 2) CHECK (cvss_score BETWEEN 0 AND 10),
    summary TEXT,
    details TEXT,
    published_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vulnerability_aliases (
    vulnerability_id INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    alias_id VARCHAR(64) NOT NULL,
    alias_type VARCHAR(32),
    PRIMARY KEY (vulnerability_id, alias_id)
);

CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id VARCHAR(32) PRIMARY KEY,
    vendor_project VARCHAR(255),
    product VARCHAR(255),
    vulnerability_name TEXT,
    date_added DATE,
    due_date DATE,
    required_action TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id VARCHAR(32) NOT NULL,
    score_date DATE NOT NULL,
    epss NUMERIC(8, 6) NOT NULL CHECK (epss BETWEEN 0 AND 1),
    percentile NUMERIC(8, 6) NOT NULL CHECK (percentile BETWEEN 0 AND 1),
    PRIMARY KEY (cve_id, score_date)
);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    id SERIAL PRIMARY KEY,
    source VARCHAR(32) NOT NULL,
    status VARCHAR(24) NOT NULL,
    records_upserted INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS projects (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scans (
    id SERIAL PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    manifest_filename VARCHAR(255) NOT NULL DEFAULT 'requirements.txt',
    manifest_hash VARCHAR(64) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    scanned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id SERIAL PRIMARY KEY,

    scan_id INTEGER NOT NULL
        REFERENCES scans(id) ON DELETE CASCADE,

    package_name VARCHAR(255) NOT NULL,
    installed_version VARCHAR(64) NOT NULL,
    advisory_id VARCHAR(64) NOT NULL,

    cve_ids TEXT[],
    aliases TEXT[],

    summary TEXT,
    severity VARCHAR(32),

    risk_score NUMERIC(5, 2),
    risk_tier VARCHAR(32) NOT NULL,
    risk_data_complete BOOLEAN,

    fixed_versions TEXT[],
    is_kev BOOLEAN,

    cvss_score NUMERIC(4, 2)
        CHECK (cvss_score BETWEEN 0 AND 10),

    epss_score NUMERIC(8, 6)
        CHECK (epss_score BETWEEN 0 AND 1),

    epss_score_date DATE,
    epss_cve_id VARCHAR(32),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (scan_id, package_name, advisory_id)
);

CREATE TABLE IF NOT EXISTS scan_dependencies (
    id SERIAL PRIMARY KEY,
    scan_id INTEGER NOT NULL
        REFERENCES scans(id) ON DELETE CASCADE,
    package_name VARCHAR(255) NOT NULL,
    installed_version VARCHAR(64) NOT NULL,
    latest_version VARCHAR(64),
    is_outdated BOOLEAN,
    UNIQUE (scan_id, package_name)
);

CREATE INDEX IF NOT EXISTS idx_aliases_alias_id ON vulnerability_aliases (alias_id);
CREATE INDEX IF NOT EXISTS idx_epss_cve_date ON epss_scores (cve_id, score_date DESC);
CREATE INDEX IF NOT EXISTS idx_scans_project_time ON scans (project_id, scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_scan_risk ON scan_findings (scan_id, risk_score DESC);