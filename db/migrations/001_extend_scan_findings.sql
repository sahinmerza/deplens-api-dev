BEGIN;

ALTER TABLE scan_findings
    RENAME COLUMN cve_id TO cve_ids;

ALTER TABLE scan_findings
    RENAME COLUMN fixed_version TO fixed_versions;

ALTER TABLE scan_findings
    ALTER COLUMN cve_ids TYPE TEXT[]
        USING CASE
            WHEN cve_ids IS NULL THEN NULL
            ELSE ARRAY[cve_ids::TEXT]
        END,

    ALTER COLUMN fixed_versions TYPE TEXT[]
        USING CASE
            WHEN fixed_versions IS NULL THEN NULL
            ELSE ARRAY[fixed_versions::TEXT]
        END,

    ALTER COLUMN risk_score DROP NOT NULL,

    ALTER COLUMN is_kev DROP NOT NULL,

    ALTER COLUMN is_kev DROP DEFAULT,

    ALTER COLUMN risk_tier TYPE VARCHAR(32),

    ADD COLUMN aliases TEXT[],

    ADD COLUMN summary TEXT,

    ADD COLUMN severity VARCHAR(32),

    ADD COLUMN epss_cve_id VARCHAR(32),

    ADD COLUMN risk_data_complete BOOLEAN;

COMMIT;