PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    profile       TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'running',  -- queued | running | completed | partial | failed | stalled
    started_at    TEXT NOT NULL,
    completed_at  TEXT,
    error         TEXT,
    workspace     TEXT,            -- output dir; reused by resume
    options       TEXT             -- JSON: mode, depth, extensions, keywords, headers, max_files, waf_retry
);

CREATE TABLE IF NOT EXISTS assets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    asset_type  TEXT NOT NULL,   -- subdomain | ip | port | host
    asset_value TEXT NOT NULL,
    extra       TEXT,            -- JSON blob for type-specific fields (e.g. ip, status_code)
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    UNIQUE(scan_id, asset_type, asset_value)
);
CREATE INDEX IF NOT EXISTS idx_assets_scan ON assets(scan_id);

CREATE TABLE IF NOT EXISTS urls (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id      INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    source       TEXT,            -- gau | waybackurls | httpx | js
    status_code  INTEGER,
    content_type TEXT,
    discovered_at TEXT NOT NULL,
    UNIQUE(scan_id, url)
);
CREATE INDEX IF NOT EXISTS idx_urls_scan ON urls(scan_id);

CREATE TABLE IF NOT EXISTS technologies (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    technology TEXT NOT NULL,
    UNIQUE(scan_id, host, technology)
);
CREATE INDEX IF NOT EXISTS idx_tech_scan ON technologies(scan_id);

CREATE TABLE IF NOT EXISTS javascript_files (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url     TEXT NOT NULL,
    sha256  TEXT,
    endpoints TEXT,             -- JSON list of endpoints extracted from this file
    UNIQUE(scan_id, url)
);
CREATE INDEX IF NOT EXISTS idx_js_scan ON javascript_files(scan_id);

CREATE TABLE IF NOT EXISTS parameters (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    url     TEXT NOT NULL,
    parameter TEXT NOT NULL,
    UNIQUE(scan_id, url, parameter)
);
CREATE INDEX IF NOT EXISTS idx_params_scan ON parameters(scan_id);

CREATE TABLE IF NOT EXISTS screenshots (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    image_path TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_screenshots_scan ON screenshots(scan_id);

CREATE TABLE IF NOT EXISTS findings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    severity   TEXT NOT NULL,      -- Critical | High | Medium | Low | Info
    score      INTEGER NOT NULL,
    title      TEXT NOT NULL,
    evidence   TEXT NOT NULL,
    source     TEXT,               -- correlation | nuclei | trufflehog | ...
    created_at TEXT NOT NULL,
    cve        TEXT,               -- comma-separated CVE ids (nuclei)
    kev        INTEGER,            -- 1 = in CISA Known Exploited Vulnerabilities
    epss       REAL,               -- FIRST EPSS exploit probability, 0..1
    verified   INTEGER,            -- 1 = secret confirmed live by TruffleHog
    template   TEXT,               -- nuclei template id, so the validator can re-run it
    validation TEXT,               -- confirmed | not_reproduced | unverifiable
    validation_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_score ON findings(scan_id, score DESC);

CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    event     TEXT NOT NULL,
    payload   TEXT,
    timestamp TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_scan ON events(scan_id);

-- What JS/JSON/source maps exposed, by recon category. One row per
-- value per file it came from, so reverse search can answer "which file?".
CREATE TABLE IF NOT EXISTS js_intel (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    category   TEXT NOT NULL,      -- see app/js_intel.py CATEGORIES
    value      TEXT NOT NULL,
    source_url TEXT NOT NULL DEFAULT '',
    UNIQUE(scan_id, category, value, source_url)
);
CREATE INDEX IF NOT EXISTS idx_intel_scan ON js_intel(scan_id, category);
CREATE INDEX IF NOT EXISTS idx_intel_value ON js_intel(value);

-- User-defined secret patterns, applied to every JS scan.
CREATE TABLE IF NOT EXISTS custom_rules (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    pattern    TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'High',   -- Critical | High | Medium | Low
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

-- Inputs for URL / code / bulk-URL scans (kept out of `scans` so listing stays light).
CREATE TABLE IF NOT EXISTS scan_inputs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL,     -- url | code
    name    TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inputs_scan ON scan_inputs(scan_id);

-- What you decided about a finding. Keyed by what it says, not by scan, so it
-- carries to rescans and outlives deleted scans.
CREATE TABLE IF NOT EXISTS finding_triage (
    target     TEXT NOT NULL,
    title      TEXT NOT NULL,
    evidence   TEXT NOT NULL,
    status     TEXT NOT NULL,   -- false_positive | duplicate | reported
    updated_at TEXT NOT NULL,
    PRIMARY KEY (target, title, evidence)
);
