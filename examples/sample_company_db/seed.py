"""Seeds ``examples/sample_company_db/company.db`` (SQLite) for demos & tests.

Contains HR (employees, departments, compensation_reviews), Engineering (projects, tickets),
Sales (sales_orders), and an unlisted internal table (secret_audit_vault) to verify
default-deny table allowlisting.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_SQL = """
DROP TABLE IF EXISTS secret_audit_vault;
DROP TABLE IF EXISTS compensation_reviews;
DROP TABLE IF EXISTS sales_orders;
DROP TABLE IF EXISTS tickets;
DROP TABLE IF EXISTS projects;
DROP TABLE IF EXISTS employees;
DROP TABLE IF EXISTS departments;

CREATE TABLE departments (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE employees (
    id              INTEGER PRIMARY KEY,
    user_id         TEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    email           TEXT NOT NULL,
    phone           TEXT NOT NULL,
    ssn             TEXT NOT NULL,
    department      TEXT NOT NULL,
    title           TEXT NOT NULL,
    salary          INTEGER NOT NULL,
    manager_user_id TEXT,
    hire_date       TEXT NOT NULL
);

CREATE TABLE projects (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    department  TEXT NOT NULL,
    status      TEXT NOT NULL,
    budget_usd  INTEGER NOT NULL
);

CREATE TABLE tickets (
    id               INTEGER PRIMARY KEY,
    project_id       INTEGER NOT NULL,
    department       TEXT NOT NULL,
    assignee_user_id TEXT NOT NULL,
    title            TEXT NOT NULL,
    priority         TEXT NOT NULL,
    status           TEXT NOT NULL
);

CREATE TABLE sales_orders (
    id                INTEGER PRIMARY KEY,
    customer_name     TEXT NOT NULL,
    sales_rep_user_id TEXT NOT NULL,
    amount_usd        INTEGER NOT NULL,
    region            TEXT NOT NULL,
    status            TEXT NOT NULL,
    closed_date       TEXT NOT NULL
);

CREATE TABLE compensation_reviews (
    id               INTEGER PRIMARY KEY,
    employee_user_id TEXT NOT NULL,
    review_year      INTEGER NOT NULL,
    bonus_usd        INTEGER NOT NULL,
    rating           TEXT NOT NULL,
    notes            TEXT NOT NULL
);

-- Deliberately NOT listed in databases.yaml allowed_tables (must be invisible to AI)
CREATE TABLE secret_audit_vault (
    id          INTEGER PRIMARY KEY,
    secret_code TEXT NOT NULL
);
"""

SEED_SQL = """
INSERT INTO departments (id, name) VALUES
    (1, 'Engineering'),
    (2, 'HR'),
    (3, 'Sales'),
    (4, 'Finance');

INSERT INTO employees (id, user_id, full_name, email, phone, ssn, department, title, salary, manager_user_id, hire_date) VALUES
    (1, 'eng_alice',   'Alice Chen',   'alice.chen@corp.local',   '415-555-0101', '123-45-6789', 'Engineering', 'Staff Engineer',       195000, 'mgr_dan',  '2021-03-15'),
    (2, 'eng_bob',     'Bob Patel',    'bob.patel@corp.local',    '415-555-0102', '234-56-7890', 'Engineering', 'Backend Engineer',     155000, 'mgr_dan',  '2022-07-01'),
    (3, 'mgr_dan',     'Dan Morales',  'dan.morales@corp.local',  '415-555-0103', '345-67-8901', 'Engineering', 'Engineering Manager',  225000, 'admin_zoe','2020-01-10'),
    (4, 'hr_carol',    'Carol Novak',  'carol.novak@corp.local',  '415-555-0104', '456-78-9012', 'HR',          'HR Business Partner',  140000, 'admin_zoe','2021-09-20'),
    (5, 'sales_eve',   'Eve Lindqvist','eve.lindqvist@corp.local','415-555-0105', '567-89-0123', 'Sales',       'Account Executive',    130000, 'admin_zoe','2023-02-11'),
    (6, 'sales_frank', 'Frank Okafor', 'frank.okafor@corp.local', '415-555-0106', '678-90-1234', 'Sales',       'Senior AE',            145000, 'admin_zoe','2022-04-05'),
    (7, 'fin_grace',   'Grace Kim',    'grace.kim@corp.local',    '415-555-0107', '789-01-2345', 'Finance',     'Financial Controller', 175000, 'admin_zoe','2020-11-01'),
    (8, 'admin_zoe',   'Zoe Sterling', 'zoe.sterling@corp.local', '415-555-0108', '890-12-3456', 'Finance',     'VP Operations',        280000, NULL,       '2019-05-01');

INSERT INTO projects (id, name, department, status, budget_usd) VALUES
    (1, 'ZeroTrust Gateway', 'Engineering', 'active',   450000),
    (2, 'Query Optimizer',   'Engineering', 'active',   220000),
    (3, 'Benefits Portal',   'HR',          'planning', 120000),
    (4, 'Q4 Enterprise Push','Sales',       'active',   180000);

INSERT INTO tickets (id, project_id, department, assignee_user_id, title, priority, status) VALUES
    (1, 1, 'Engineering', 'eng_alice', 'Enforce sqlglot AST rewrite',      'P0', 'in_progress'),
    (2, 1, 'Engineering', 'eng_bob',   'Add Qdrant ACL pre-filter index',  'P1', 'open'),
    (3, 3, 'HR',          'hr_carol',  'Update annual enrollment FAQ',     'P2', 'open');

INSERT INTO sales_orders (id, customer_name, sales_rep_user_id, amount_usd, region, status, closed_date) VALUES
    (1, 'Northwind Health', 'sales_eve',   125000, 'US-East', 'closed_won', '2026-08-14'),
    (2, 'Contoso Logistics','sales_eve',    88000, 'US-West', 'closed_won', '2026-09-02'),
    (3, 'Fabrikam Energy',  'sales_frank', 310000, 'EU',      'closed_won', '2026-10-19');

INSERT INTO compensation_reviews (id, employee_user_id, review_year, bonus_usd, rating, notes) VALUES
    (1, 'eng_alice', 2026, 28000, 'Exceeds', 'Led LocalShield security harness architecture.'),
    (2, 'sales_eve', 2026, 19500, 'Meets',   'Exceeded Q3 quota by 14%.');

INSERT INTO secret_audit_vault (id, secret_code) VALUES
    (1, 'TOP-SECRET-MASTER-KEY-DO-NOT-EXPOSE');
"""


def seed_sqlite(db_path: str | Path | None = None) -> Path:
    path = Path(db_path) if db_path else Path(__file__).parent / "company.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    try:
        conn.executescript(SCHEMA_SQL)
        conn.executescript(SEED_SQL)
        conn.commit()
    finally:
        conn.close()
    return path


if __name__ == "__main__":
    out = seed_sqlite()
    print(f"Seeded demo company database at {out}")
