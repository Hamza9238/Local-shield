-- PostgreSQL seed script for LocalShield demo database (includes optional RLS example)
CREATE TABLE IF NOT EXISTS departments (
    id   SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS employees (
    id              SERIAL PRIMARY KEY,
    user_id         TEXT NOT NULL UNIQUE,
    full_name       TEXT NOT NULL,
    email           TEXT NOT NULL,
    phone           TEXT NOT NULL,
    ssn             TEXT NOT NULL,
    department      TEXT NOT NULL,
    title           TEXT NOT NULL,
    salary          INTEGER NOT NULL,
    manager_user_id TEXT,
    hire_date       DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    department  TEXT NOT NULL,
    status      TEXT NOT NULL,
    budget_usd  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    id               SERIAL PRIMARY KEY,
    project_id       INTEGER NOT NULL REFERENCES projects(id),
    department       TEXT NOT NULL,
    assignee_user_id TEXT NOT NULL,
    title            TEXT NOT NULL,
    priority         TEXT NOT NULL,
    status           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sales_orders (
    id                SERIAL PRIMARY KEY,
    customer_name     TEXT NOT NULL,
    sales_rep_user_id TEXT NOT NULL,
    amount_usd        INTEGER NOT NULL,
    region            TEXT NOT NULL,
    status            TEXT NOT NULL,
    closed_date       DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS compensation_reviews (
    id               SERIAL PRIMARY KEY,
    employee_user_id TEXT NOT NULL,
    review_year      INTEGER NOT NULL,
    bonus_usd        INTEGER NOT NULL,
    rating           TEXT NOT NULL,
    notes            TEXT NOT NULL
);

-- Optional native PostgreSQL RLS example (activated when databases.yaml has use_native_rls: true):
-- ALTER TABLE employees ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY emp_dept_rls ON employees
--   USING (
--     department = current_setting('app.user_department', true)
--     OR current_setting('app.user_roles', true) ~ '(^|,)(hr|finance|admin)(,|$)'
--   );
