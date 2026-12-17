# UniNet Database Layer

Phase 00 uses **SQLite** for local development (`database/uninet_dev.db`, excluded from Git via `.gitignore`).

## Files

- `schema.sql` — Baseline Phase 00 SQLite schema (`system_metadata` table only).
- `migrations/` — Reserved directory for future schema migrations.

Runtime database files (`*.db`, `*.sqlite`, `*.sqlite3`) are automatically initialized on backend startup using `schema.sql` and are excluded from version control.
