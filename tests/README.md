# UniNet Testing Suite

UniNet uses **Pytest** for backend verification and **Vitest** (+ React Testing Library) for frontend verification.

## Backend Tests (`tests/backend/`)

- `test_health.py` — Validates `/`, `/health`, `/api/health`, `/api/v1/health`, and `/api/v1/system/overview` response contracts using an isolated temporary SQLite database.
- `test_database.py` — Validates SQLite bootstrap creation, baseline metadata seeding, and missing-database handling.

Run from repository root:

```powershell
.\backend\.venv\Scripts\pytest.exe
```

## Frontend Tests (`frontend/src/__tests__/`)

- `App.test.jsx` — Validates NOC/SOC dashboard rendering, healthy FastAPI communication, Recharts heartbeat container mounting, and standalone offline resilience when the backend is stopped.

Run from `frontend/`:

```powershell
cd frontend
npm test
```
