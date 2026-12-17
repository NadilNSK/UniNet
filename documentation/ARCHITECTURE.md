# UniNet Architecture Overview (Phase 00)

## Scope Boundary

**Phase 00 – Project Initialization ONLY.**

This phase establishes the clean, modular foundation for **UniNet – Universal Network Intelligence & Security Monitoring Platform**:

- Project structure separating `frontend`, `backend`, `database`, `tests`, and `documentation`.
- FastAPI + Pydantic backend service with CORS and health/readiness telemetry.
- SQLite baseline schema bootstrap (`system_metadata` table only).
- React + Vite + Tailwind CSS + Recharts NOC/SOC command shell capable of running both connected to FastAPI and independently in standalone mode.
- Automated test suites using **Pytest** (backend) and **Vitest** (frontend).

Functional domains (network scanning, device discovery, security event monitoring, and alert correlation) are intentionally excluded until subsequent phases.

## Directory Responsibilities

| Directory | Responsibility |
| :--- | :--- |
| `frontend/` | React 18 + Vite 6 + Tailwind CSS + Recharts NOC/SOC console UI and Vitest component tests |
| `backend/` | Python FastAPI application factory, Pydantic settings/schemas, and SQLite health adapter |
| `database/` | Baseline `schema.sql`, future `migrations/`, and ignored local `uninet_dev.db` file |
| `tests/` | Backend Pytest test suites (`tests/backend/`) and cross-layer testing documentation |
| `documentation/` | Architectural specifications and NOC/SOC design system reference |

## Frontend-to-Backend Communication

1. **Development Proxy (Default)**: Vite proxies `/api/*` requests from `http://127.0.0.1:5173` to `http://127.0.0.1:8000`.
2. **Direct CORS Support**: FastAPI `CORSMiddleware` allows `http://localhost:5173` and `http://127.0.0.1:5173` (configurable via `UNINET_CORS_ORIGINS`), allowing `VITE_API_BASE_URL=http://127.0.0.1:8000` when desired.
3. **Independent Execution**: If the backend is offline, the React frontend transitions cleanly into `STANDALONE MODE` without runtime crashes, console errors, or blocking UI interaction.
