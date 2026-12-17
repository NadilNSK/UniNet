# UniNet Architecture Overview (Phase 00 – Phase 04)

## Scope Boundary

- **Phase 00 – Project Initialization:** Established the modular full-stack architecture (`frontend`, `backend`, `database`, `tests`, `documentation`), NOC/SOC design tokens, health-check telemetry, and test suites.
- **Phase 01 – Network Connection Manager (Windows-first):** Added dedicated OS networking business logic (`backend/app/services/network_manager.py`), modular `/api/v1/network/*` endpoints (`backend/app/api/network_routes.py`), non-sensitive SQLite `network_switch_events` persistence, and the React `NetworkManager` console view.
- **Phase 02 – Universal Network Detection:** Extended `WindowsNetworkManagerService` and `/api/v1/network/interfaces` with IPv4/IPv6 multi-interface detection, VPN and mobile hotspot classification, persistent SQLite `network_profiles`, manual user environment labelling (`Home`, `University`, `Office`, `Public`, `Corporate`) strictly distinguished from OS-detected facts, granular IP/gateway/VPN change detection, and the React `UniversalNetworkOverview` console view.
- **Phase 03 – Network Discovery:** Added `WindowsNetworkDiscoveryService` (`backend/app/services/network_discovery.py`), modular `/api/v1/discovery/*` endpoints (`backend/app/api/discovery_routes.py`), persistent SQLite `discovered_devices` and `discovery_scans` tables, and the React `DeviceDiscovery` console view restricted strictly to user-confirmed private local subnets.
- **Phase 04 – Device Intelligence (Multi-Source Device Name Resolution):** Adds `DeviceNameResolutionService` (`backend/app/services/device_intelligence.py`) combining Reverse DNS, RFC 6762 mDNS PTR, RFC 1002 NetBIOS Node Status, client-only RFC 4795 LLMNR PTR, optional authorized DHCP lease integration, and separate persistent Manual Device Naming (`custom_device_name`) with priority attribution and full per-source resolution attempt auditing.

Future phases (Phase 05+ security threat monitoring and alert correlation) remain intentionally uninitialized.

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
