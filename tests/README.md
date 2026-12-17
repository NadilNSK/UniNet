# UniNet Testing Suite

UniNet uses **Pytest** for backend verification and **Vitest** (+ React Testing Library) for frontend verification.

## Backend Tests (`tests/backend/`)

- `test_health.py` — Validates `/`, `/health`, `/api/health`, `/api/v1/health`, and `/api/v1/system/overview` response contracts using an isolated temporary SQLite database.
- `test_database.py` — Validates SQLite bootstrap creation, baseline metadata seeding, and missing-database handling.
- `test_network_manager.py` — Validates Phase 01 Windows Network Connection Manager using mocked OS commands (`ipconfig`, `netsh`): current Wi-Fi/Ethernet detection, network switching SQLite persistence, available Wi-Fi scan parsing, empty scan results, open/saved-profile/password connections, disconnection, missing adapter handling, invalid inputs, unsupported OS platforms, Windows permission restrictions, and strict credential redaction.
- `test_universal_detection.py` — Validates Phase 02 Universal Network Detection using mocked OS telemetry: Wi-Fi/IPv6 detection without SSID ownership claims, Ethernet + VPN + virtual private multi-interface classification, disconnected interfaces, missing gateway/DNS handling, unknown network types, mobile hotspot inference, manual user labels vs OS-detected facts, profile refresh on IP/gateway/VPN changes, and unsupported platform responses.
- `test_network_discovery.py` — Validates Phase 03 Network Discovery using mocked OS commands: RFC1918 subnet calculation & IPv4 validation, ARP/neighbor parsing, gateway identification, multiple devices, duplicate observations, IP changes without merging distinct MACs by IP, MAC/hostname unavailability, scan timeout (`504`), scope restrictions (`403`), unconfirmed scan rejection (`400`), and SQLite persistence.

Run from repository root:

```powershell
.\backend\.venv\Scripts\pytest.exe
```

## Frontend Tests (`frontend/src/__tests__/`)

- `App.test.jsx` — Validates NOC/SOC Command Baseline dashboard rendering, healthy FastAPI communication, Recharts heartbeat container mounting, and standalone offline resilience.
- `NetworkManager.test.jsx` — Validates Phase 01 Network Connection Manager navigation, current connection & Ethernet rendering, Wi-Fi refresh, password connection, disconnection, error display, and network switch detection notifications.
- `UniversalNetworkOverview.test.jsx` — Validates Phase 02 Universal Network Overview rendering, active/inactive interface cards, VPN status, unavailable value rendering, manual profile labelling, and environment change notifications.
- `DeviceDiscovery.test.jsx` — Validates Phase 03 Device Discovery explicit authorization confirmation gate, scan workflow, gateway & randomized MAC badges, search filtering, and single-device detail inspection.

Run from `frontend/`:

```powershell
cd frontend
npm test
```
