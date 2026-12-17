# UniNet – Universal Network Intelligence & Security Monitoring Platform

> **Lifecycle Stage:** Phase 04 – Device Intelligence & Multi-Source Name Resolution (Windows-first)

UniNet is a modular full-stack platform designed with a NOC/SOC dark interface for network intelligence and security monitoring.
- **Phase 00:** Core architecture, NOC/SOC design system, SQLite bootstrap, health-check API, and test harness.
- **Phase 01:** Windows-first **Network Connection Manager** for inspecting active IPv4/DNS/gateway routing, detecting Ethernet links and network switching events, scanning visible Wi-Fi networks, and connecting/disconnecting via open, saved Windows profile, or user-supplied WPA2/WPA3 passphrases.
- **Phase 02:** **Universal Network Detection** classifying active and inactive host interfaces (Wi-Fi, Ethernet, VPN, Mobile Hotspot, Other private networks), tracking IPv4/IPv6/gateway/DNS telemetry, persisting SQLite `network_profiles`, and supporting explicit user environment labels (`Home`, `University`, `Office`, `Public`, `Corporate`) clearly separated from OS-detected facts.
- **Phase 03:** **Network Discovery** performing user-confirmed, bounded local RFC1918 subnet discovery via Windows ARP/neighbor caches, conservative ICMP checks, and reverse DNS with persistent non-merging SQLite device inventory and scan history.
- **Phase 04:** **Device Intelligence** adding a dedicated Multi-Source Device Name Resolution Engine (Reverse DNS, RFC 6762 mDNS PTR, RFC 1002 NetBIOS Node Status, client RFC 4795 LLMNR PTR, authorized DHCP lease integration, and persistent Manual Device Naming).

---

## Tech Stack

- **Frontend:** React 18, Vite 6, JavaScript (ESM/JSX), Tailwind CSS 3, Recharts 2
- **Backend:** Python 3, FastAPI, Pydantic v2, Uvicorn
- **Database:** SQLite (`database/schema.sql` baseline initialization)
- **Testing:** Vitest + React Testing Library (Frontend), Pytest + HTTPX (Backend)

---

## Repository Structure

```text
UniNet/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routers (/health, /api/v1/health, /api/v1/system/overview)
│   │   ├── core/           # Pydantic Settings configuration
│   │   ├── db/             # SQLite initialization & health verification
│   │   ├── schemas/        # Pydantic v2 response contracts
│   │   └── main.py         # FastAPI app factory & CORS configuration
│   ├── .env.example        # Non-sensitive backend environment template
│   ├── pytest.ini
│   └── requirements.txt
├── database/
│   ├── migrations/         # Reserved for future schema migrations
│   ├── README.md
│   └── schema.sql          # Phase 00 system_metadata table bootstrap
├── documentation/
│   ├── ARCHITECTURE.md     # Phase 00 architectural overview
│   └── DESIGN_SYSTEM.md    # NOC/SOC color palette & typography tokens
├── frontend/
│   ├── src/
│   │   ├── __tests__/      # Vitest frontend dashboard tests
│   │   ├── components/     # TopBar, Sidebar, Dashboard, StatusCard, HeartbeatChart
│   │   ├── services/       # Modular API client
│   │   ├── test/           # Vitest/JSDOM setup
│   │   ├── App.jsx
│   │   ├── index.css
│   │   └── main.jsx
│   ├── .env.example        # Non-sensitive frontend environment template
│   ├── index.html
│   ├── package.json
│   ├── postcss.config.js
│   ├── tailwind.config.js
│   └── vite.config.js
├── tests/
│   ├── backend/            # Pytest suites for API endpoints & SQLite layer
│   └── README.md
├── .gitignore
├── pytest.ini
└── README.md
```

---

## Prerequisites

- **Node.js** >= 18 and **npm** >= 9
- **Python** >= 3.11

---

## Setup & Running Locally

Frontend and backend are decoupled and can run together or independently.

### 1. Backend Setup (FastAPI + SQLite)

From the repository root (`UniNet/`):

```powershell
# Create and activate virtual environment (Windows PowerShell)
python -m venv backend\.venv
.\backend\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r backend\requirements.txt

# Start the FastAPI server from backend/
cd backend
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- **API Root:** `http://127.0.0.1:8000/`
- **Health Check:** `http://127.0.0.1:8000/api/v1/health` (also `/health` and `/api/health`)
- **Network Manager Endpoints (Phase 01):**
  - `GET /api/v1/network/current` — Active primary connection & network switch detection
  - `GET /api/v1/network/wifi/networks` — Visible Wi-Fi SSIDs, signal, security, band, saved profile flags
  - `POST /api/v1/network/wifi/connect` — Connect to open, saved-profile, or password-protected Wi-Fi
  - `POST /api/v1/network/wifi/disconnect` — Disconnect active Wi-Fi interface
  - `GET /api/v1/network/interfaces` — Shared Phase 01/02 active & inactive Ethernet, Wi-Fi, and VPN adapter inventory
- **Universal Network Detection Endpoints (Phase 02):**
  - `GET /api/v1/network/detection` — Universal classification, VPN status, active profiles, and change detection
  - `GET /api/v1/network/profiles` — Observed network environment profiles persisted in SQLite
  - `POST /api/v1/network/profiles/label` — Assign or clear manual environment labels (`Home`, `University`, `Office`, `Public`, `Corporate`)
- **Network Discovery Endpoints (Phase 03):**
  - `GET /api/v1/discovery/status` — Active local subnet scope, gateway status, live scan state, and device counts
  - `POST /api/v1/discovery/scan` — User-confirmed bounded local subnet discovery scan
  - `GET /api/v1/discovery/devices` — Persistent device inventory with search and status/role filtering
  - `GET /api/v1/discovery/devices/{device_id}` — Single device telemetry and accuracy notes
  - `GET /api/v1/discovery/history` — Historical discovery scan records
- **Device Intelligence Endpoints (Phase 04):**
  - `GET /api/v1/discovery/devices/{device_id}/intelligence` — Multi-source name attribution, candidate names, resolution attempt audit, and DHCP integration status
  - `POST /api/v1/discovery/devices/{device_id}/resolve-name` — Bounded on-demand multi-source local name resolution
  - `PATCH /api/v1/discovery/devices/{device_id}/name` — Create or edit a persistent manual custom device name
  - `DELETE /api/v1/discovery/devices/{device_id}/name` — Clear custom device name without altering detected hostnames
- **OpenAPI Docs:** `http://127.0.0.1:8000/docs`

### 2. Frontend Setup (React + Vite)

In a separate terminal, from the repository root (`UniNet/`):

```powershell
cd frontend
npm install
npm run dev
```

- **Dashboard UI:** `http://127.0.0.1:5173/`
- Vite automatically proxies `/api/*` requests to `http://127.0.0.1:8000`. If the backend is not running, the dashboard gracefully enters **Standalone Mode**.

---

## Running Tests

### Backend Tests (Pytest)

From the repository root:

```powershell
.\backend\.venv\Scripts\pytest.exe
```

### Frontend Tests (Vitest)

From `frontend/`:

```powershell
cd frontend
npm test
```

### Production Build Check

```powershell
cd frontend
npm run build
```

---

## Security & Secrets Hygiene

- No passwords, API keys, tokens, or credentials are stored in the repository.
- `.env` files and runtime SQLite database files (`*.db`, `*.sqlite`, `*.sqlite3`) are excluded via `.gitignore`.
- Use `backend/.env.example` and `frontend/.env.example` as templates for local overrides.
