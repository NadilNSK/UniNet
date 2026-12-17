# UniNet NOC/SOC Design System

UniNet uses a dark, high-contrast **Network Operations Center (NOC) / Security Operations Center (SOC)** visual language engineered for low eye strain and rapid status recognition.

## Color Tokens

| Token Name | Tailwind Class | CSS Variable | Hex | Usage |
| :--- | :--- | :--- | :--- | :--- |
| Background | `bg-noc-bg` | `--noc-bg` | `#080B10` | Primary viewport canvas |
| Dark Gray | `bg-noc-dark` | `--noc-dark` | `#111820` | Navigation rails, top command bar, inset rows |
| Card Gray | `bg-noc-card` | `--noc-card` | `#19232D` | Telemetry cards, chart panels, badges |
| Neon Green | `text-noc-green` | `--noc-green` | `#00FF88` | Healthy API link, operational database, nominal trace |
| Cyber Blue | `text-noc-blue` | `--noc-blue` | `#00BFFF` | Active focus, Phase 00 indicators, chart area gradient |
| Alert Red | `text-noc-red` | `--noc-red` | `#FF3344` | Offline/unreachable state, critical alerts |
| White | `text-noc-white` | `--noc-white` | `#F1F5F9` | Primary headings and metric values |
| Muted Gray | `text-noc-muted` | `--noc-muted` | `#8493A3` | Secondary labels, borders, locked module metadata |

## Typography

- **Inter** (`font-sans`): Body copy, descriptions, navigation items, and general interface controls.
- **Rajdhani** (`font-display`): Uppercase section headers, console titles, and telemetry card headers.
- **JetBrains Mono** (`font-mono`): Timestamps, latency metrics, version tags, status pills, and API endpoints.
