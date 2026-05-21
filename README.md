# Breach Finder

<div align="center">

**AI-assisted web security and performance analysis from a single URL.**

[![React](https://img.shields.io/badge/React-19-61DAFB?style=for-the-badge&logo=react&logoColor=white)](https://react.dev/)
[![Vite](https://img.shields.io/badge/Vite-646CFF?style=for-the-badge&logo=vite&logoColor=white)](https://vitejs.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-18+-339933?style=for-the-badge&logo=node.js&logoColor=white)](https://nodejs.org/)
[![Express](https://img.shields.io/badge/Express-5-000000?style=for-the-badge&logo=express&logoColor=white)](https://expressjs.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

[![Author](https://img.shields.io/badge/GitHub-@DrKoharu-181717?style=for-the-badge&logo=github)](https://github.com/DrKoharu)

</div>

---

## Screenshots

| Light mode dashboard | Dark mode dashboard |
| :---: | :---: |
| ![Breach Finder dashboard (light mode)](docs/screenshots/dashboard-light.png) | ![Breach Finder dashboard (dark mode)](docs/screenshots/dashboard-dark.png) |

| Scan input (hero) |
| :---: |
| ![Breach Finder URL scan hero section](docs/screenshots/hero-scan.png) |

---

Breach Finder (`breach-tracker`) helps developers, site owners, and security learners get a quick snapshot of a website's security posture. Submit a URL, run automated reconnaissance, and receive an AI-interpreted report with scores, prioritized vulnerabilities, and remediation guidance in an interactive dashboard.

This project is intended for **demonstration and prototyping**. It is not a substitute for professional penetration testing, compliance audits, or production-grade DAST/SAST tooling.

> **Legal disclaimer:** This project is provided for educational, defensive, and authorized security testing only. The author is **not responsible for unauthorized use**, misuse, service disruption, legal claims, damages, or consequences caused by using this software against systems you do not own or do not have explicit permission to test.

---

## Overview

Breach Finder combines three layers:

1. **Recon engine** — A Node.js backend performs real, lightweight checks (HTTP headers, TLS, DNS, common ports, sensitive paths, cookies, CORS).
2. **AI interpretation** — The frontend sends recon results to a configurable LLM (Gemini, OpenAI-compatible APIs, or Ollama) to produce structured findings and recommendations.
3. **Deterministic scoring** — Security and performance scores are normalized locally so results stay consistent with defined rules (severity caps, issue counts, URL-based caching).

On first load, the UI shows sample data so you can explore the dashboard before running a live scan.

---

## Features

- **URL-based security scan** with staged progress feedback
- **Recon pipeline** — HTTP recon, SSL/TLS, DNS (SPF/DMARC/CAA), port checks, sensitive path probing, cookie analysis, CORS checks
- **AI-generated report** — Vulnerabilities with executive, technical, and code-level recommendations
- **Dashboard** — Security and performance scores, detected tech stack, CDN insights, trend chart, expandable vulnerability cards
- **Multi-provider LLM** — Gemini (default), OpenAI-compatible endpoints (including LM Studio), Ollama
- **Scan history** — Last 10 URLs stored in browser `localStorage` (URLs only, not full reports)
- **Dark mode** — Theme preference persisted locally
- **Export PDF** — Download the current analysis report from the dashboard
- **Vertex AI proxy** — Backend routes for Google Cloud Vertex integration when using Gemini via Vertex

---

## How It Works

1. The user enters a URL in the React UI and starts a scan.
2. The frontend calls `POST http://localhost:5000/api/scan` with `{ "url": "https://example.com" }`.
3. The backend runs recon modules in parallel and returns `scanData` (JSON).
4. `analyzeWebsite()` in `frontend/services/aiService.ts` builds a prompt from that data and calls the configured LLM via `frontend/services/modelProvider.ts`.
5. The response is parsed, normalized (scores, issue counts, IDs), and cached per URL.
6. The dashboard renders the `ScanReport`; the user can export it as PDF or scan another URL.

```mermaid
flowchart LR
  User[User enters URL]
  UI[React App]
  Recon[Backend Recon Engine]
  AI[LLM Provider]
  Report[ScanReport Dashboard]

  User --> UI
  UI -->|POST /api/scan| Recon
  Recon -->|scanData JSON| UI
  UI --> AI
  AI -->|structured JSON| UI
  UI -->|score normalization| Report
```

### Backend Recon Modules

| Module | Description |
|--------|-------------|
| `basicRecon` | HTTP status, response time, headers, technology hints, cookies |
| `sslAnalyzer` | TLS certificate and protocol (HTTPS targets only) |
| `dnsRecon` | DNS records; SPF, DMARC, and CAA presence |
| `portScanner` | Lightweight check on common ports (e.g. 22, 80, 443, 3306) |
| `sensitivePathProbe` | Probes for exposed or sensitive paths |
| `cookieAnalyzer` | Security-related cookie flag issues |
| `corsChecker` | CORS misconfiguration detection |

---

## Tech Stack

| Layer | Technologies |
|-------|----------------|
| **Frontend** | React, Vite, TypeScript, Recharts, Tailwind CSS (CDN), jsPDF, lucide-react |
| **Backend** | Node.js, Express, native `dns` / `tls` / `net` modules |
| **AI** | `@google/genai`, OpenAI-compatible HTTP APIs, Ollama |
| **Tooling** | npm workspaces, `concurrently` for local dev |

---

## Prerequisites

- **Node.js 18+** and **npm**
- **Backend** listening on port `5000` (default) for live scans
- **Google Cloud SDK** (optional, for Gemini via Vertex AI):
  - Install the [Google Cloud SDK](https://cloud.google.com/sdk/docs/install)
  - Run `gcloud init` and `gcloud auth application-default login`
- **LLM credentials** (as needed): API keys or local model endpoints for your chosen provider

---

## Quick Start

From the repository root:

```bash
npm install
cp backend/.env.example backend/.env.local   # macOS/Linux
# copy backend\.env.example backend\.env.local   # Windows
# Edit backend/.env.local with your GCP project ID and PROXY_HEADER
npm run dev
```

| Service | Default URL |
|---------|-------------|
| Frontend (Vite) | `http://localhost:5173` |
| Backend (Express) | `http://127.0.0.1:5000` |

1. Open the frontend URL in your browser.
2. Ensure the backend is running (required for live recon data).
3. Enter a URL and click **Scan Now**.
4. Open **Settings** in the header to configure the AI provider if needed.

---

## Configuration

### Backend environment variables

A template is provided at [`backend/.env.example`](backend/.env.example). Copy it to `backend/.env.local` and replace placeholders with your values:

```bash
cp backend/.env.example backend/.env.local   # macOS/Linux
copy backend\.env.example backend\.env.local   # Windows
```

**Do not commit `backend/.env.local`** — it is gitignored and may contain project IDs, proxy secrets, and other sensitive values.

| Variable | Description |
|----------|-------------|
| `API_BACKEND_HOST` | Host to bind (default: `127.0.0.1`) |
| `API_BACKEND_PORT` | Server port (default: `5000`) |
| `API_PAYLOAD_MAX_SIZE` | Maximum request body size (e.g. `7mb`) |
| `GOOGLE_CLOUD_PROJECT` | Google Cloud project ID (Vertex proxy) |
| `GOOGLE_CLOUD_LOCATION` | Google Cloud region (e.g. `global`) |
| `PROXY_HEADER` | Shared secret for `/api-proxy` requests from the frontend shim |

Start the backend with:

```bash
npm run dev-backend
```

The backend loads env via `node --env-file=.env.local` (see `backend/package.json`).

### Frontend AI settings

Model configuration is stored in the browser under `localStorage` key `modelConfig` (provider, model name, optional API key and base URL). Configure these through the in-app **Settings** modal.

### Vite dev proxy

During development, `frontend/vite.config.ts` proxies `/api-proxy` and `/ws-proxy` to the backend for Vertex AI integration.

---

## Project Structure

```
breach-tracker/
├── LICENSE                   # MIT License
├── package.json              # Workspace root; npm run dev
├── docs/screenshots/         # README preview images
├── scripts/
│   └── capture-screenshots.mjs
├── frontend/
│   ├── App.tsx               # Main UI, scan flow, theme, export
│   ├── components/           # VulnerabilityCard, ModelSettings, TimelinePill
│   ├── services/
│   │   ├── aiService.ts      # Scan orchestration, scoring, AI prompt
│   │   └── modelProvider.ts  # LLM providers and JSON parsing
│   ├── utils/
│   │   └── exportReportPdf.ts
│   ├── types.ts              # ScanReport, Vulnerability types
│   └── mockData.ts           # Demo dashboard data
└── backend/
    ├── .env.example          # Env template (copy to .env.local)
    └── server.js             # Recon engine + Vertex AI proxy
```

---

## API Reference

### `POST /api/scan`

Runs the recon engine against a target URL.

**Request body:**

```json
{
  "url": "https://example.com"
}
```

**Success response:**

```json
{
  "success": true,
  "data": { }
}
```

The `data` object includes fields such as `targetUrl`, `hostname`, `headers`, `ssl`, `dns`, `ports`, `paths`, `cookies`, and `cors`.

### Vertex AI proxy (supporting routes)

- `POST /api-proxy` — Proxies Vertex AI HTTP requests (requires `x-app-proxy` header matching `PROXY_HEADER`)
- WebSocket proxy at `/ws-proxy` for streaming Vertex APIs

These routes support Gemini integration and are separate from the security scan endpoint.

---

## Development Scripts

| Command | Description |
|---------|-------------|
| `npm run dev` | Start frontend and backend together |
| `npm run dev-frontend` | Frontend only (`frontend/`) |
| `npm run dev-backend` | Backend only (`backend/`) |
| `npm run build --prefix frontend` | Production build of the React app |

### Regenerating README screenshots

With the frontend dev server running on port `5173`:

```bash
node scripts/capture-screenshots.mjs
```

Outputs are written to `docs/screenshots/` (`dashboard-light.png`, `dashboard-dark.png`, `hero-scan.png`).

---

## Responsible Use and Limitations

- **Authorization** — Only scan websites you own or have **explicit written permission** to test. Unauthorized scanning may violate laws or terms of service.
- **Scope** — Port and path checks are sampled and shallow, not a full network or application audit.
- **AI accuracy** — LLM output may be incomplete, outdated, or incorrect. Always verify findings manually.
- **Scores** — Security and performance scores are rule-assisted estimates, not certified metrics.
- **Trend chart** — The 30-day trend is derived deterministically from the current scan score, not from stored historical telemetry.
- **Production** — Not hardened for public deployment; rate limiting exists on the proxy route but the stack is designed for local demos.

### Terms / Acceptable Use

By using, running, modifying, or distributing this project, you agree to use it only for lawful and authorized purposes.

You may use this project to:

- Analyze websites, applications, or infrastructure that you own or administer.
- Test systems where you have explicit written authorization from the owner.
- Learn about web security, defensive testing, and remediation workflows in a controlled environment.
- Demonstrate lightweight security posture analysis for educational or internal review purposes.

You may **not** use this project to:

- Scan, probe, enumerate, or test third-party systems without permission.
- Bypass access controls, exploit vulnerabilities, steal data, or disrupt services.
- Perform harassment, mass scanning, denial-of-service activity, credential attacks, or unauthorized reconnaissance.
- Violate any applicable law, regulation, contract, acceptable-use policy, or terms of service.
- Represent AI-generated findings as certified audit results without independent professional verification.

The author and contributors provide this software **as is**, without warranty, and disclaim liability for misuse or unauthorized activity performed with this project. You are solely responsible for ensuring that your use is legal, authorized, and compliant with all applicable rules.

---

## Author

**[@DrKoharu](https://github.com/DrKoharu)**

---

## License

This project is licensed under the [MIT License](LICENSE).

Copyright (c) 2026 [DrKoharu](https://github.com/DrKoharu).

Portions of [`backend/server.js`](backend/server.js) derived from the Google Vertex AI Studio template retain the original Google LLC copyright and Apache-2.0 license notices in that file.
