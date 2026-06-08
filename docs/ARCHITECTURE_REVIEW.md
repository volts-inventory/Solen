# Solen Architecture Review & GUI Strategy

## Current Implementation Analysis

### ✅ What You've Built (Sprints 0-5 Complete)

#### **1. Agent Core (`apps/agent/solen_agent/`)**

**Strengths:**
- **Clean architecture**: Separation of concerns (core, runtime, collectors)
- **Cross-platform collectors**: MacOS/Windows/Linux support via psutil
- **Lightweight ML inference**: Pure Python logistic regression with no heavy dependencies
- **Resource efficiency**: Minimal feature extraction with performance budgets
- **Proper logging**: Structured JSONL logs with rotation (~/.solen/logs.jsonl)
- **Signal handling**: Graceful shutdown on SIGINT/SIGTERM
- **Model versioning**: Tracks active vs bundled model source

**Model (`core/model.py`):**
```python
- Logistic regression with sigmoid activation
- 12 features: process counts, suspicious names, unsigned binaries, hidden files, ports, CPU/mem
- Explainability: top-K feature contributions by impact
- JSON-based weights (no pickle, portable)
```

**Feature Extraction (`apps/agent/solen_agent/core/features.py`):**
- Cross-platform feature extraction with timing budgets
- OS-specific flags (darwin/windows/linux)
- System metrics: uptime, CPU%, memory%
- Security signals: suspicious process names, unusual ports, hidden files

**Collectors (`apps/agent/solen_agent/collect/`):**
- Platform-specific implementations (MacOS, Windows, Linux)
- Use psutil for cross-platform process enumeration
- Heuristic-based detection (suspicious names, unusual ports)
- Currently **stub implementations** for unsigned binaries and kernel anomalies (return 0)

#### **2. Runtime Services (`runtime/`)**

**Auto-Update (`updater.py`):**
- ✅ HTTP/HTTPS and file:// URL support
- ✅ Resumable downloads with Range headers
- ✅ SHA-256 checksum verification
- ✅ Atomic swap with backup (model.json ↔ model.prev.json)
- ✅ Exponential backoff with jitter (max 5 attempts)
- ✅ Version pinning: `SOLEN_MODEL_PIN_SHA256` prevents unwanted updates
- ✅ Rollback command: `--rollback` to previous model

**Telemetry (`telemetry.py`):**
- ✅ Pluggable exporters: file (default), HTTP, syslog
- ✅ Batching: configurable batch size (default 50) and flush interval (5s)
- ✅ Circuit breaker: opens after 5 consecutive failures, 30s cooldown
- ✅ Backpressure handling: drops oldest when queue full
- ✅ PII redaction: configurable key-based masking
- ✅ Non-blocking: async submission, won't block inference
- **Current limitation**: No backend API integration (one-way only)

**Metrics (`metrics.py`):**
- ✅ Prometheus-compatible HTTP endpoint (/metrics on port 9464)
- ✅ Exposes: inference count, latency, queue size, CPU%, memory%
- ✅ Thread-safe metric updates
- ✅ Configurable sampling interval (default 5s)

**Drift Monitoring (`drift.py`):**
- ✅ Per-feature Z-score anomaly detection
- ✅ Sliding window (default 200 observations)
- ✅ Configurable threshold (default Z=4.0)
- ✅ Alerts written to logs.jsonl as `drift_alert` events
- **Current limitation**: No alerting to backend API

#### **3. Configuration (`config.py`)**

**Precedence:** ENV > File > Defaults (correct priority)

**Supported Config:**
```
Model:
  - SOLEN_MODEL_URL, SOLEN_MODEL_SHA256, SOLEN_MODEL_PIN_SHA256
  
Runtime:
  - SOLEN_INTERVAL, SOLEN_NO_UPDATE
  
Telemetry:
  - SOLEN_TELEMETRY_ENABLED, SOLEN_TELEMETRY_EXPORTER
  - SOLEN_TELEMETRY_ENDPOINT, SOLEN_TELEMETRY_BATCH_SIZE
  - SOLEN_TELEMETRY_FLUSH_SECS, SOLEN_TELEMETRY_REDACT
  
Metrics:
  - SOLEN_METRICS_ENABLED, SOLEN_METRICS_HTTP
  - SOLEN_METRICS_PORT, SOLEN_METRICS_SAMPLE_SECS
  
Drift:
  - SOLEN_DRIFT_ENABLED, SOLEN_DRIFT_WINDOW, SOLEN_DRIFT_Z
  
Alerts:
  - SOLEN_ALERT_WEBHOOK (reserved, not implemented)
```

**File Config:** `~/.solen/config.json`

#### **4. CLI (`cli.py`)**

**Commands:**
- `--once`: Run inference once and exit
- `--interval N`: Loop with N-second interval (default 600)
- `--no-update`: Disable model auto-update
- `--health`: Health check (model loads, state dir writable)
- `--rollback`: Revert to previous model

**Execution Flow (loop mode):**
```
1. Load config
2. Setup telemetry client (persistent across loops)
3. Setup metrics sampler/server (if enabled)
4. Setup drift monitor (if enabled)
5. Loop:
   a. Model update (if not --no-update)
   b. Load model
   c. Collect features
   d. Run inference
   e. Explain top features
   f. Log to ~/.solen/logs.jsonl
   g. Submit to telemetry
   h. Update metrics
   i. Check drift
   j. Sleep (with early exit on signal)
6. Graceful shutdown: log shutdown event, stop threads
```

#### **5. Packaging**

**PyInstaller Support:**
- ✅ `--add-data apps/agent/models/weights.json:models` bundles model
- ✅ `sys._MEIPASS` detection for bundled resources
- ✅ Build scripts per OS (build_mac.sh, build_linux.sh, build_windows.bat)
- ✅ Service templates (launchd, systemd, Task Scheduler)
- ✅ Health check for verification

---

## 🚨 Current Gaps for SaaS Platform

### **1. No Backend Communication**
- Telemetry is **one-way** (agent → file/HTTP) with no response handling
- No agent **enrollment** or **registration** with backend
- No **heartbeat** to track online/offline status
- No **policy distribution** from backend to agents
- No **remote command execution** (scan, kill-process, quarantine)
- No **alert submission** to backend API (alerts only in local logs)

### **2. No Agent Identity**
- No unique agent ID or authentication
- No organization/tenant assignment
- No API key or certificate-based auth
- Multi-tenancy not supported

### **3. No GUI**
- Agent is **CLI-only** (no local status viewer)
- No **web console** for fleet management
- No **dashboard** for alerts, agents, investigations
- No **system tray icon** for end users

### **4. Limited Detection Capabilities**
- Basic heuristics (suspicious names, unusual ports)
- No **process tree** tracking (parent-child relationships)
- No **network monitoring** (connections, DNS)
- No **file scanning** (hash reputation, YARA)
- No **persistence detection** (autostart, registry)
- No **response actions** (kill, quarantine, block)

### **5. No User/Org Management**
- No user authentication or RBAC
- No organization isolation
- No SSO integration
- No API keys for programmatic access

---

## 🎨 GUI Strategy for Solen SaaS

### **Architecture Decision: Dual GUI Approach**

For an endpoint security SaaS platform, you need **TWO** distinct GUIs:

#### **1. Web Console (Primary Interface)** 🌐
**For:** Security analysts, SOC teams, admins  
**Purpose:** Centralized fleet management, alert triage, investigations  
**Access:** Browser-based, authenticated web app  
**Tech Stack:** React/Next.js + Tailwind CSS + TypeScript

#### **2. System Tray Icon (Optional, Endpoint-Local)** 💻
**For:** End users on endpoints  
**Purpose:** Lightweight status visibility, basic controls  
**Access:** Local system tray (macOS menu bar, Windows tray, Linux systray)  
**Tech Stack:** Python (pystray, rumps) or Electron for cross-platform

---

## 📊 Web Console Architecture

### **Purpose:**
Centralized command center for security teams to:
- View and manage endpoint fleet (10k+ agents)
- Triage and investigate alerts
- Deploy policies and response actions
- Monitor health, metrics, drift
- Run searches and threat hunts
- Generate reports and compliance exports

### **Technology Stack:**

**Frontend:**
```
Framework:   Next.js 14+ (React with SSR/SSG)
Language:    TypeScript
UI Library:  Tailwind CSS + shadcn/ui components
State:       Zustand or TanStack Query for server state
Charts:      Recharts or Apache ECharts
Real-time:   WebSocket client for live alerts
Testing:     Vitest + Playwright
```

**Backend API:**
```
Framework:   FastAPI (Python) or Express (Node.js)
Language:    Python 3.11+ or TypeScript
Database:    PostgreSQL (metadata, users, policies)
             TimescaleDB or ClickHouse (time-series alerts)
             Redis (sessions, cache, pub/sub)
Auth:        JWT + API keys for agents
ORM:         SQLAlchemy (Python) or Prisma (Node)
Observability: Prometheus + Grafana, OpenTelemetry
```

**Infrastructure:**
```
Deployment:  Kubernetes (EKS, GKE, AKS)
CDN:         CloudFront or Cloudflare (frontend static assets)
Storage:     S3/GCS/Azure Blob (model files, evidence, exports)
CI/CD:       GitHub Actions or GitLab CI
Monitoring:  Datadog, New Relic, or Grafana Cloud
```

### **Web Console Pages:**

#### **1. Dashboard (Home)** 📈
```
Summary Cards:
  - Total agents (online/offline/stale)
  - Alerts (24h: critical/high/medium/low)
  - Detection rate (alerts per 1000 endpoints)
  - MTTR (mean time to resolve)

Visualizations:
  - Alert timeline (last 7 days, stacked by severity)
  - Top detection types (bar chart)
  - Geographic heat map (agents by region)
  - Agent version distribution (pie chart)

Live Feed:
  - Recent alerts (real-time, last 50)
  - Drift alerts
  - Agent online/offline events

Quick Actions:
  - View all critical alerts
  - View offline agents
  - Create new case
  - Run threat hunt
```

**UI Example:**
```
┌──────────────────────────────────────────────────────────────┐
│  Dashboard                                    [User Menu ▼]   │
├──────────────────────────────────────────────────────────────┤
│  ┌───────────────┐ ┌───────────────┐ ┌───────────────┐      │
│  │ 10,234 Agents │ │  42 Alerts    │ │  MTTR 2.3h    │      │
│  │ 10,201 online │ │  12 critical  │ │  ↓ 15% (7d)   │      │
│  └───────────────┘ └───────────────┘ └───────────────┘      │
│                                                               │
│  Alert Timeline (Last 7 Days)                                │
│  ┌───────────────────────────────────────────────────────┐   │
│  │ █ Critical  █ High  █ Medium  █ Low                   │   │
│  │ [Time-series area chart showing alert trends]         │   │
│  └───────────────────────────────────────────────────────┘   │
│                                                               │
│  ┌─────────────────────┐  ┌──────────────────────────────┐   │
│  │ Top Detection Types │  │ Recent Alerts (Live)         │   │
│  │ 1. Privilege Esc 18 │  │ 🔴 [12:34] High: Mimikatz   │   │
│  │ 2. Persistence   12 │  │ 🟠 [12:33] Med: Unusual DNS │   │
│  │ 3. Network Scan   8 │  │ 🔴 [12:30] Crit: Rootkit    │   │
│  └─────────────────────┘  └──────────────────────────────┘   │
└──────────────────────────────────────────────────────────────┘
```

#### **2. Alerts** 🚨
```
Table Columns:
  - Severity (color-coded badge)
  - Timestamp
  - Hostname
  - Detection type (e.g., "Privilege Escalation")
  - Risk score (0-100)
  - Status (open/acknowledged/closed)
  - Assignee
  - Actions (view, acknowledge, close, create case)

Filters:
  - Severity (multi-select)
  - Time range (last hour/day/week, custom)
  - Hostname/IP (search)
  - Detection type (dropdown)
  - Status (open/closed)
  - Tags

Bulk Actions:
  - Acknowledge selected
  - Close as false positive
  - Assign to analyst
  - Export CSV

Detail View (Drawer or Modal):
  - Full event context
  - Process tree (visual graph)
  - Network connections
  - File hashes
  - User/session info
  - Related alerts (same host/user/hash)
  - Timeline (events before/after)
  - Response actions (kill process, quarantine file)
  - Add to case
```

**UI Example:**
```
┌──────────────────────────────────────────────────────────────┐
│  Alerts                         [Filters ▼] [Search: ___]    │
├──────────────────────────────────────────────────────────────┤
│  ☐ │Sev│Time  │Hostname      │Type           │Score│Status  │
│  ☐ │🔴 │12:34 │prod-web-01   │Mimikatz Exec  │ 95  │Open    │
│  ☐ │🟠 │12:33 │workstation-5 │Unusual DNS    │ 68  │Open    │
│  ☐ │🔴 │12:30 │db-server-03  │Rootkit Module │ 92  │Ack     │
│  ☐ │🟡 │12:28 │laptop-42     │Port Scan      │ 45  │Open    │
│     │   │      │              │               │     │        │
│  [< Prev]  Page 1 of 24  [Next >]                           │
│                                                               │
│  Alert Detail (Drawer)                             [Close X] │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │ 🔴 Mimikatz Execution Detected                          │ │
│  │ Host: prod-web-01  |  Time: 2025-10-10 12:34:15 UTC    │ │
│  │ Risk Score: 95  |  Status: Open                         │ │
│  │                                                          │ │
│  │ Process Tree:                                            │ │
│  │   cmd.exe (PID 1234)                                     │ │
│  │   └─ powershell.exe (PID 5678)                          │ │
│  │      └─ mimikatz.exe (PID 9012) ← [Flagged]            │ │
│  │                                                          │ │
│  │ Command: mimikatz.exe sekurlsa::logonpasswords          │ │
│  │ User: SYSTEM                                             │ │
│  │ Hash: a1b2c3d4... (VirusTotal: 45/70 engines)           │ │
│  │                                                          │ │
│  │ [Kill Process] [Quarantine] [Add to Case] [Close Alert]│ │
│  └─────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────┘
```

#### **3. Agents (Fleet Management)** 💻
```
Table Columns:
  - Status (online/offline, color indicator)
  - Hostname
  - IP address
  - OS (icon + version)
  - Agent version
  - Last seen (relative time)
  - Policy assigned
  - Tags
  - Actions (view, scan, update, deregister)

Filters:
  - Status (online/offline/stale)
  - OS (macOS/Windows/Linux)
  - Tags
  - Policy
  - Version
  - Search by hostname/IP

Bulk Actions:
  - Apply policy to selected
  - Update agent version
  - Tag agents
  - Run scan

Agent Detail Page:
  - Metadata (hostname, IP, OS, CPU, RAM, disk)
  - Installed software inventory
  - Recent alerts (last 100)
  - Activity timeline
  - Running processes (snapshot)
  - Network connections
  - Persistence items (startup, services)
  - Agent logs (tail)
  - Manual actions (scan, restart, update, deregister)
```

**UI Example:**
```
┌──────────────────────────────────────────────────────────────┐
│  Agents                         [Filters ▼] [Search: ___]    │
├──────────────────────────────────────────────────────────────┤
│  ☐ │●│Hostname      │IP            │OS      │Ver │Last Seen │
│  ☐ │🟢│prod-web-01   │10.0.1.50     │Ubuntu  │1.2 │2 min ago │
│  ☐ │🟢│workstation-5 │10.0.2.102    │macOS   │1.2 │5 min ago │
│  ☐ │🔴│db-server-03  │10.0.1.75     │Windows │1.1 │3 hrs ago │
│  ☐ │🟢│laptop-42     │192.168.1.100 │macOS   │1.2 │1 min ago │
│     │   │              │              │        │    │          │
│  [Bulk: Apply Policy ▼] [Update ▼] [Tag ▼]                  │
│  [< Prev]  Page 1 of 1024  [Next >]                         │
└──────────────────────────────────────────────────────────────┘
```

#### **4. Policies** 📋
```
Policy List:
  - Name
  - Description
  - Agents assigned (count)
  - Last modified
  - Actions (edit, duplicate, delete)

Policy Editor (Form-Based):
  Sections:
    - Detection Thresholds
      * Risk score threshold (0-100)
      * Model selection (v1, v2, experimental)
      * Auto-response rules (if score > X, then action Y)
    
    - Exclusions
      * Path exclusions (glob patterns)
      * Process exclusions (by hash or signature)
      * User exclusions
    
    - Response Actions
      * Auto-kill processes (if mimikatz detected)
      * Auto-quarantine files
      * Network isolation rules
    
    - Update Settings
      * Model update channel (stable/beta/canary)
      * Agent update channel
      * Update schedule (immediate/maintenance window)
    
    - Monitoring
      * Telemetry enabled/disabled
      * Metrics endpoint
      * Drift monitoring thresholds

Policy Templates:
  - "Default: Balanced Security"
  - "High Security: Zero Trust"
  - "Low Security: Dev Workstations"
  - "Compliance: PCI-DSS"

Policy Assignment:
  - By agent ID
  - By tags (e.g., all "production" agents)
  - By OS
  - Default policy for new agents
```

#### **5. Cases (Investigations)** 🔍
```
Case List:
  - ID (e.g., CASE-1234)
  - Title
  - Severity
  - Assignee
  - Status (new/in-progress/resolved/closed)
  - Created/Updated timestamps
  - Alert count

Case Detail:
  - Description
  - Alerts linked (table)
  - Evidence (files, screenshots, logs, hashes)
  - Comments (threaded, with @mentions)
  - Activity timeline (all events in chronological order)
  - Related cases (same IOCs, same attacker TTP)
  - MITRE ATT&CK mapping
  - Tags
  - Export report (PDF, JSON)

Case Workflow:
  new → assigned → in-progress → resolved → closed

Collaboration:
  - Assign to analyst
  - Add comments
  - @mention teammates (sends notification)
  - Attach evidence (upload files)
```

#### **6. Search & Threat Hunting** 🔎
```
Query Builder:
  - Field selector (hostname, user, hash, IP, process name, etc.)
  - Operator (equals, contains, regex, greater than, etc.)
  - Value input (with autocomplete)
  - Add condition (AND/OR)

Example Queries:
  - "All PowerShell executions by SYSTEM user in last 24h"
  - "Processes with parent 'cmd.exe' AND network connections to unusual IPs"
  - "Files with hash matching known malware IOCs"

Saved Searches:
  - Name
  - Query
  - Last run
  - Actions (run, edit, delete, share)

Search Results:
  - Paginated table
  - Export (CSV, JSON)
  - Pivot to related (same host, same user, same hash)
  - Create case from results
```

#### **7. Reports & Analytics** 📊
```
Pre-Built Reports:
  - Alert trends (daily/weekly/monthly)
  - Detection efficacy (true positive rate, MTTR)
  - Agent health (uptime, version compliance)
  - Top detections (by type, frequency)
  - Executive summary (high-level KPIs)

Custom Report Builder:
  - Select metrics (alerts, agents, detections)
  - Apply filters (time range, severity, tags)
  - Choose visualization (line, bar, pie, table)
  - Save and schedule (email delivery)

Export Formats:
  - CSV
  - JSON
  - PDF (with charts)

Dashboards:
  - Drag-and-drop widget builder
  - Real-time updates
  - Shareable links (read-only)
```

#### **8. Settings & Admin** ⚙️
```
Organization:
  - Name, logo, timezone
  - Data retention policies (30/90/365 days)
  - Alert routing rules

Users:
  - List (email, role, status)
  - Invite user (send email with signup link)
  - Edit roles (Admin/Analyst/Viewer)
  - Deactivate user

Roles (RBAC):
  - Admin: full access
  - Analyst: view alerts, manage cases, run response actions
  - Viewer: read-only access

API Keys:
  - Create (with scope: read/write, expiry)
  - Revoke
  - View usage (last used, request count)

Integrations:
  - SSO (SAML, OAuth2)
    * Configure IdP (Okta, Azure AD, Google)
  - Notifications
    * Slack (webhook URL)
    * Email (SMTP settings)
    * PagerDuty (API key)
    * Webhook (custom endpoint)
  - SIEM
    * Splunk (HEC token)
    * Elastic (endpoint)
    * Sentinel (workspace ID)
  - Threat Intel
    * VirusTotal API key
    * AbuseIPDB API key
    * Custom feeds (upload IOC CSV)

Audit Log:
  - All user actions (login, policy change, command execution)
  - Filterable (user, action, time range)
  - Exportable (CSV)
  - Immutable (append-only)

Billing (if SaaS):
  - Current plan (tier, limits)
  - Usage (agents, alerts, storage)
  - Invoices (downloadable)
  - Upgrade/downgrade
```

---

## 🖥️ System Tray Icon (Endpoint GUI)

### **Purpose:**
Provide **minimal, non-intrusive** status visibility for end users on endpoints. Most users should never need to interact with it, but it provides peace of mind and basic controls.

### **Key Principle:**
**"Set and forget"** - Agent runs silently in background, tray icon shows green checkmark. Only alerts users if action needed.

### **Technology Options:**

#### **Option 1: Python-Based (Lightweight)**
```python
Library: pystray (cross-platform) or rumps (macOS-only, nicer)
Pros:
  - Same language as agent
  - No additional dependencies beyond agent
  - Small footprint
Cons:
  - Limited UI capabilities (menu only, no rich widgets)
  - macOS Gatekeeper/notarization required
```

#### **Option 2: Electron (Rich UI)**
```
Pros:
  - Full HTML/CSS/JS UI (can embed mini dashboard)
  - Cross-platform with consistent UX
  - Easy to build
Cons:
  - Large bundle size (~100 MB)
  - High memory footprint (~50-100 MB)
  - Overkill for simple status icon
```

**Recommendation:** Use **pystray** (or **rumps** for macOS) for minimal footprint. Tray icon should be simple.

### **Features:**

#### **Status Indicator:**
```
Icons:
  ✅ Green checkmark: Agent healthy, no alerts
  ⚠️  Yellow warning: Minor issues (update available, drift detected)
  🔴 Red alert: Critical alert detected or agent error
  ⏸️  Gray/paused: Agent disabled or offline
```

#### **Menu Items:**
```
┌──────────────────────────────┐
│ Solen Security Agent          │
├──────────────────────────────┤
│ ✅ Status: Healthy           │
│ ⏰ Last Scan: 2 min ago      │
│ 📊 Model: v1.2.0             │
│                              │
│ 🔍 View Recent Alerts        │ → Opens web console in browser
│ 🔄 Run Scan Now              │ → Triggers immediate inference
│ 📈 View Metrics              │ → Opens localhost:9464/metrics
│ ⚙️  Open Settings            │ → Opens ~/.solen/config.json
│                              │
│ ℹ️  About                    │ → Version info, support link
│ 🚪 Quit (Admin Only)         │ → Requires password/elevation
└──────────────────────────────┘
```

#### **Notifications:**
```
When to Notify:
  - Critical alert detected (bubble notification)
  - Agent update completed
  - Model updated
  - Agent error (needs attention)

Notification Content:
  "Solen Security Alert: Suspicious process detected on this device. Click to view details."
  [View in Console] [Dismiss]
```

#### **User Actions:**
```
Non-Admin Users:
  - View status (read-only)
  - View recent alerts (opens web console)
  - See last scan time

Admin Users (elevated):
  - Run scan now
  - Pause agent (temporarily)
  - View/edit config
  - Restart agent
  - Quit agent
```

### **Implementation Example (Python + pystray):**

```python
# apps/agent/solen_agent/gui/tray.py

import pystray
from PIL import Image, ImageDraw
import webbrowser
import subprocess
from ..cli import run_once

def create_image(status='ok'):
    # Create icon image (ok=green, warning=yellow, error=red)
    img = Image.new('RGB', (64, 64), color='white')
    dc = ImageDraw.Draw(img)
    color = {'ok': 'green', 'warning': 'yellow', 'error': 'red'}.get(status, 'gray')
    dc.ellipse([8, 8, 56, 56], fill=color)
    return img

def on_view_alerts(icon, item):
    webbrowser.open('https://app.solen.security/alerts')

def on_run_scan(icon, item):
    subprocess.run(['solen', '--once'])
    icon.notify('Scan completed', 'Solen Security Agent')

def on_quit(icon, item):
    icon.stop()

def main():
    icon = pystray.Icon(
        'solen',
        create_image('ok'),
        'Solen Security Agent',
        menu=pystray.Menu(
            pystray.MenuItem('Status: Healthy', lambda: None, enabled=False),
            pystray.MenuItem('View Alerts', on_view_alerts),
            pystray.MenuItem('Run Scan Now', on_run_scan),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem('Quit', on_quit),
        )
    )
    icon.run()

if __name__ == '__main__':
    main()
```

**Run tray icon:**
```bash
python -m apps.agent.solen_agent.gui.tray
```

**Service integration:**
- Launch tray icon on user login (separate from agent service)
- Agent runs as system service (background)
- Tray icon runs as user process (foreground)
- They communicate via logs or IPC (Unix socket, named pipe)

---

## 🏗️ Recommended Architecture (Full SaaS)

```
┌─────────────────────────────────────────────────────────────────┐
│                        End Users                                │
│  (Security Analysts, SOC Teams, Admins)                         │
└───────────────┬─────────────────────────────────────────────────┘
                │
                ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Web Console (Frontend)                        │
│  Next.js + React + TypeScript + Tailwind                        │
│  - Dashboard, Alerts, Agents, Cases, Search, Reports            │
│  - WebSocket client for real-time updates                       │
│  - Deployed to CDN (CloudFront/Vercel)                          │
└───────────────┬─────────────────────────────────────────────────┘
                │ HTTPS + JWT
                ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Backend API (FastAPI)                         │
│  - Agent enrollment & heartbeat                                 │
│  - Alert ingestion & enrichment                                 │
│  - Policy distribution                                          │
│  - Remote command execution                                     │
│  - User/org management, RBAC                                    │
│  - Search, reporting, notifications                             │
│  - WebSocket server for real-time push                          │
│  - Deployed to Kubernetes (EKS/GKE/AKS)                         │
└───┬──────────┬──────────┬──────────┬──────────────────────────┬─┘
    │          │          │          │                          │
    ▼          ▼          ▼          ▼                          ▼
┌───────┐ ┌────────┐ ┌────────┐ ┌────────┐              ┌──────────┐
│Postgres│ │Redis   │ │Timescale│ │S3/GCS  │              │Prometheus│
│Users   │ │Sessions│ │Alerts  │ │Models  │              │Metrics   │
│Policies│ │Cache   │ │Events  │ │Evidence│              │Grafana   │
│Agents  │ │Pub/Sub │ │Metrics │ │Exports │              │Logs      │
└────────┘ └────────┘ └────────┘ └────────┘              └──────────┘
                │
                │ HTTPS + API Key
                ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Endpoint Agents                               │
│  Python agent running on endpoints (macOS/Windows/Linux)        │
│  - Enroll on first run (SOLEN_ORG_TOKEN)                         │
│  - Heartbeat every 60s (POST /v1/agents/{id}/heartbeat)         │
│  - Poll for policy updates (GET /v1/agents/{id}/policy)         │
│  - Submit alerts (POST /v1/alerts)                              │
│  - Poll for commands (GET /v1/agents/{id}/commands/pending)     │
│  - Submit telemetry (POST /v1/telemetry)                        │
│  - Download model updates (GET /v1/models/{version})            │
│  - Optional: System tray icon (user-facing GUI)                 │
└─────────────────────────────────────────────────────────────────┘
```

### **Agent ↔ Backend API Flows:**

#### **1. Enrollment (First Run):**
```
Agent                          Backend
  │                              │
  │ POST /v1/agents/enroll       │
  │ {org_token, hostname, os}    │
  ├─────────────────────────────>│
  │                              │ Validate org_token
  │                              │ Create agent record
  │                              │ Generate agent_id, api_key
  │                              │
  │ {agent_id, api_key, policy} │
  │<─────────────────────────────┤
  │                              │
  │ Save ~/.solen/agent_id.json   │
  │ Save API key to config       │
```

#### **2. Heartbeat (Every 60s):**
```
Agent                          Backend
  │                              │
  │ POST /v1/agents/{id}/heartbeat │
  │ {uptime, version, metrics}   │
  ├─────────────────────────────>│
  │                              │ Update last_seen timestamp
  │                              │ Update status (online)
  │                              │
  │ {status: 'ok'}               │
  │<─────────────────────────────┤
```

#### **3. Alert Submission:**
```
Agent                          Backend
  │                              │
  │ POST /v1/alerts              │
  │ {agent_id, ts, risk_score,   │
  │  detection_type, process,    │
  │  features, explain}          │
  ├─────────────────────────────>│
  │                              │ Validate schema
  │                              │ Enrich (GeoIP, threat intel)
  │                              │ Deduplicate
  │                              │ Store in TimescaleDB
  │                              │ Push to WebSocket clients
  │                              │ Trigger notifications
  │                              │
  │ {alert_id, status: 'stored'} │
  │<─────────────────────────────┤
```

#### **4. Policy Distribution:**
```
Agent                          Backend
  │                              │
  │ GET /v1/agents/{id}/policy   │
  ├─────────────────────────────>│
  │                              │ Lookup agent's assigned policy
  │                              │
  │ {policy_version, thresholds, │
  │  exclusions, model_channel}  │
  │<─────────────────────────────┤
  │                              │
  │ Apply policy locally         │
  │ Cache policy version         │
  │ Only re-fetch if version ≠   │
```

#### **5. Remote Command Execution:**
```
Agent                          Backend
  │                              │
  │ GET /v1/agents/{id}/commands/│
  │                     pending  │
  ├─────────────────────────────>│
  │                              │ Check command queue
  │                              │
  │ {commands: [{id, type, args}]}│
  │<─────────────────────────────┤
  │                              │
  │ Execute command locally      │
  │ (kill-process, quarantine)   │
  │                              │
  │ POST /v1/agents/{id}/commands│
  │             /{cmd_id}/result │
  │ {status, output, error}      │
  ├─────────────────────────────>│
  │                              │ Update command status
  │                              │ Notify requester (WebSocket)
```

---

## 🚀 Recommended Implementation Order

### **Phase 1: Backend API MVP (4-6 weeks)**
1. FastAPI scaffold + PostgreSQL schema
2. Agent enrollment & heartbeat endpoints
3. Alert ingestion & storage (TimescaleDB)
4. Policy CRUD & distribution
5. User/org management + JWT auth
6. Basic search (filter alerts)

### **Phase 2: Web Console MVP (6-8 weeks)**
1. Next.js scaffold + auth flow
2. Dashboard (summary cards + charts)
3. Alerts list + detail view
4. Agents list + detail view
5. Policy editor (form-based)
6. Settings (users, integrations)

### **Phase 3: Agent Enhancements (4-6 weeks)**
1. Enrollment flow (SOLEN_ORG_TOKEN)
2. Heartbeat to backend
3. Alert submission to backend (replace local logs)
4. Policy polling
5. Command polling + execution
6. Update agent CLI to use backend

### **Phase 4: System Tray Icon (1-2 weeks)**
1. pystray implementation
2. Status indicator (green/yellow/red)
3. Menu actions (view alerts, run scan)
4. Notifications (critical alerts)
5. Installer integration (launch on login)

### **Phase 5: Advanced Features (8-12 weeks)**
1. Real-time updates (WebSocket)
2. Case management
3. Threat hunting (advanced search)
4. Reports & analytics
5. Notifications (Slack, email, PagerDuty)
6. Response actions (kill, quarantine)
7. Threat intel integration

---

## 📝 Summary: GUI Architecture

### **Two GUIs:**

1. **Web Console (Primary)** 🌐
   - For: Security analysts, admins
   - Tech: Next.js + FastAPI
   - Features: Dashboard, alerts, agents, cases, search, reports
   - Access: Cloud-hosted, browser-based
   - Priority: **HIGH** (core product)

2. **System Tray Icon (Optional)** 💻
   - For: End users on endpoints
   - Tech: pystray (Python)
   - Features: Status indicator, basic menu, notifications
   - Access: Local to endpoint
   - Priority: **MEDIUM** (nice-to-have)

### **Current State:**
✅ Solid agent foundation (detection, telemetry, metrics, drift)  
❌ No backend API (one-way telemetry only)  
❌ No GUI at all (CLI-only)  
❌ No multi-tenancy or user management

### **Next Steps:**
1. Build backend API (FastAPI + PostgreSQL + TimescaleDB)
2. Build web console (Next.js + React)
3. Update agent to communicate with backend
4. Add system tray icon (optional)
5. Deploy to cloud (Kubernetes + CDN)

**Estimated Timeline to Production:**
- Backend MVP: 6 weeks
- Frontend MVP: 8 weeks
- Agent integration: 4 weeks
- Total: **18-20 weeks** (4-5 months) with parallel workstreams

---

## 🎯 Key Takeaways

Your current agent implementation is **excellent** - clean, well-structured, and production-ready for the local inference piece. To become a full SaaS platform, you need:

1. **Backend API** for fleet management and data aggregation
2. **Web Console** for security teams to do their jobs
3. **Agent ↔ Backend integration** (enrollment, heartbeat, alerts, commands)
4. **(Optional) System Tray Icon** for end-user visibility

The GUI is **essential** for a SaaS product - security teams won't adopt a CLI-only tool at scale. Focus on the web console first (it's the product), then add the system tray icon for better UX.

