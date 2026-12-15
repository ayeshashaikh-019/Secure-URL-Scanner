# Secure URL Scanner

A web-based phishing-risk and website-security assessment tool. The project is built to match the accompanying academic proposal and includes a React/Tailwind interface, a FastAPI backend, PostgreSQL storage, Redis/Celery background scanning, optional VirusTotal lookups, scan history, an administrator overview, and PDF report export.

> **Important:** This is a defensive, non-intrusive educational scanner. A low phishing-risk score does not prove a site is safe, and HTTPS does not prove that a site is legitimate. It is not a replacement for a professional penetration test or a continuously updated threat-intelligence platform.

## 1. Main features

- User registration and sign-in with Argon2 password hashing and JWT sessions.
- Background scan jobs using Celery and Redis, with queued/running/completed/failed states.
- URL normalization and strict input validation. Only HTTP/HTTPS and standard ports 80/443 are accepted.
- SSRF protections: private, loopback, link-local, reserved and otherwise non-public IP destinations are rejected; DNS answers are checked and pinned into the HTTP connector; every redirect is validated again; proxy environment variables are not trusted.
- URL/domain heuristics for IP-based hosts, long or unusual hostnames, subdomain depth, punycode, brand look-alikes, sensitive-action terms, long URLs and repeated encoding.
- Public DNS A/AAAA, MX and NS information where available.
- Limited redirect-chain analysis (up to the configured limit).
- HTTPS/TLS certificate checks, including hostname verification, issuer, validity dates and protocol information when available.
- Selected HTTP security-header checks and observed cookie attribute checks.
- Optional VirusTotal reputation adapter. When enabled, the submitted URL is shared with VirusTotal for a reputation lookup.
- Two independent explainable scores: phishing risk (higher is worse) and website security posture (higher is better).
- Evidence, confidence notes and recommendations for each finding.
- Per-user scan history, report deletion and PDF export.
- Admin overview with usage metrics and recent scan activity.
- Automatic scan-history retention cleanup using the configured retention period.
- Tests for URL safety, common SSRF destinations, heuristics and score separation.

## 2. Quick setup (recommended: Docker Desktop)

### Requirements

Install:

1. **Visual Studio Code**
2. **Docker Desktop** (with its Linux/WSL2 engine running on Windows)
3. **Git** (optional, useful for version control)

The Docker setup includes Python, Node.js, PostgreSQL, Redis, the API, the worker and the frontend. You do not need to install Python packages or Node packages separately for the normal Docker workflow.

### Start the project

1. Extract the ZIP file.
2. Open the extracted `secure-url-scanner` folder in VS Code (`File → Open Folder`).
3. In the VS Code terminal, copy `.env.example` to `.env`.

   **Windows PowerShell:**
   ```powershell
   Copy-Item .env.example .env
   ```

   **macOS/Linux:**
   ```bash
   cp .env.example .env
   ```

4. Open `.env` and change at least these values before using the application beyond a local demo:
   - `POSTGRES_PASSWORD`
   - `DATABASE_URL` (use the same database password)
   - `SECRET_KEY` (use a long random value)
   - `ADMIN_PASSWORD`

   Keep the database password in `DATABASE_URL` synchronized with `POSTGRES_PASSWORD`. Do not commit `.env` to Git.

5. Make sure Docker Desktop is running. In the project terminal, run:
   ```bash
   docker compose up --build
   ```

   The first build downloads the base images and installs the application dependencies. Keep this terminal open while you use the application.

6. Open these addresses:

   | Service | Address |
   |---|---|
   | Web application | http://localhost:5173 |
   | Backend API | http://localhost:8000 |
   | Interactive API documentation | http://localhost:8000/docs |
   | Health check | http://localhost:8000/api/health |

7. Register a normal user account on the web application. To access the admin overview, sign in using the administrator email and password configured by `ADMIN_EMAIL` and `ADMIN_PASSWORD` in `.env`.

### Useful Docker commands

```bash
# View running containers
docker compose ps

# Follow API logs
docker compose logs -f api

# Follow scan-worker logs
docker compose logs -f worker

# Stop the services, keep database contents
docker compose down

# Stop services AND permanently delete local database/Redis volumes
docker compose down -v
```

Do not use `docker compose down -v` unless you intentionally want to erase stored accounts and scan history.

## 3. Open and run in VS Code

The ZIP also includes the Word proposal in `docs/PROJECT_PROPOSAL.docx`, plus the architecture/workflow/ERD diagrams. It includes `.vscode/extensions.json`, `.vscode/tasks.json` and `.vscode/launch.json`.

- Install the recommended extensions when VS Code prompts you.
- Press `Ctrl+Shift+P`, choose **Tasks: Run Task**, then select **Secure Scanner: Start all services**.
- Use **Secure Scanner: Stop all services** to stop the app.
- Use **Secure Scanner: Backend tests** to run the automated tests (after the Python dependencies have been installed locally).

The Docker workflow is the recommended way to run the complete stack. The Python debugger profile is provided for local backend debugging; the database and Redis must still be available.

## 4. Optional local development without the application containers

You can run PostgreSQL and Redis in Docker and run the backend/frontend directly from VS Code. Start only the dependencies:

```bash
docker compose up -d db redis
```

### Backend (Python 3.12 recommended)

**Windows PowerShell:**
```powershell
py -3.12 -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
Copy-Item .env.example .env
# Edit DATABASE_URL to use localhost instead of db:
# postgresql+psycopg2://scanner:YOUR_PASSWORD@localhost:5432/secure_scanner
# Edit REDIS_URL to redis://localhost:6379/0
cd backend
uvicorn app.main:app --reload --port 8000
```

Run the worker in a second terminal from the `backend` directory:
```powershell
celery -A app.tasks.celery_app:celery_app worker --loglevel=INFO --pool=solo
```

Run the retention scheduler in a third terminal:
```powershell
celery -A app.tasks.celery_app:celery_app beat --loglevel=INFO
```

### Frontend (Node.js 20+)

In another terminal:
```bash
cd frontend
npm install
npm run dev
```

The browser frontend uses `http://localhost:8000` by default. Override `VITE_API_BASE_URL` only when your API is running at another address.

## 5. Optional VirusTotal integration

The default setting is disabled (`THREAT_INTEL_PROVIDER=none`). To enable the adapter:

1. Obtain an API key directly from VirusTotal and review its current usage, privacy and rate-limit terms.
2. In `.env`, set:
   ```env
   THREAT_INTEL_PROVIDER=virustotal
   VIRUSTOTAL_API_KEY=your_api_key_here
   ```
3. Restart the API and worker containers:
   ```bash
   docker compose up -d --build api worker
   ```

**Privacy notice:** The URL submitted for scanning is sent to VirusTotal when this option is enabled. Do not submit password-reset links, private URLs, invitation links or addresses containing personal/session tokens when external reputation lookup is enabled. The application masks URL paths and query values in its saved scan history, but the original URL is temporarily passed through the background job queue to perform the scan.

## 6. How the scoring works

### Phishing risk (0–100; higher is worse)

The scoring engine combines capped groups of warning signals:

| Signal group | Maximum contribution |
|---|---:|
| External threat-intelligence match | 40 |
| Domain/hostname deception | 25 |
| URL obfuscation patterns | 15 |
| Redirect behaviour | 10 |
| Other contextual indicators | 10 |

Labels: 0–24 Low risk, 25–49 Moderate risk, 50–74 High risk, 75–100 Critical risk.

### Website security posture (0–100; higher is better)

The configuration score considers HTTPS/TLS (40 points), selected security headers (30 points), observable cookie attributes (20 points), and HTTPS redirect behaviour (10 points). When no cookies are observed, the cookie portion is treated as not applicable/partially available rather than proof of secure cookie configuration. Missing security headers affect the configuration score; they are not treated as proof that the site is phishing.

The report also shows a confidence level and an unavailable state when data cannot be collected. Detection rules are heuristic and can produce false positives and false negatives.

## 7. API endpoints

All user endpoints except health, registration and login require a Bearer token returned by `/api/auth/login` or `/api/auth/register`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service health |
| POST | `/api/auth/register` | Create a user account |
| POST | `/api/auth/login` | Sign in and receive token |
| GET | `/api/auth/me` | Current user profile |
| POST | `/api/scans` | Queue a URL scan |
| GET | `/api/scans` | List the current user's latest reports |
| GET | `/api/scans/{scan_id}` | Read a scan report |
| GET | `/api/scans/{scan_id}/export` | Download PDF report |
| DELETE | `/api/scans/{scan_id}` | Delete an owned report |
| GET | `/api/admin/overview` | Administrator metrics |
| GET | `/api/admin/recent-scans` | Administrator recent scan list |

The full interactive schema is available at `http://localhost:8000/docs` when the stack is running.

## 8. Project structure

```text
secure-url-scanner/
├── .env.example
├── docker-compose.yml
├── README.md
├── .vscode/
│   ├── extensions.json
│   ├── launch.json
│   └── tasks.json
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── app/
│   │   ├── api/           # Authentication, scans, admin and dependencies
│   │   ├── core/          # Settings and password/JWT security
│   │   ├── db/            # PostgreSQL models and sessions
│   │   ├── scanner/       # URL, DNS, TLS, HTTP, reputation and scoring
│   │   ├── services/      # PDF report generation
│   │   └── tasks/         # Celery scan and retention jobs
│   └── tests/
├── frontend/
│   ├── Dockerfile
│   ├── package.json
│   └── src/               # React interface and API client
└── docs/
    ├── architecture.png
    ├── workflow.png
    ├── erd.png
    ├── PROJECT_PROPOSAL.docx
    ├── ARCHITECTURE.md
    ├── SECURITY.md
    └── API.md
```

## 9. Run the automated tests

With dependencies installed, from the project root:

```bash
python -m pytest backend/tests -q
```

Or from `backend/`:
```bash
python -m pytest tests -q
```

The test suite deliberately avoids scanning unknown public websites. Network scanning should be tested only against a site that you own or are authorized to assess.

## 10. Limitations and responsible use

- Scans are bounded and non-intrusive. The system does not exploit vulnerabilities, brute-force logins, execute scripts, download website files or crawl every page.
- Only standard HTTP/HTTPS ports 80 and 443 are allowed. Private, local and restricted IP destinations are denied.
- DNS, certificate and HTTP results may be unavailable due to network errors, site configuration or rate limiting.
- The built-in brand list and heuristic rules are illustrative; update and evaluate them carefully before any real deployment.
- Domain age and registration ownership are not asserted because no reliable RDAP/WHOIS provider is configured in this build.
- Docker Compose does not create a production egress firewall. The code validates and pins public destination IPs, but a real deployment should additionally apply host/cloud firewall rules so the worker can reach only approved public DNS and outbound HTTP/HTTPS destinations, and cannot access cloud metadata endpoints or internal networks.
- Use TLS, secure cookies, a production-grade secret manager, a restricted database, stronger rate limiting, monitoring and a proper security review before exposing the application to the public internet.

## 11. Academic project notes

This implementation provides a working prototype for the proposal's major functional modules. It is suitable for demonstrating frontend/backend integration, authentication, background jobs, DNS/TLS/HTTP analysis, explainable scoring, database storage, PDF reports and defensive SSRF controls. It should be evaluated with a labelled test dataset and documented false-positive/false-negative results before presenting its scores as measured detection accuracy.
