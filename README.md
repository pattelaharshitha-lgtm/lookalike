# LOOKALIKE — Smart Domain & URL Threat Detection Platform

LOOKALIKE is a local cybersecurity project that analyses submitted URLs, generates lookalike-domain candidates, retrieves DNS/certificate information, stores scan history and reports, and can monitor browser navigation through a Chrome/Edge extension.

## Features

- **URL analysis:** heuristic risk score, Low/Medium/High classification, indicators and reasons.
- **Lookalike domain search:** generates common typo and visual-substitution variants for a target domain.
- **DNS intelligence:** A, AAAA, MX, NS and TXT lookup for candidate domains.
- **Certificate transparency:** retrieves certificate records from crt.sh.
- **Reporting:** users can submit suspicious URLs and a reason.
- **History and alerts:** MySQL-backed URL scans and alerts.
- **Browser extension:** scans completed HTTP/HTTPS navigations, records activity locally and displays a warning for elevated-risk results.
- **Dashboard:** reads scan history from the backend database.

## Technology

Python, FastAPI, Pydantic, PyMySQL, MySQL, dnspython, python-dotenv, HTML, CSS, JavaScript and Chrome Manifest V3.

## Architecture

```mermaid
flowchart LR
  UI[Frontend :5500] --> API[FastAPI :8000]
  EXT[Browser extension] --> API
  API --> A[analysis.py: risk scoring]
  API --> DB[(MySQL)]
  API --> DNS[DNS resolvers]
  API --> CT[crt.sh]
```

## Risk scoring

| Indicator | Points |
|---|---|
| Resembles a registered domain (typo, visual substitution, homograph) | 35 |
| Contains a registered brand name (`paypal-login.com`) | 30 |
| IP address host, including integer/hex forms | 25 |
| User information (`@`) in URL | 25 |
| URL longer than 150 characters | 15 |
| Punycode or non-ASCII host | 15 |
| Suspicious word in path or query | 10 |
| Plain HTTP | 5 |

Score is capped at 100. Low is below 25, Medium 25-49, High 50 or more.

**Known false positives:** real words close to a brand (`apply.com` vs `apple.com`), and unrelated sites that include a brand name (`paypal.github.io`).

**Known false negatives:** brands you have not registered, names shorter than 5 letters with one-letter typos, brand joined without a separator (`paypallogin.com`), URL shorteners, redirects, and homographs outside the built-in character table. A registered domain is treated as trusted, so only register official domains.

## Project structure

```text
typosquatting/
├── backend/
│   ├── main.py
│   ├── analysis.py
│   ├── intel.py
│   ├── db.py
│   ├── requirements.txt
│   ├── .env.example
│   └── tests/
├── database/
│   └── schema.sql
├── frontend/
│   ├── index.html
│   ├── url-scan.html
│   ├── domain.html
│   ├── report.html
│   ├── script.js
│   └── style.css
├── extension/
└── README.md
```

## Setup (Windows)

### 1. Create the database

Start MySQL and execute `database/schema.sql` in MySQL Workbench. This creates the `lookalike` database and its tables.

### 2. Configure the backend

Open PowerShell in the project folder:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `backend\.env` and enter your local MySQL credentials. Keep this file private and do not commit it.

Example:

```env
DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=root
DB_PASSWORD=YOUR_LOCAL_MYSQL_PASSWORD
DB_NAME=lookalike
```

Run the migration:

```powershell
python db.py
```

Start the API:

```powershell
python -m uvicorn main:app --reload
```

Open `http://127.0.0.1:8000/docs` to explore the API. `GET /health` reports API/database availability.

### 3. Start the frontend

Open a second PowerShell terminal:

```powershell
cd path\to\typosquatting\frontend
python -m http.server 5500
```

Open `http://127.0.0.1:5500`.

Do not open the HTML files directly with `file://`; use the local HTTP server so browser CORS rules work as expected.

### 4. Install the browser extension

1. Keep the FastAPI backend running.
2. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
3. Enable **Developer mode**.
4. Choose **Load unpacked**.
5. Select the project's `extension` folder.
6. Pin LOOKALIKE from the browser's Extensions menu.
7. Open an ordinary HTTP/HTTPS website to test navigation scanning.

The extension calls `http://127.0.0.1:8000`. It therefore requires the local backend to be running on the same computer.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/scan-url` | Analyse and store a URL scan |
| POST | `/search-domain` | Generate and store lookalike candidates |
| GET | `/dns/{domain}` | Retrieve DNS records; save records for known candidates |
| GET | `/certificates/{domain}` | Retrieve certificate transparency records |
| POST | `/reports` | Submit a suspicious URL report |
| GET | `/scans` | Retrieve scan history |
| DELETE | `/scans` | Clear scan history; optional `source` filter |
| GET | `/alerts` | Retrieve alerts; optional `unread=true` |
| PATCH | `/alerts/{alert_id}/read` | Mark an alert as read |
| GET | `/health` | Check database connectivity |
| GET | `/about` | Project information |

### Request and response examples

```json
POST /scan-url       {"url": "https://paypal-login.com", "source": "web"}
POST /search-domain  {"domain": "paypal.com", "organization_name": "PayPal"}
POST /reports        {"url": "https://examp1e.com", "impersonated_domain": "example.com", "reason": "Fake sign-in page"}
```

`/scan-url` returns `submitted_url`, `saved` and `analysis` (`hostname`, `risk_score`, `risk_level`, `indicators`, `reasons`). `/certificates/{domain}` returns up to 50 newest records, each with `status` (`current`, `expired`, `not_yet_valid`, `unknown`). This status reflects dates only, not revocation or what the server currently presents.

Errors are returned as `{"detail": "..."}`: 400 invalid input or host header, 404 unknown alert, 422 invalid body, 502 crt.sh unavailable, 503 database unavailable.

The API accepts only the host names `127.0.0.1` and `localhost`.

## Quick verification

1. Open `/docs`.
2. Run `POST /scan-url` with `{"url":"https://example.com","source":"web"}`.
3. Check the response field `saved`; it should be `true` when MySQL is connected.
4. Run `GET /scans` and confirm the scan appears.
5. Run `POST /search-domain` with `{"domain":"google.com"}`.
6. Check the generated variations and confirm target/candidate rows in MySQL.
7. Submit a report through the frontend and verify it in the `reports` table.
8. Install the extension and check its popup/activity page after browsing.

## Tests

The integration tests use a separate database named `lookalike_test`; they must never run against the real `lookalike` database. Create the test database first:

```sql
CREATE DATABASE lookalike_test;
```

Then:

```powershell
cd backend
python -m pytest -q
```

Extension test (needs Node 18+, with the API running against the test database, because it stores scans):

```powershell
$env:DB_NAME="lookalike_test"; python -m uvicorn main:app
# second terminal, in backend:
node tests/test_extension.js
```

The tests clear their tables before each test. Configure `TEST_DB_NAME=lookalike_test` if using a different test database name ending in `_test`.

## Troubleshooting

- `503 Database is unavailable`: start the MySQL service and check `backend/.env`.
- `Activate.ps1` is blocked: run `Set-ExecutionPolicy -Scope Process RemoteSigned`.
- Extension shows `!`: the backend is not reachable. Start it and revisit the page.
- After updating the code, click **Reload** on the extension card.

## Important limitations and safe interpretation

- Risk scores are heuristic indicators, not a definitive malware verdict. A Low score does not prove a site is safe.
- Lookalike comparisons are performed against target domains already registered through Domain Search.
- Certificate issuance is not evidence that a domain is trustworthy or malicious.
- The extension removes query strings and fragments before sending a URL for scanning to avoid transmitting tokens or private parameters. Indicators present only in those parts are therefore not analysed.
- Browser activity is kept in local extension storage; the backend separately stores URL scan records.
- The extension does not scan localhost, and does not see in-page (single-page app) URL changes.
- The extension protects only the browser profile where it is installed.
- This project is intended for local demonstration. The API has no authentication and should not be exposed publicly without adding authentication, rate limits, HTTPS and production deployment controls.

## Accounts and one-click start

After the database setup, double-click `start.bat` and open `http://127.0.0.1:8000/app/`. Create an account, then use **Get extension** and log in from the extension popup.

- Each user sees only their own scans, alerts, reports and trusted domains. The server owner can still read the database.
- All data endpoints need `Authorization: Bearer <token>` from `POST /auth/login`. Also available: `/auth/register`, `/auth/me`, `/auth/logout`.
- Records created before accounts existed stay in the database but are not shown to anyone.
- This replaces the earlier statement that the API has no authentication.

## Putting it online (not yet done or tested)

Use a host that provides HTTPS and MySQL. Set the `DB_*` variables and `ALLOWED_HOSTS=your-domain`, run `python db.py`, then `uvicorn main:app --host 0.0.0.0 --port 8000`. Rate limits are kept in memory per process, and behind a proxy the login limit may be shared by all visitors until proxy headers are configured. There is no password reset or account deletion, so add those and a privacy policy before inviting the public.
