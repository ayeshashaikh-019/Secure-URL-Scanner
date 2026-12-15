# System architecture

The project follows the proposal's modular architecture. The React/Tailwind frontend communicates with a FastAPI API. The API validates URL syntax, checks user authorization and account-level rate limits, creates a scan metadata record, and queues a Celery job through Redis. A separate worker performs bounded checks and writes findings and scores to PostgreSQL. The browser polls the report endpoint until the job completes.

![System architecture](architecture.png)

## Scan workflow

1. An authenticated user submits one URL.
2. The API normalizes it and rejects unsupported schemes, user-info, malformed hosts and non-standard ports.
3. A job is sent to Redis. The scan worker revalidates the destination and DNS answers before any target connection.
4. URL/domain heuristics and DNS lookups are collected.
5. TLS and HTTP checks run with timeouts. Redirects are followed manually; every destination is validated again.
6. Optional VirusTotal lookup runs only if explicitly configured.
7. The scoring engine calculates two independent scores and attaches evidence/recommendations.
8. Findings and score data are saved. The frontend displays the result and permits PDF export.

![Scan workflow](workflow.png)

## Data model

The database contains User, Scan, Finding, Score, ProviderCheck and AuditEvent entities. A user owns many scans; a scan has multiple findings and provider checks, and one combined Score record. Audit events record safe operational metadata and avoid passwords or full URLs.

![Database ERD](erd.png)

## Main modules

- `scanner/url_safety.py`: URL normalization, allowed scheme/port rules, public IP validation and URL masking.
- `scanner/heuristics.py`: interpretable hostname and URL pattern checks.
- `scanner/dns_checks.py`: A/AAAA plus MX/NS metadata.
- `scanner/tls_checks.py`: pinned-IP TLS connection and certificate parsing.
- `scanner/http_checks.py`: public-only resolver, bounded redirects, response headers and cookie attributes.
- `scanner/threat_intel.py`: optional provider adapter.
- `scanner/scoring.py`: separate phishing and website configuration scores.
- `tasks/scan_tasks.py`: asynchronous scan job.
- `tasks/maintenance_tasks.py`: retention cleanup.
