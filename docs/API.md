# API quick reference

Base URL: `http://localhost:8000`

Interactive OpenAPI/Swagger page: `/docs`

## Authentication

`POST /api/auth/register`

```json
{
  "name": "Example User",
  "email": "user@example.com",
  "password": "A-long-password-123"
}
```

`POST /api/auth/login`

```json
{
  "email": "user@example.com",
  "password": "A-long-password-123"
}
```

Use the returned `access_token` as `Authorization: Bearer <token>` for protected endpoints.

## Start a scan

`POST /api/scans`

```json
{
  "url": "https://example.com"
}
```

The response is returned with HTTP 202 and includes the scan `id` and initial status. Poll `GET /api/scans/{scan_id}` to read its status and final report.

## Report fields

- `score.phishing_score`: 0–100, higher indicates more warning signals.
- `score.security_score`: 0–100, higher indicates stronger visible configuration. Can be null/unavailable.
- `findings`: individual findings with severity, confidence, evidence and recommendation.
- `provider_checks`: status of the optional reputation-provider check.

## PDF export and deletion

- `GET /api/scans/{scan_id}/export` returns a PDF for a completed report.
- `DELETE /api/scans/{scan_id}` deletes a report owned by the signed-in user.
