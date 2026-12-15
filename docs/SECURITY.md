# Security design and operating notes

## URL and SSRF protections

- Only `http` and `https` schemes are accepted.
- Only ports 80 and 443 are accepted (scheme/port combinations must match).
- URL username/password fields are rejected.
- URL length and hostname label lengths are bounded.
- DNS A and AAAA answers are checked; the scanner fails closed when a returned address is non-public.
- Private, loopback, link-local, multicast, reserved and unspecified addresses are blocked.
- The HTTP connector resolves the hostname again at connection time, validates the returned addresses and hands the connector IP literals. The socket is therefore connected to the validated address, rather than relying on an independent later hostname lookup.
- Redirects are not followed automatically. Each `Location` is normalized, port-checked and resolved before the next request.
- Proxy environment variables are ignored (`trust_env=False`).
- Requests have finite timeouts and a small redirect limit. The scanner uses `HEAD` requests and does not download or execute page content.

These controls are defense in depth, not a substitute for network segmentation. In a production deployment, isolate the worker and add egress firewall rules at the host/cloud layer. Do not make internal services or metadata endpoints reachable from the worker network.

## Authentication and data

- Passwords use Argon2 hashing.
- API sessions use signed JWT access tokens.
- Scan and report endpoints enforce ownership. Admin endpoints require the admin role.
- Scan submissions are limited per account per hour.
- Stored URLs mask path and query values. The full URL is passed temporarily in the Celery job payload because the worker needs it to perform the requested check. Keep Redis private and use ephemeral Redis storage.
- VirusTotal lookup shares the URL with the external provider only when enabled. The interface/README disclose this option.
- Retention cleanup deletes old scan reports according to `RETENTION_DAYS` and prunes older audit events.

## Before public deployment

1. Set a strong random `SECRET_KEY`, unique database credentials and admin password.
2. Use HTTPS for the frontend and API; configure secure HttpOnly cookies if changing the token storage approach.
3. Put PostgreSQL and Redis on private networks; do not publish their ports.
4. Apply outbound worker firewall restrictions and block cloud metadata endpoints.
5. Add production-grade distributed rate limiting, request-size limits, observability and alerting.
6. Review dependency versions and run vulnerability scans before release.
7. Perform an independent SSRF, authentication, privacy and API authorization review.
