# Build-time verification

Verification performed on the generated source tree:

- Backend Python compilation: passed.
- Backend automated tests: 23 passed. Tests cover scheme/port validation, unsafe IP rejection, URL masking, heuristic signals, separate score calculations, unavailable-check handling, and the scan-engine flow with network modules mocked.
- API smoke test: passed for health/config endpoints, user registration, sign-in, authenticated profile, scan queue submission, scan retrieval/history and administrator overview. The scan queue was mocked for this API smoke test; a live Celery/Redis worker was not started in this build environment.
- React JSX parsing: passed for the application and entry-point files.
- `package.json` and Docker Compose YAML structure: parsed successfully.
- PDF report generation: generated and validated a non-empty PDF in a local smoke test.

Docker image build and browser-level testing were not performed in this environment because Docker and npm registry access were unavailable. Run the recommended Docker setup on a machine with Docker Desktop and internet access to build the containers and fetch declared packages.
