# Stage 2 independent acceptance

From `stage-2/`, run the suite with the challenge's pytest, httpx, and Playwright
environment and Chromium installed:

```sh
PYTHON=../../../starfield-buildathon-2026/.venv/bin/python
export PLAYWRIGHT_BROWSERS_PATH=../../../../playwright
"$PYTHON" -B -m pytest -p no:cacheprovider -v tests
```

The local runner uses a disposable data directory. Its restart tests send a
hard kill after HTTP has acknowledged writes, then check recovered state and
responses after starting a new process on the same data. The restart tests
cover data on both sides of the design's checkpoint interval and replacement
by reset/import. They do not inject a kill at a specific filesystem operation.

For container acceptance, build the revision under review and select its image.
The restart checks then use `docker kill --signal KILL` and `docker start` on
the same container with a 2-vCPU/3-GiB limit:

```sh
docker build -t exposure-stage2-acceptance .
STAGE2_TEST_IMAGE=exposure-stage2-acceptance "$PYTHON" -B -m pytest -p no:cacheprovider -v tests
```

To run only the HTTP contract tests against an already-running container or
service, use a **disposable** instance (the tests reset and import its state):

```sh
BASE_URL=http://127.0.0.1:8080 "$PYTHON" -B -m pytest -p no:cacheprovider -v tests/test_conformance.py
```

The suite checks the public contract and plan legality, not a particular
ranking or quarter loss. It never imports application modules.

The migration check creates its own real Stage 1 export using the sibling
`stage-1/` service, or using `STAGE1_TEST_IMAGE` if set. `STAGE1_BASE_URL` can
instead point to a disposable Stage 1 instance. Browser checks load the real
dashboard and compare filtered rows and summary fields against the API.

Run the separate load case against a disposable service with
`"$PYTHON" -B -m pytest -p no:cacheprovider -sv tests/load_check.py` (optionally with
`BASE_URL` or `STAGE2_TEST_IMAGE` as above). This drives the 300-deployment, 3,000-release,
600-advisory limits simultaneously and checks a plan for 180,000 open exposures.

Run the full-quarter state-transfer case separately with
`"$PYTHON" -B -m pytest -p no:cacheprovider -sv tests/transfer_check.py`. It drives
54,000 acknowledged HTTP scans, imports the opaque export into reset state, and
verifies current state and idempotent replies from across the quarter. It reports
full response/upload times and checks the 1 s export and 10 s import limits.
Include `tests/load_check.py` and `tests/transfer_check.py` explicitly when running
the full acceptance suite; the default `tests` discovery excludes both scale checks.
