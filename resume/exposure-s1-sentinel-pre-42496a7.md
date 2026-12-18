# Stage 1 independent Docker preflight

- Service revision: `42496a77a619b78b2133d3f3c0bcda7edd693aba`
- Independent suite revision: `802d7293b346216c4791e73cddc6f9be77cae053`
- Image: `exposure-stage1-sentinel-pre-42496a7`, built from a detached checkout of the service revision.
- Container limits: 2 vCPU and 3 GiB; restart checks use `docker kill --signal KILL` and `docker start`.

From `stage-1/` in the suite checkout:

```sh
env -u BASE_URL STAGE1_TEST_IMAGE=exposure-stage1-sentinel-pre-42496a7 \
  ../../../starfield-buildathon-2026/.venv/bin/python -B -m pytest \
  -p no:cacheprovider -v -s --tb=short \
  tests/test_conformance.py tests/test_restart.py tests/load_check.py
```

Result: **17 passed, 1 failed, 99 subtests passed in 9.56s**. Both Docker restart tests and both 50-client race tests passed. The 180,000-exposure case passed: summary 0.027 s, exposure page 0.129 s, plan 0.037 s.

Failure: `test_large_day_keeps_planning_and_day_arithmetic_exact`. Publish the two widget releases, scan the affected version, and publish the advisory. Set `day = 10**400; day += (-day) % 7`. A one-slot `POST /plans` at that day should return `201` with the one eligible upgrade. It returned `500 internal`; the independent planner-level reproduction on this implementation raises `OverflowError` in the age-to-float calculation.

The first attempt exposed a startup-only test-runner issue: Docker published the port before the container listened, and the connection reset was not retried. Suite revision `802d729` retries that transient readiness error within the existing deadline; it does not change any product assertions.

The suite passed its ordinary-size state-transfer cases. It did not exercise the separately reported large-export import cap. This was a preflight, not final isolated acceptance.
