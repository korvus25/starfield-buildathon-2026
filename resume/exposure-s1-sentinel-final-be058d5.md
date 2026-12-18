# Stage 1 independent Docker acceptance

- Service and test revision: `be058d503ae46de2f164c2baee1e7d69ff0eb310`
- Image: `exposure-stage1-sentinel-final-be058d5` (`sha256:8504f7e2bdbc116118e2233ce93e2b9743154386d709676202a834c264d828d1`)
- Built from a detached checkout. Containers were limited to 2 vCPU and 3 GiB; the restart tests used `docker kill --signal KILL` followed by `docker start`.

From `stage-1/` in the detached checkout under `band-work/checks`:

```sh
env -u BASE_URL STAGE1_TEST_IMAGE=exposure-stage1-sentinel-final-be058d5 \
  ../../../../starfield-buildathon-2026/.venv/bin/python -B -m pytest \
  -p no:cacheprovider -v -s --tb=short tests/test_conformance.py \
  tests/test_restart.py tests/load_check.py tests/transfer_check.py
```

**19 passed, 106 subtests passed in 82.04 s.** Both 50-client races, both hard-restart cases, exact handling of a 4,401-digit day, and same-build export/import and idempotent replay passed.

| Scale check | Measured | Limit |
|---|---:|---:|
| Summary at 180,000 exposures | 0.028 s | 1 s |
| Exposure page at 180,000 exposures | 0.136 s | 1 s |
| Plan at 180,000 exposures | 0.043 s | 1 s |
| Export after 54,000 scans (90,936,769 bytes) | 0.765 s | 1 s |
| Import after reset | 1.579 s | 10 s |

The full-quarter test also replayed acknowledged early-, middle-, and late-quarter scans using reordered JSON, rejected key reuse with a changed request, and verified the restored latest deployment scan.

The test containers were removed.

## Final-pin follow-up

The final pin is `6e88c299210ff9207749b034ed97dd5c2f5404b4`. It descends from the Docker-tested revision; the complete tree diff is one exception-handler line in `stage-1/app/http_api.py`. A focused in-process check against source loaded from the final commit confirmed that a 100,000-level body reached the JSON decoder’s recursion limit and returned `422 validation_failed`. The next valid release with the same idempotency key returned `201`, confirming the rejected body did not reserve the key. No Docker was used for this follow-up.

SENTINEL accepts the final pin on the combined evidence. ATLAS’s isolated harness is a separate release check.
