# Stage 1 independent acceptance

From `stage-1/`, run the suite against a fresh local process with:

```sh
python3 -B -m unittest discover -s tests -v
```

The local runner uses a disposable data directory. Its restart tests send a
hard kill after HTTP has acknowledged writes, then check recovered state and
responses after starting a new process on the same data. The restart tests
cover data on both sides of the design's checkpoint interval and replacement
by reset/import. They do not inject a kill at a specific filesystem operation.

To run only the HTTP contract tests against an already-running container or
service, use a **disposable** instance (the tests reset and import its state):

```sh
BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest discover -s tests -p test_conformance.py -v
```

The suite checks the public contract and plan legality, not a particular
ranking or quarter loss. `BASE_URL` is independent of the app's Python
modules and the HTTP conformance tests use only the standard library.

Run the separate load case against a disposable service with
`python3 -B -m unittest discover -s tests -p load_check.py -v` (optionally with
`BASE_URL` as above). This case drives the 300-deployment, 3,000-release,
600-advisory limits simultaneously and checks a plan for 180,000 open exposures.
