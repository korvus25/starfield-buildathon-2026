# Run the stage 2 exposure service

With Docker running, execute this command from `stage-2/`.

```sh
docker build -t exposure-stage-2 . && docker run --rm --publish 8080:8080 -e PORT=8080 -v exposure-stage-2-data:/data exposure-stage-2
```

The service listens on `http://localhost:8080`. `GET /health` reports readiness. The named volume keeps `/data` across runs. Stop the container with Ctrl+C.
