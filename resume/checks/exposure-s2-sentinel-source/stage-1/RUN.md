# Run the stage 1 exposure service

With Docker running, execute this command from `stage-1/`.

```sh
docker build -t exposure-stage-1 . && docker run --rm --publish 8080:8080 -e PORT=8080 -v exposure-stage-1-data:/data exposure-stage-1
```

The service listens on `http://localhost:8080`. `GET /health` reports readiness. The named volume keeps `/data` across runs. Stop the container with Ctrl+C.
