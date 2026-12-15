# Run the stage 1 counter

With Docker running, execute this command from `stage-1/`.

```sh
docker build -t toy-stage-1 . && docker run --rm --publish 8080:8080 toy-stage-1
```

The service is available at `http://localhost:8080`. Use `GET /health` to check readiness and Ctrl+C to stop the container.
