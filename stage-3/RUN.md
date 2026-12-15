# Run the stage 3 counter

With Docker running, execute this command from `stage-3/`.

```sh
docker build -t toy-stage-3 . && docker run --rm --publish 8080:8080 toy-stage-3
```

Open `http://localhost:8080` to use the counter. Use `GET /health` to check readiness and Ctrl+C to stop the container.
