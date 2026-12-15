# Run the stage 4 counter

With Docker running, execute this command from `stage-4/`.

```sh
docker build -t toy-stage-4 . && docker run --rm --publish 8080:8080 toy-stage-4
```

Open `http://localhost:8080` to use the counter. Use `GET /health` to check readiness and Ctrl+C to stop the container.
