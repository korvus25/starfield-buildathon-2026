# Run the stage 2 counter

With Docker running, execute this command from `stage-2/`.

```sh
docker build -t toy-stage-2 . && docker run --rm --publish 8080:8080 toy-stage-2
```

Open `http://localhost:8080` to use the counter. Use `GET /health` to check readiness and Ctrl+C to stop the container.
