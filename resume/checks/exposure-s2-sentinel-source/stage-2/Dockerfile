FROM python:3.12-slim

WORKDIR /app
COPY app /app/app

ENV PORT=8080
ENV DATA_DIR=/data
RUN mkdir -p /data

EXPOSE 8080
CMD ["python", "-m", "app.main"]
