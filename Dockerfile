FROM python:3.12-alpine
RUN apk add --no-cache git ca-certificates
WORKDIR /app
COPY skill_gate/ ./skill_gate/
USER 65534:65534
ENTRYPOINT ["/usr/bin/timeout", "60", "python", "-B", "-m", "skill_gate.worker"]
