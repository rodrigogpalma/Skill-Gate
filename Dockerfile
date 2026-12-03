FROM python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89
RUN apk add --no-cache git ca-certificates
WORKDIR /app
COPY skill_gate/ ./skill_gate/
USER 65534:65534
ENTRYPOINT ["/usr/bin/timeout", "60", "python", "-B", "-m", "skill_gate.worker"]
