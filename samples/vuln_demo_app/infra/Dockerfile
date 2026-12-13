# Intentionally insecure Dockerfile for CodeAlpha Task 3 IaC audit demonstration
FROM python:3.11-slim

ENV FLASK_DEBUG=1
ENV SECRET_KEY="HexGuardContainerSigningKey99"

WORKDIR /app
COPY . /app

# Running container workloads as privileged root user
USER root
EXPOSE 22 8080

CMD ["python", "backend/auth_api.py"]
