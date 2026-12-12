# t3-sandbox: isolated runtime for proof-of-concept code written by the agent.
# Runs with --network none, a read-only root, no capabilities and an unprivileged user
# (see t3agent/tools/sandbox.py). The target source is mounted read-only at /src.
FROM python:3.12-slim-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc g++ make libc6-dev libgmp-dev libssl-dev pkg-config cmake libuecc-dev \
 && rm -rf /var/lib/apt/lists/*

# libraries the corpus imports (a target's own copy on PYTHONPATH=/src takes precedence)
RUN pip install --no-cache-dir cryptography ecdsa rsa pyasn1 six jwcrypto deprecated typing_extensions setuptools wheel pycryptodome

# multi-language PoC runtimes for JS / Go cryptographic targets
RUN apt-get update \
 && apt-get install -y --no-install-recommends nodejs golang-go \
 && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 poc
USER poc
WORKDIR /tmp
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
