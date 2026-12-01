# SRA Workbench

A local, single-user Security Risk Assessment workbench. Start with a Confluence project page, assess a set of NIST SP 800-53 controls with an approved Amazon Bedrock model, and create a draft SRA under an approved Confluence parent. The browser shows projects, workflow status and reports.

[中文运行与接入说明](docs/zh-CN.md)

## Install from GitHub

Download **Source code (zip)** from the latest [release](https://github.com/lxsupinfo/sra-workbench/releases). Keep the source and the Docker image transfer within your organisation's approved software supply chain.

The source release can be built for `linux/amd64` or `linux/arm64`. The first build needs access to the approved Python base image and Debian packages or their approved mirrors. Build on a machine permitted to resolve those dependencies, then import the image on an offline or managed workstation.

```sh
# Use linux/amd64 for Intel/AMD, or replace it with linux/arm64 for Apple Silicon.
docker build --platform linux/amd64 -f Dockerfile.base -t sra-workbench-approved-base:latest .
docker build --platform linux/amd64 --pull=false --network=none -t sra-workbench-corporate:1.0 .
docker save -o sra-workbench-docker.tar sra-workbench-corporate:1.0
```

On the target computer, use the same source directory and the approved image archive.

```sh
docker load -i sra-workbench-docker.tar
docker compose up -d --pull never --wait
docker compose exec workbench python -m sra access-code
```

Open [http://127.0.0.1:28765](http://127.0.0.1:28765) and enter the local access code. Docker Desktop on Windows needs Linux containers. The network guard needs `NET_ADMIN` at startup to install its outbound policy in the container network namespace, then drops its capabilities. The workbench runs without capabilities and listens through a loopback-only published port.

## Configure private connectors

Copy `.env.example` to `.env`. Follow the [connector guide](docs/zh-CN.md) to configure company-approved private Rovo MCP and Bedrock Converse bridges. Defaults allow no connector traffic. The application accepts only the configured private Docker endpoints and verifies TLS when configured. It does not bypass corporate DLP or use a public fallback. Your organisation must approve the bridge and control where it sends data downstream.

With both connectors configured, the workbench reads the project page and up to four direct child pages. A change assessment also reads the nominated architecture baseline. It sends limited source excerpts to Bedrock and records evidence gaps explicitly. Without a write-back parent it saves the draft locally. With a configured, verified destination it creates one private Confluence page per assessment. The generated draft records candidate findings and evidence requests. Formal risk acceptance and sign-off belong to your organisation's approval process.

The bundled NIST 5.2.0 catalog and assessment procedures are public reference material. The default policy selects a 16-control pilot subset. Use `SRA_CONTROL_IDS` to select the approved organisational scope.

## Run checks

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
docker compose config --quiet
```

The synthetic suite covers evidence grounding, blocked credential patterns, a blocked public endpoint and idempotent write-back after an uncertain response. Your real Confluence and Bedrock bridges require their own acceptance check.

## License

Application code is licensed under [Apache-2.0](LICENSE). The bundled NIST OSCAL data retains its [upstream dedication](data/NIST-OSCAL-LICENSE.md) and [source provenance](data/source.json).
