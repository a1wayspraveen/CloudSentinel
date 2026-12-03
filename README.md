# 🛡️ CloudSentinel — Multi-Cloud Attack-Path Analyzer

![Version](https://img.shields.io/badge/version-3.0.0-blue)
![Python](https://img.shields.io/badge/python-3.11+-green)
![Docker](https://img.shields.io/badge/docker-ready-blue)

CloudSentinel is a full-stack security platform that maps cloud infrastructure (AWS, Azure, GCP) as a graph to discover multi-hop attack paths. 

Unlike traditional scanners that output flat lists of isolated misconfigurations, CloudSentinel connects the dots. It finds exactly how an attacker could pivot from the public internet, through an over-privileged identity, to a sensitive database.

![CloudSentinel Dashboard](dashboard.png)

## ✨ Key Features

- **Multi-Cloud Ingestion**: Read-only adapters for AWS, Azure, and GCP.
- **Attack-Path Engine**: Uses `NetworkX` to find the shortest path from `Internet` to sensitive resources.
- **100-Point Risk Scoring**: Explainable scoring mapped to MITRE ATT&CK and CIS/NIST/SOC 2.
- **Regression Testing**: `cloudsentinel verify` proves that a remediation actually eliminated the attack path.
- **Blast Radius Analysis**: `cloudsentinel blast-radius` shows the impact of a compromised resource.
- **Drift Detection**: `cloudsentinel drift` catches new attack paths introduced by configuration changes.
- **AI Assistant (with Manager Mode)**: A local LLM that explains findings to both engineers and business managers.
- **Enterprise RBAC & Audit Logs**: Role-based access control (Admin/Analyst/Viewer) with full audit trails.
- **CI/CD Gate**: GitHub Action that blocks PRs if a CRITICAL (Score 75+) attack path is introduced.
- **Continuous Monitoring**: Celery Beat scans your environment on a schedule (default: hourly).
- **Async Background Scans**: Celery + Redis workers handle long scans without blocking the UI.
- **Webhook / SIEM Alerts**: Notifications fire to Slack, Discord, or any SIEM endpoint when new critical paths appear.
- **PostgreSQL Backend**: Production-grade storage for scan history, audit logs, and user accounts.
- **RBAC & Audit Logs**: Admin/Analyst/Viewer roles with a full audit trail of every action.

## 🚀 Quick Start (Docker)

You can run the entire platform (Frontend, Backend, and AI) with a single command.

**Prerequisites:** Docker Desktop and [Ollama](https://ollama.com/) (for the AI assistant).

```bash
# 1. Start the local AI model (in a separate terminal)
ollama run llama3

# 2. Build and run the full stack
docker compose up --build