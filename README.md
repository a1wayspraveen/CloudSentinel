# 🛡️ CloudSentinel — Multi-Cloud Attack-Path Analyzer

CloudSentinel is a full-stack security platform that maps cloud infrastructure (AWS, Azure, GCP) as a graph to discover multi-hop attack paths. 

Unlike traditional scanners that output flat lists of isolated misconfigurations, CloudSentinel connects the dots. It finds exactly how an attacker could pivot from the public internet, through an over-privileged identity, to a sensitive database.

![CloudSentinel Dashboard](dashboard.png)

## ✨ Key Features

- **Multi-Cloud Ingestion**: Read-only adapters for AWS (Boto3), Azure (Azure SDK), and GCP (Google Cloud SDK).
- **Attack-Path Engine**: Uses `NetworkX` to find the shortest path from `Internet` to `Storage/Database`.
- **100-Point Risk Scoring**: Explainable scoring based on Exposure, Privilege Escalation, Data Sensitivity, and Multi-hop paths.
- **MITRE ATT&CK & Compliance**: Maps every finding to MITRE techniques (e.g., T1190, T1078) and CIS/NIST/SOC 2 controls.
- **AI Security Assistant**: Integrated local LLM (Llama 3 via Ollama) that explains the graph in plain English.
- **Auto-Remediation**: Generates provider-specific `aws-cli`, `az`, and `gcloud` commands to break the chain.
- **CI/CD Gate**: GitHub Action that blocks PRs if a CRITICAL (Score 75+) attack path is introduced.
- **Full-Stack Architecture**: FastAPI backend + React (Cytoscape.js) frontend + Docker Compose.

## 🚀 Quick Start (Docker)

You can run the entire platform (Frontend, Backend, and AI) with a single command.

**Prerequisites:** Docker Desktop and [Ollama](https://ollama.com/) (for the AI assistant).

```bash
# 1. Start the local AI model (in a separate terminal)
ollama run llama3

# 2. Build and run the full stack
docker compose up --build