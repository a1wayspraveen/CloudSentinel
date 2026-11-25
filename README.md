\# 🛡️ CloudSentinel — Cloud Security \& Attack-Path Analyzer



CloudSentinel is a defensive security platform that analyzes cloud environments, discovers risky configurations, and explains how a small permission mistake could expose sensitive resources. 



Unlike traditional security scanners that output a flat list of isolated findings, CloudSentinel maps your cloud infrastructure as a \*\*directed graph\*\*. It finds the exact chain of permissions an attacker would use to pivot from the public internet to your most sensitive databases.



\## ✨ Features



\- \*\*Multi-Cloud Support\*\*: Native graph modeling for AWS, Azure, and GCP.

\- \*\*Attack-Path Analysis\*\*: Maps internet entry points (open security groups) to compute instances, identities, and storage buckets.

\- \*\*Risk Prioritization\*\*: Explainable scoring algorithm based on Exposure, Privilege, Data Sensitivity, and Blast Radius.

\- \*\*Provider-Aware Remediation\*\*: Generates exact `aws-cli`, `az`, and `gcloud` commands to break the attack chain.

\- \*\*Interactive UI\*\*: A Streamlit dashboard with a visual PyVis attack graph and downloadable JSON reports.



\## 📸 Screenshot



!\[CloudSentinel Dashboard](Screenshot.png)



## 🛡️ Shift-Left Security (CI/CD)

CloudSentinel can run as a pipeline gate. When a CRITICAL attack path is detected, the CLI exits with a non-zero code, blocking the deployment.

**Example CI/CD failure blocking a vulnerable PR:**



![CI/CD Failure](ci-cd-failed.png)

\## 🚀 Quick Start



\### 1. Installation

Clone the repo and install dependencies:

```bash

git clone https://github.com/a1wayspraveen/CloudSentinel.git

cd CloudSentinel

python -m venv .venv

\# Activate venv (Windows: .\\.venv\\Scripts\\Activate.ps1)

pip install -r requirements.txt

pip install -e .

