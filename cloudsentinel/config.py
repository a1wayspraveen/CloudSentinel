"""Global configuration for CloudSentinel."""
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_DIR = PROJECT_ROOT / "snapshots"
SNAPSHOT_DIR.mkdir(exist_ok=True)

DEFAULT_REGIONS = ["us-east-1"]
RECOMMENDED_SCAN_POLICY = "arn:aws:iam::aws:policy/SecurityAudit"