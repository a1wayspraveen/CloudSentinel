"""Celery task definitions for background job processing."""
import os
from celery import Celery
from celery.schedules import crontab
from pathlib import Path

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")

celery_app = Celery(
    "cloudsentinel",
    broker=REDIS_URL,
    backend=REDIS_URL,
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
)


def _execute_scan(snapshot_path: str, task=None) -> dict:
    """Core scan logic — usable from Celery tasks or synchronously."""
    from cloudsentinel.models.snapshot import Snapshot
    from cloudsentinel.engine.graph_builder import build_graph
    from cloudsentinel.engine.scoring import score_path
    from cloudsentinel.engine.history import save_scan
    from cloudsentinel.engine.notifications import send_notification
    from cloudsentinel.engine.database import SessionLocal, ScanRecord
    import networkx as nx

    if task:
        task.update_state(state="PROGRESS", meta={"step": "loading_snapshot"})
    snap = Snapshot.model_validate_json(Path(snapshot_path).read_text())

    if task:
        task.update_state(state="PROGRESS", meta={"step": "building_graph"})
    G = build_graph(snap)

    if task:
        task.update_state(state="PROGRESS", meta={"step": "scoring_paths"})
    findings = []
    highest_score = 0
    critical_count = 0
    targets = [n for n in G.nodes if G.nodes[n].get("type") in ["storage", "database"]]

    for target in targets:
        try:
            for path in nx.all_simple_paths(G, source="Internet", target=target):
                risk = score_path(path, G)
                if risk["score"] > highest_score:
                    highest_score = risk["score"]
                if risk["score"] >= 75:
                    critical_count += 1
                findings.append({
                    "path": path,
                    "target": target,
                    "score": risk["score"],
                    "severity": risk["severity"],
                })
        except nx.NetworkXNoPath:
            continue

    if task:
        task.update_state(state="PROGRESS", meta={"step": "saving"})

    # Compare to previous scan BEFORE saving the new one
    db = SessionLocal()
    try:
        previous = db.query(ScanRecord).order_by(ScanRecord.id.desc()).first()
        previous_critical_count = previous.critical_paths if previous else 0
    finally:
        db.close()

    save_scan(
        provider=snap.metadata.provider,
        account_id=snap.metadata.account_id,
        highest_score=highest_score,
        critical_paths=critical_count,
    )

    # Detect new critical findings
    new_findings = findings if critical_count > previous_critical_count else []
    send_notification(
        findings=new_findings,
        resolved=[],
        provider=snap.metadata.provider,
    )

    return {
        "status": "complete",
        "highest_score": highest_score,
        "critical_paths": critical_count,
        "total_findings": len(findings),
        "findings": findings,
    }


@celery_app.task(bind=True)
def run_scan_task(self, snapshot_path: str) -> dict:
    """Background task: build graph, score paths, return findings."""
    return _execute_scan(snapshot_path, task=self)


@celery_app.task
def scheduled_scan():
    """Scheduled task: run a scan of the default snapshot."""
    default_snapshot = Path("snapshots/fake-snapshot.json")
    if not default_snapshot.exists():
        return "No snapshot found to scan."
    result = _execute_scan(str(default_snapshot))
    return f"Scheduled scan complete: {result['critical_paths']} critical paths"


# Automated schedule: run a scan every hour
celery_app.conf.beat_schedule = {
    "hourly-scan": {
        "task": "cloudsentinel.tasks.scheduled_scan",
        "schedule": crontab(minute=0),
    },
    # Uncomment for a quick test: run every 30 seconds
    # "test-scan": {
    #     "task": "cloudsentinel.tasks.scheduled_scan",
    #     "schedule": 30.0,
    # },
}