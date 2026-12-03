"""Celery task definitions for background job processing."""
import os
from celery import Celery
import json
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


@celery_app.task(bind=True)
def run_scan_task(self, snapshot_path: str) -> dict:
    """Background task: build graph, score paths, return findings."""
    from cloudsentinel.models.snapshot import Snapshot
    from cloudsentinel.engine.graph_builder import build_graph
    from cloudsentinel.engine.scoring import score_path
    from cloudsentinel.engine.history import save_scan
    import networkx as nx

    self.update_state(state="PROGRESS", meta={"step": "loading_snapshot"})
    snap = Snapshot.model_validate_json(Path(snapshot_path).read_text())

    self.update_state(state="PROGRESS", meta={"step": "building_graph"})
    G = build_graph(snap)

    self.update_state(state="PROGRESS", meta={"step": "scoring_paths"})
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

    self.update_state(state="PROGRESS", meta={"step": "saving"})
    save_scan(
        provider=snap.metadata.provider,
        account_id=snap.metadata.account_id,
        highest_score=highest_score,
        critical_paths=critical_count,
    )

    return {
        "status": "complete",
        "highest_score": highest_score,
        "critical_paths": critical_count,
        "total_findings": len(findings),
        "findings": findings,
    }

from celery.schedules import crontab

# Automated schedule: run a scan every hour
celery_app.conf.beat_schedule = {
    "hourly-scan": {
        "task": "cloudsentinel.tasks.scheduled_scan",
        "schedule": crontab(minute=0),  # Every hour on the hour
    },
    # Uncomment for a quick test: run every 30 seconds
    # "test-scan": {
    #     "task": "cloudsentinel.tasks.scheduled_scan",
    #     "schedule": 30.0,
    # },
}


@celery_app.task
def scheduled_scan():
    """Scheduled task: run a scan of the default snapshot."""
    from pathlib import Path
    default_snapshot = Path("snapshots/fake-snapshot.json")
    if default_snapshot.exists():
        result = run_scan_task.apply(args=[str(default_snapshot)]).get()
        return f"Scheduled scan complete: {result.get('critical_paths', 0)} critical paths"
    return "No snapshot found to scan."