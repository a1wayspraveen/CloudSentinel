"""Webhook notification engine for security alerts."""
import os
import json
import logging
import urllib.request
from typing import Optional

log = logging.getLogger("cloudsentinel.notifications")

# Read from environment, or fall back to no-op
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "")
WEBHOOK_TYPE = os.getenv("WEBHOOK_TYPE", "slack")  # slack, discord, teams, generic


def _format_payload(findings: list[dict], resolved: list[dict], provider: str) -> dict:
    """Format the payload for the target webhook platform."""
    critical_new = [f for f in findings if f.get("severity") == "CRITICAL"]
    critical_resolved = [f for f in resolved if f.get("severity") == "CRITICAL"]

    if WEBHOOK_TYPE == "slack":
        # Slack uses {"text": "..."} for simple messages
        lines = []
        if critical_new:
            lines.append(f"🚨 *{len(critical_new)} NEW critical attack path(s) detected on {provider}*")
            for f in critical_new[:3]:
                lines.append(f"  • `{f['path']}` (Score: {f['score']})")
            if len(critical_new) > 3:
                lines.append(f"  _... and {len(critical_new) - 3} more._")
        if critical_resolved:
            lines.append(f"✅ *{len(critical_resolved)} critical path(s) RESOLVED on {provider}*")
        if not lines:
            return {"text": f"CloudSentinel scan complete on {provider} — no critical changes."}
        return {"text": "\n".join(lines)}

    elif WEBHOOK_TYPE == "discord":
        # Discord uses {"content": "..."}
        content = f"**CloudSentinel Alert — {provider}**\n"
        if critical_new:
            content += f"🚨 **{len(critical_new)} NEW critical path(s)**\n"
            for f in critical_new[:3]:
                content += f"• `{f['path']}` (Score: {f['score']})\n"
        if critical_resolved:
            content += f"✅ **{len(critical_resolved)} path(s) resolved**\n"
        return {"content": content}

    else:
        # Generic webhook / SIEM (Splunk, Datadog, etc.)
        return {
            "event_type": "cloudsentinel.scan_complete",
            "provider": provider,
            "new_critical_paths": critical_new,
            "resolved_critical_paths": critical_resolved,
            "summary": {
                "total_new": len(findings),
                "total_resolved": len(resolved),
            },
        }


def send_notification(findings: list[dict], resolved: list[dict], provider: str) -> bool:
    """Send a webhook alert if there are new or resolved critical paths."""
    if not WEBHOOK_URL:
        log.info("No WEBHOOK_URL configured — skipping notification.")
        return False

    critical_new = [f for f in findings if f.get("severity") == "CRITICAL"]
    critical_resolved = [f for f in resolved if f.get("severity") == "CRITICAL"]

    if not critical_new and not critical_resolved:
        log.info("No critical changes — skipping notification.")
        return False

    payload = _format_payload(findings, resolved, provider)

    try:
        req = urllib.request.Request(
            WEBHOOK_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as response:
            log.info(f"Webhook sent: HTTP {response.status}")
            return True
    except Exception as e:
        log.error(f"Webhook failed: {e}")
        return False