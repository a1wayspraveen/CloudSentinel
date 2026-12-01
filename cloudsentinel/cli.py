"""CloudSentinel CLI."""
from __future__ import annotations
import logging
import json
import networkx as nx
import subprocess
from cloudsentinel.engine.remediation import generate_fixes
from cloudsentinel.models.snapshot import Snapshot
from cloudsentinel.engine.graph_builder import build_graph
from pathlib import Path
from typing import Optional
from cloudsentinel.engine.scoring import score_path
from cloudsentinel.engine.remediation import generate_fixes
from networkx.readwrite import json_graph
from cloudsentinel.engine.compliance import get_compliance_mapping
from cloudsentinel.engine.graph_builder import build_graph, remediate_snapshot
from cloudsentinel.engine.history import save_scan
from cloudsentinel.engine.verification import verify_remediation
from cloudsentinel.engine.verification import verify_remediation, analyze_blast_radius
from cloudsentinel.engine.verification import verify_remediation, analyze_blast_radius, detect_drift
from cloudsentinel.engine.auth import has_permission, log_action, authenticate

import typer
from rich.console import Console
from rich.table import Table

from cloudsentinel.config import SNAPSHOT_DIR
from cloudsentinel.collectors.azure import AzureCollector
from cloudsentinel.collectors.aws import AWSCollector
from cloudsentinel.utils.logging import setup_logging
from cloudsentinel.collectors.gcp import GCPCollector

app = typer.Typer(help="CloudSentinel - Cloud Security & Attack-Path Analyzer")
console = Console()


@app.command()
def scan(
    region: list[str] = typer.Option(
        ["us-east-1"], "--region", "-r", help="Region(s) to scan"
    ),
    endpoint: Optional[str] = typer.Option(
        None, "--endpoint", help="Custom endpoint (e.g. LocalStack)"
    ),
    profile: Optional[str] = typer.Option(None, "--profile"),
    out: Optional[Path] = typer.Option(None, "--out", "-o"),
):
    """Collect a read-only AWS config snapshot."""
    setup_logging(logging.INFO)
    collector = AWSCollector(
        regions=region, endpoint_url=endpoint, profile=profile
    )
    snap = collector.collect()

    out = out or (SNAPSHOT_DIR / f"snapshot-{snap.metadata.account_id}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(snap.model_dump_json(indent=2))

    t = Table(title="Snapshot Summary")
    t.add_column("Resource")
    t.add_column("Count", justify="right")
    for label, items in [
        ("IAM Users", snap.iam_users),
        ("IAM Roles", snap.iam_roles),
        ("IAM Policies", snap.iam_policies),
        ("S3 Buckets", snap.s3_buckets),
        ("Security Groups", snap.security_groups),
    ]:
        t.add_row(label, str(len(items)))
    console.print(t)
    console.print(f"[green]Saved snapshot to {out}[/green]")

@app.command()
def scan_azure(
    subscription: str = typer.Option(..., "--subscription", help="Azure Subscription ID"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output JSON path"),
):
    """Collect a read-only Azure config snapshot."""
    setup_logging(logging.INFO)
    collector = AzureCollector(subscription_id=subscription)
    snap = collector.collect()

    out = out or (SNAPSHOT_DIR / f"snapshot-{subscription}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(snap.model_dump_json(indent=2))

    t = Table(title="Azure Snapshot Summary")
    t.add_column("Resource")
    t.add_column("Count", justify="right")
    for label, items in [
        ("Blob Containers", snap.azure_storage),
        ("Service Principals", snap.azure_principals),
    ]:
        t.add_row(label, str(len(items)))
    console.print(t)
    console.print(f"[green]Saved snapshot to {out}[/green]")

@app.command()
def scan_gcp(
    project: str = typer.Option(..., "--project", help="GCP Project ID"),
    out: Optional[Path] = typer.Option(None, "--out", "-o", help="Output JSON path"),
):
    """Collect a read-only GCP config snapshot."""
    setup_logging(logging.INFO)
    collector = GCPCollector(project_id=project)
    snap = collector.collect()

    out = out or (SNAPSHOT_DIR / f"snapshot-{project}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(snap.model_dump_json(indent=2))

    t = Table(title="GCP Snapshot Summary")
    t.add_column("Resource")
    t.add_column("Count", justify="right")
    for label, items in [
        ("GCS Buckets", snap.gcp_storage),
        ("Service Accounts", snap.gcp_service_accounts),
    ]:
        t.add_row(label, str(len(items)))
    console.print(t)
    console.print(f"[green]Saved snapshot to {out}[/green]")

@app.command()
def version():
    """Print version."""
    console.print("CloudSentinel v0.1.0")

@app.command()
def graph(file: Path = typer.Argument(..., help="Path to snapshot JSON")):
    """Build and print the attack-path graph with risk scores."""
    snap = Snapshot.model_validate_json(file.read_text())
    G = build_graph(snap)
        # Save the graph data for the UI to use
    data = json_graph.node_link_data(G)
    with open("snapshots/latest_graph.json", "w") as f:
        json.dump(data, f)
    
    console.print(f"[bold green]Attack Graph built:[/bold green] {G.number_of_nodes()} nodes, {G.number_of_edges()} edges\n")
    
    # Find all paths to our sensitive 
    highest_score = 0
    targets = [n for n in G.nodes if G.nodes[n].get("type") in ["storage", "database"]]
    
    critical_count = 0
    for target in targets:
        try:
            paths = nx.all_simple_paths(G, source="Internet", target=target)
            for path in paths:
                risk = score_path(path, G)
                if risk["score"] > highest_score:
                    highest_score = risk["score"]
                if risk["score"] >= 75:
                    critical_count += 1
                
                    # Save this scan to history
                    save_scan(snap.metadata.provider, snap.metadata.account_id, highest_score, critical_count)
                
                # Color-code the severity
                color = "red" if risk["severity"] == "CRITICAL" else \
                        "yellow" if risk["severity"] == "HIGH" else \
                        "cyan" if risk["severity"] == "MEDIUM" else "dim"
                
                # Print the path
                console.print(f"  [{color}][{risk['severity']}][/] {risk['action']}")
                console.print(f"    Score: {risk['score']}/100 | Path: " + " -> ".join(path))
                console.print(f"    Breakdown: {risk['breakdown']}")
                if risk.get("mitre"):
                    console.print(f"    [bold magenta]MITRE ATT&CK:[/bold magenta]")
                    for t in risk["mitre"]:
                        console.print(f"      - [{t['id']}] {t['name']}: {t['description']}")

                # Print Compliance Mapping
                compliance_hits = {}
                for i in range(len(path) - 1):
                    relation = G.edges[path[i], path[i+1]].get("relation")
                    if relation and relation in ["open_ingress", "public_access", "iam_access", "assume_role"]:
                        mapping = get_compliance_mapping(relation)
                        compliance_hits.update(mapping)
                
                if compliance_hits:
                    console.print(f"    [bold cyan]Compliance Violations:[/bold cyan]")
                    for framework, control in compliance_hits.items():
                        if control != "N/A":
                            console.print(f"      - {framework}: {control}")
                
                # Print the fixes
                fixes = generate_fixes(path, G)
                if fixes:
                    console.print(f"    [bold yellow]Suggested Fixes:[/bold yellow]")
                    for fix in fixes:
                        console.print(f"      • {fix['issue']}")
                        console.print(f"        [dim]CLI:[/dim] {fix['cli'].splitlines()[0]}")
                console.print("")
                
        except nx.NetworkXNoPath:
            console.print("  No paths found.")

    # CI/CD Gate: Exit with error code 1 if any CRITICAL paths are found
    if highest_score >= 75:
        console.print(f"\n[bold red]❌ CI/CD CHECK FAILED:[/bold red] Found attack paths with score {highest_score}. Blocking deployment.")
        raise typer.Exit(code=1)
    else:
        console.print(f"\n[bold green]✅ CI/CD CHECK PASSED:[/bold green] No critical attack paths found (Highest: {highest_score}).")

@app.command()
def fix(
    file: Path = typer.Argument(..., help="Path to snapshot JSON"),
    dry_run: bool = typer.Option(
        True, "--dry-run/--execute", help="Print commands without running them"
    ),
    profile: Optional[str] = typer.Option(None, "--profile", help="AWS profile to use"),
):
    """Automatically execute remediation commands to break critical attack paths."""
    # Require authentication for fix operations
    username = typer.prompt("Username")
    password = typer.prompt("Password", hide_input=True)
    user = authenticate(username, password)

    if not user:
        console.print("[red]❌ Invalid credentials.[/red]")
        raise typer.Exit(code=1)

    if not has_permission(user["role"], "fix"):
        console.print(f"[red]❌ Role '{user['role']}' is not authorized to perform remediation.[/red]")
        log_action(username, "fix_denied", "Insufficient permissions")
        raise typer.Exit(code=1)

    log_action(username, "fix_started", f"Running fix on {file}")
    setup_logging(logging.INFO)
    snap = Snapshot.model_validate_json(file.read_text())
    G = build_graph(snap)
    
    targets = [n for n in G.nodes if G.nodes[n].get("type") in ["storage", "database"]]
    commands_to_run = []

    for target in targets:
        try:
            paths = nx.all_simple_paths(G, source="Internet", target=target)
            for path in paths:
                risk = score_path(path, G)
                if risk["severity"] == "CRITICAL":
                    fixes = generate_fixes(path, G)
                    for f in fixes:
                        if "command" in f:
                            commands_to_run.append(f)
        except nx.NetworkXNoPath:
            continue

    if not commands_to_run:
        console.print("[green]✅ No critical paths found. Nothing to fix![/green]")
        return

    console.print(f"[bold yellow]Found {len(commands_to_run)} fixes required to break critical paths.[/bold yellow]")
    
    # De-duplicate commands
    seen = set()
    unique_commands = []
    for cmd in commands_to_run:
        cmd_str = " ".join(cmd["command"])
        if cmd_str not in seen:
            seen.add(cmd_str)
            unique_commands.append(cmd)

    for fix in unique_commands:
        console.print(f"\n[bold]Fixing:[/bold] {fix['issue']}")
        console.print(f"Running: [cyan]{' '.join(fix['command'])}[/cyan]")
        
        if dry_run:
            console.print("[dim]  (Dry run - skipping execution)[/dim]")
        else:
            try:
                # Add profile if provided
                cmd = fix["command"]
                if profile:
                    cmd.extend(["--profile", profile])
                
                subprocess.run(cmd, check=True)
                console.print("[green]  ✅ Success[/green]")
            except subprocess.CalledProcessError as e:
                console.print(f"[red]  ❌ Failed: {e}[/red]")

if __name__ == "__main__":
    app()

@app.command()
def simulate(file: Path = typer.Argument(..., help="Path to snapshot JSON")):
    """Simulate applying fixes and show the Before vs After risk reduction."""
    setup_logging(logging.INFO)
    
    # 1. Scan the vulnerable snapshot
    snap_before = Snapshot.model_validate_json(file.read_text())
    G_before = build_graph(snap_before)
    
    # Get the highest score
    targets = [n for n in G_before.nodes if G_before.nodes[n].get("type") in ["storage", "database"]]
    max_score_before = 0
    for target in targets:
        try:
            for path in nx.all_simple_paths(G_before, source="Internet", target=target):
                risk = score_path(path, G_before)
                if risk["score"] > max_score_before:
                    max_score_before = risk["score"]
        except nx.NetworkXNoPath:
            continue

    # 2. Apply the simulated fixes
    console.print("[bold yellow]Simulating remediation...[/bold yellow]")
    snap_after = remediate_snapshot(snap_before)
    G_after = build_graph(snap_after)
    
    # Get the highest score after
    max_score_after = 0
    for target in targets:
        try:
            for path in nx.all_simple_paths(G_after, source="Internet", target=target):
                risk = score_path(path, G_after)
                if risk["score"] > max_score_after:
                    max_score_after = risk["score"]
        except nx.NetworkXNoPath:
            continue

    # 3. Print the Before/After comparison
    console.print("\n[bold underline]Attack Simulation Results[/bold underline]")
    console.print(f"Before Remediation: [red]Risk Score {max_score_before}/100[/red]")
    console.print(f"After Remediation:  [green]Risk Score {max_score_after}/100[/green]")
    
    reduction = max_score_before - max_score_after
    console.print(f"\n[bold green]Risk Reduced by {reduction} points![/bold green]")

@app.command()
def history():
    """Show the historical security posture trend."""
    from cloudsentinel.engine.history import get_history
    from rich.table import Table
    
    rows = get_history()
    if not rows:
        console.print("[yellow]No scan history found. Run 'cloudsentinel graph' first.[/yellow]")
        return
        
    t = Table(title="Security Posture Trend (Last 10 Scans)")
    t.add_column("Date")
    t.add_column("Risk Score", justify="right")
    t.add_column("Critical Paths", justify="right")
    
    for ts, score, crit in rows:
        # Format timestamp to be readable
        date_str = ts.split("T")[0] + " " + ts.split("T")[1][:5]
        color = "red" if score >= 75 else "yellow" if score >= 50 else "green"
        t.add_row(date_str, f"[{color}]{score}[/{color}]", str(crit))
        
    console.print(t)

@app.command()
def verify(
    before_file: Path = typer.Argument(..., help="Path to the vulnerable snapshot JSON"),
    after_file: Path = typer.Argument(..., help="Path to the snapshot JSON taken after remediation"),
):
    """Verify that remediation actually resolved the attack paths."""
    setup_logging(logging.INFO)
    
    snap_before = Snapshot.model_validate_json(before_file.read_text())
    snap_after = Snapshot.model_validate_json(after_file.read_text())
    
    console.print("[bold]🔍 Running Attack Path Regression Test...[/bold]\n")
    report = verify_remediation(snap_before, snap_after)
    
    # Print summary
    console.print(f"[bold]Before Remediation:[/bold] {report['before_count']} critical paths (Max Score: {report['max_score_before']})")
    console.print(f"[bold]After Remediation:[/bold]  {report['after_count']} critical paths (Max Score: {report['max_score_after']})\n")
    
    # Print resolved paths
    if report["resolved"]:
        console.print("[bold green]✅ Resolved Paths:[/bold green]")
        for p in report["resolved"]:
            console.print(f"   - {p}")
        console.print()
    
    # Print paths that are still present
    if report["still_present"]:
        console.print("[bold yellow]⚠️  Paths Still Present:[/bold yellow]")
        for p in report["still_present"]:
            console.print(f"   - {p}")
        console.print()
    
    # Print newly introduced paths (regressions)
    if report["introduced"]:
        console.print("[bold red]❌ NEW Regressions Introduced:[/bold red]")
        for p in report["introduced"]:
            console.print(f"   - {p}")
        console.print()
    
    # Final verdict
    if report["success"]:
        console.print("[bold green]🎉 VERIFICATION PASSED: All critical attack paths have been resolved![/bold green]")
    else:
        console.print("[bold red]❌ VERIFICATION FAILED: Critical attack paths still exist or new regressions were introduced.[/bold red]")
        raise typer.Exit(code=1)

@app.command()
def blast_radius(
    file: Path = typer.Argument(..., help="Path to snapshot JSON"),
    node: str = typer.Argument(..., help="Node ID to compromise (e.g., 'ec2:i-1234567890' or 'role:AdminEC2Role')"),
):
    """Analyze the blast radius if a specific resource is compromised."""
    setup_logging(logging.INFO)
    snap = Snapshot.model_validate_json(file.read_text())
    
    console.print(f"[bold]💥 Analyzing blast radius for: {node}[/bold]\n")
    report = analyze_blast_radius(snap, node)
    
    if "error" in report:
        console.print(f"[red]{report['error']}[/red]")
        return
    
    # Print summary
    console.print(f"[bold]Compromised Node:[/bold] {report['node']}")
    console.print(f"[bold]Total Reachable Resources:[/bold] {report['total_reachable']}")
    console.print(f"[bold red]Blast Radius Score: {report['blast_score']}/100[/bold red]\n")
    
    # Print categorized findings
    if report["buckets"]:
        console.print(f"[bold red]📦 Accessible Storage ({len(report['buckets'])}):[/bold red]")
        for b in report["buckets"]:
            console.print(f"   - {b}")
        console.print()
    
    if report["databases"]:
        console.print(f"[bold red]🗄️  Accessible Databases ({len(report['databases'])}):[/bold red]")
        for d in report["databases"]:
            console.print(f"   - {d}")
        console.print()
    
    if report["identities"]:
        console.print(f"[bold yellow]👤 Accessible Identities ({len(report['identities'])}):[/bold yellow]")
        for i in report["identities"]:
            console.print(f"   - {i}")
        console.print()
    
    if report["compute"]:
        console.print(f"[bold cyan]💻 Accessible Compute ({len(report['compute'])}):[/bold cyan]")
        for c in report["compute"]:
            console.print(f"   - {c}")
        console.print()
    
    if report["total_reachable"] == 0:
        console.print("[green]✅ No forward-reachable resources. Blast radius is limited.[/green]")

@app.command()
def drift(
    before_file: Path = typer.Argument(..., help="Path to older snapshot JSON"),
    after_file: Path = typer.Argument(..., help="Path to newer snapshot JSON"),
):
    """Detect configuration drift between two cloud snapshots."""
    setup_logging(logging.INFO)
    snap_before = Snapshot.model_validate_json(before_file.read_text())
    snap_after = Snapshot.model_validate_json(after_file.read_text())
    
    console.print("[bold]🔬 Detecting configuration drift...[/bold]\n")
    report = detect_drift(snap_before, snap_after)
    
    # Summary
    console.print(f"[bold]New Resources Added:[/bold] {len(report['new_nodes'])}")
    console.print(f"[bold]Resources Removed:[/bold] {len(report['removed_nodes'])}")
    console.print(f"[bold]New Permissions (Edges):[/bold] {len(report['new_edges'])}")
    console.print(f"[bold]Removed Permissions (Edges):[/bold] {len(report['removed_edges'])}\n")
    
    # Dangerous new edges (highest priority)
    if report["dangerous_new_edges"]:
        console.print("[bold red]🚨 DANGEROUS NEW PERMISSIONS DETECTED:[/bold red]")
        for e in report["dangerous_new_edges"]:
            console.print(f"   [{e['risk']}] {e['source']} → {e['target']} ({e['relation']})")
        console.print()
    
    # New nodes
    if report["new_nodes"]:
        console.print("[bold yellow]➕ Newly Added Resources:[/bold yellow]")
        for n in report["new_nodes"]:
            console.print(f"   - {n}")
        console.print()
    
    # Removed nodes
    if report["removed_nodes"]:
        console.print("[bold green]➖ Removed Resources:[/bold green]")
        for n in report["removed_nodes"]:
            console.print(f"   - {n}")
        console.print()
    
    # Removed edges
    if report["removed_edges"]:
        console.print("[bold green]🔒 Removed Permissions (Good!):[/bold green]")
        for e in report["removed_edges"]:
            console.print(f"   - {e[0]} → {e[1]}")
        console.print()
    
    # Final verdict
    if report["dangerous_new_edges"]:
        console.print("[bold red]❌ DRIFT ALERT: New dangerous permissions were added. Review immediately.[/bold red]")
        raise typer.Exit(code=1)
    else:
        console.print("[bold green]✅ No dangerous drift detected.[/bold green]")