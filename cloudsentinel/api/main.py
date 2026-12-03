"""FastAPI backend for CloudSentinel."""
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pathlib import Path
import networkx as nx
import ollama
import json
from networkx.readwrite import json_graph

from cloudsentinel.models.snapshot import Snapshot
from cloudsentinel.engine.graph_builder import build_graph
from cloudsentinel.engine.scoring import score_path
from cloudsentinel.engine.remediation import generate_fixes

from contextlib import asynccontextmanager
from cloudsentinel.engine.database import init_db
from cloudsentinel.engine.auth import create_user
from sqlalchemy.exc import IntegrityError
from cloudsentinel.tasks import run_scan_task
from celery.result import AsyncResult

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: create tables and seed default users
    init_db()
    try:
        create_user("admin", "admin123", "admin")
        create_user("analyst", "analyst123", "analyst")
        create_user("viewer", "viewer123", "viewer")
    except (ValueError, IntegrityError):
        pass  # Users already exist — safe to ignore
    yield

app = FastAPI(title="CloudSentinel API", lifespan=lifespan)

# Allow React (running on a different port) to talk to this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, you would restrict this to your React domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global variable to hold the current graph in memory
CURRENT_GRAPH = None

def load_snapshot():
    """Helper to load the fake snapshot for the API."""
    global CURRENT_GRAPH
    path = Path("snapshots/fake-snapshot.json")
    snap = Snapshot.model_validate_json(path.read_text())
    CURRENT_GRAPH = build_graph(snap)
    return snap

@app.get("/api/graph")
def get_graph():
    """Returns the NetworkX graph as JSON for the React frontend to draw."""
    if CURRENT_GRAPH is None:
        load_snapshot()
    
    data = json_graph.node_link_data(CURRENT_GRAPH)
    return data

@app.get("/api/findings")
def get_findings():
    """Returns a list of all attack paths, scores, and fixes."""
    if CURRENT_GRAPH is None:
        load_snapshot()
        
    findings = []
    targets = [n for n in CURRENT_GRAPH.nodes if CURRENT_GRAPH.nodes[n].get("type") in ["storage", "database"]]
    
    for target in targets:
        try:
            paths = nx.all_simple_paths(CURRENT_GRAPH, source="Internet", target=target)
            for path in paths:
                risk = score_path(path, CURRENT_GRAPH)
                fixes = generate_fixes(path, CURRENT_GRAPH)
                findings.append({
                    "target": target,
                    "path": path,
                    "score": risk["score"],
                    "severity": risk["severity"],
                    "mitre": risk.get("mitre", []),
                    "fixes": fixes
                })
        except nx.NetworkXNoPath:
            continue
            
    # Sort by highest score first
    findings.sort(key=lambda x: x["score"], reverse=True)
    return findings

from pydantic import BaseModel

class ScanRequest(BaseModel):
    snapshot_path: str

@app.post("/api/scan/async")
def start_scan_async(request: ScanRequest):
    """Start a background scan. Returns a job_id immediately."""
    task = run_scan_task.delay(request.snapshot_path)
    return {"job_id": task.id, "status": "queued"}


@app.get("/api/scan/status/{job_id}")
def get_scan_status(job_id: str):
    """Check the status of a background scan."""
    task = AsyncResult(job_id, app=run_scan_task.app)
    if task.state == "PENDING":
        return {"job_id": job_id, "status": "pending"}
    elif task.state == "PROGRESS":
        return {"job_id": job_id, "status": "running", "meta": task.info}
    elif task.state == "SUCCESS":
        return {"job_id": job_id, "status": "complete", "result": task.result}
    elif task.state == "FAILURE":
        return {"job_id": job_id, "status": "failed", "error": str(task.info)}
    return {"job_id": job_id, "status": task.state}
class ChatRequest(BaseModel):
    message: str
    manager_mode: bool = False

@app.post("/api/chat")
def chat_with_ai(request: ChatRequest):
    """Takes a user message, sends it to Ollama with graph context, and returns the AI response."""
    if CURRENT_GRAPH is None:
        load_snapshot()
    
    findings = get_findings()
    
    if request.manager_mode:
        # Manager Mode: non-technical, business-focused
        context = (
            "You are CloudSentinel, an AI assistant explaining cloud security risks to a non-technical business manager. "
            "Do NOT mention CLI commands, JSON, IAM, or technical terms. "
            "Focus on business impact: data breaches, customer trust, financial loss, regulatory issues. "
            "Explain the risk in 3-4 sentences and recommend the single highest-priority action in plain English.\n\n"
            "Current security findings:\n"
        )
        for f in findings[:3]:
            context += f"- A '{f['severity']}' risk exists that could expose sensitive data\n"
        context += f"\nManager's question: {request.message}"
    else:
        # Technical Mode: engineer-focused
        context = "You are CloudSentinel, an expert Cloud Security AI. Here is the current security posture:\n"
        if findings:
            for f in findings[:5]:
                context += f"- Path: {' -> '.join(f['path'])} | Score: {f['score']}/100 | MITRE: {[m['id'] for m in f['mitre']]}\n"
        else:
            context += "No critical attack paths found.\n"
        context += f"\nUser: {request.message}"

    try:
        response = ollama.chat(
            model='llama3',
            messages=[{'role': 'user', 'content': context}]
        )
        return {"response": response['message']['content']}
    except Exception as e:
        return {"response": f"Error connecting to AI: {str(e)}. Make sure Ollama is running."}