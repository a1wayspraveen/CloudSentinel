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

app = FastAPI(title="CloudSentinel API")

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

class ChatRequest(BaseModel):
    message: str

@app.post("/api/chat")
def chat_with_ai(request: ChatRequest):
    """Takes a user message, sends it to Ollama with graph context, and returns the AI response."""
    if CURRENT_GRAPH is None:
        load_snapshot()
        
    context = "You are CloudSentinel, an expert Cloud Security AI. Here is the current security posture:\n"
    findings = get_findings()
    if findings:
        for f in findings[:5]:
            context += f"- Path: {' -> '.join(f['path'])} | Score: {f['score']}/100\n"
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