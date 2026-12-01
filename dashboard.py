import streamlit as st
import networkx as nx
import ollama
import time
import json
from datetime import datetime
from pyvis.network import Network
import streamlit.components.v1 as components
from cloudsentinel.engine.graph_builder import build_graph
from cloudsentinel.engine.scoring import score_path
from cloudsentinel.engine.remediation import generate_fixes
from cloudsentinel.models.snapshot import Snapshot
import pandas as pd
from cloudsentinel.engine.history import get_history
from cloudsentinel.engine.auth import authenticate, has_permission, log_action, get_audit_log

# 1. Page Configuration
st.set_page_config(page_title="CloudSentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ CloudSentinel")
st.markdown("Cloud Security & Attack-Path Analyzer")

# --- AUTHENTICATION GATE ---
if "user" not in st.session_state:
    st.session_state.user = None

if st.session_state.user is None:
    st.sidebar.warning("🔒 Please log in to continue")
    username = st.sidebar.text_input("Username")
    password = st.sidebar.text_input("Password", type="password")
    
    if st.sidebar.button("Login"):
        user = authenticate(username, password)
        if user:
            st.session_state.user = user
            log_action(username, "login", "User logged in")
            st.rerun()
        else:
            st.sidebar.error("Invalid credentials")
    st.stop()  # Blocks the rest of the app from loading

# If we get here, the user is logged in
user = st.session_state.user
st.sidebar.success(f"👤 {user['username']} ({user['role']})")
if st.sidebar.button("Logout"):
    log_action(user['username'], "logout", "User logged out")
    st.session_state.user = None
    st.rerun()

# 2. Load the Snapshot
st.sidebar.title("Environment")
env_choice = st.sidebar.selectbox(
    "Select Cloud Snapshot",
    ["AWS (Fake Vulnerable)", "Real AWS Account", "Azure (Vulnerable)", "GCP (Vulnerable)"]
)

if env_choice == "AWS (Fake Vulnerable)":
    snapshot_path = "snapshots/fake-snapshot.json"
elif env_choice == "Real AWS Account":
    snapshot_path = "snapshots/snapshot-240071960302.json" # <-- Your real account ID
elif env_choice == "Azure (Vulnerable)":
    snapshot_path = "snapshots/fake-azure.json"
else:
    snapshot_path = "snapshots/fake-gcp.json"
try:
    snap = Snapshot.model_validate_json(open(snapshot_path).read())
except FileNotFoundError:
    st.error(f"Could not find {snapshot_path}. Please run the CLI scan first.")
    st.stop()

# 3. Build the Graph
G = build_graph(snap)

# 4. Setup UI Columns
col1, col2 = st.columns([2, 1])

with col1:
    st.subheader("Attack Graph")
    st.write("Hover over nodes to see details. Click and drag to explore.")
    
    # Create the PyVis network
    net = Network(height="600px", width="100%", bgcolor="#222222", font_color="white", directed=True)
    
    # Add nodes with colors based on type/risk
    for node, attrs in G.nodes(data=True):
        color = "#97c2fc" # Default blue
        shape = "dot"
        
        if attrs.get("type") == "entry_point":
            color = "#ff4b4b" # Red for Internet
            shape = "star"
        elif attrs.get("type") == "identity" and attrs.get("privileged"):
            color = "#ff9900" # Orange for Admin
            shape = "triangle"
        elif attrs.get("type") == "storage" and attrs.get("public"):
            color = "#ff4b4b" # Red for Public Bucket
        elif attrs.get("type") == "compute":
            color = "#00aaff" # Blue for EC2
            shape = "square"
        elif attrs.get("type") == "database":
            color = "#ff00ff" # Magenta for Database
            shape = "database"
            
        net.add_node(node, label=attrs.get("label", node), title=str(attrs), color=color, shape=shape)
        
    # Add edges
    for source, target, attrs in G.edges(data=True):
        edge_color = "#ff4b4b" if attrs.get("risk") == "CRITICAL" else "#ffffff"
        net.add_edge(source, target, title=attrs.get("relation", ""), color=edge_color, arrows="to")

    # Generate HTML and display it
    net.save_graph("snapshots/graph.html")
    HtmlFile = open("snapshots/graph.html", 'r', encoding='utf-8')
    st.iframe(HtmlFile.read(), height=600)

# 5. Right Sidebar: Threat Details & Remediation
with col2:
    st.subheader("Findings & Remediation")

    findings = []
    
    targets = [n for n in G.nodes if G.nodes[n].get("type") == "storage"]
    
    for target in targets:
        try:
            paths = nx.all_simple_paths(G, source="Internet", target=target)
            for path in paths:
                risk = score_path(path, G)
                
                color = "red" if risk["severity"] == "CRITICAL" else "orange" if risk["severity"] == "HIGH" else "blue"
                
                with st.expander(f"🚨 {risk['severity']}: Path to {target.split(':')[-1]}", expanded=True):
                    st.markdown(f"**Score:** `{risk['score']}`")
                    st.markdown(f"**Path:** `{' -> '.join(path)}`")
                    st.progress(risk['score'])
                    
                    fixes = generate_fixes(path, G)
                    if fixes:
                        st.write("**Suggested Fixes:**")
                        for fix in fixes:
                            st.warning(f"**{fix['issue']}**")
                            st.code(fix['cli'], language="bash")
                    
                    # Save this finding to our report list
                    findings.append({
                        "target": target,
                        "severity": risk["severity"],
                        "score": risk["score"],
                        "path": path,
                        "breakdown": risk["breakdown"],
                        "mitre": risk.get("mitre", []),  # <-- ADD THIS LINE
                        "fixes": fixes
                    })

        except nx.NetworkXNoPath:
            pass

# 6. Download Report Button (outside the columns)
if findings:
    report_data = {
        "generated_at": datetime.now().isoformat(),
        "snapshot_source": snapshot_path,
        "total_findings": len(findings),
        "findings": findings
    }
    st.sidebar.divider()
    st.sidebar.download_button(
        label="📥 Download JSON Report",
        data=json.dumps(report_data, indent=2),
        file_name="cloudsentinel_report.json",
        mime="application/json"
    )   

# ==========================================
# AI SECURITY ASSISTANT (Real Ollama LLM)
# ==========================================

st.sidebar.divider()
st.sidebar.subheader("🤖 AI Security Assistant")

# Initialize chat history
if "messages" not in st.session_state:
    st.session_state.messages = [
        {"role": "assistant", "content": "Hi! I'm your AI Security Analyst. Ask me about the critical risks in this environment, or how to fix them."}
    ]

# Display chat history
for message in st.session_state.messages:
    with st.sidebar.chat_message(message["role"]):
        st.markdown(message["content"])

# Chat input
if prompt := st.sidebar.chat_input("Ask about your cloud security..."):
    # 1. Add user message to chat history and display it
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.sidebar.chat_message("user"):
        st.markdown(prompt)

    # 2. Generate AI Response
    with st.sidebar.chat_message("assistant"):
        message_placeholder = st.empty()
        response = ""
        
        # Build the context to send to the AI
        context = "You are CloudSentinel, an expert Cloud Security AI. Here is the current security posture:\n"
        
        if 'findings' in locals() and findings:
            context += f"\nTotal Critical Findings: {len([f for f in findings if f['severity'] == 'CRITICAL'])}\n"
            for f in findings[:5]: # Send top 5 paths to the AI
                context += f"- Path: {' -> '.join(f['path'])} | Score: {f['score']}/100 | MITRE: {[m['id'] for m in f['mitre']]}\n"
        else:
            context += "No critical attack paths found.\n"
            
        context += "\nBased on this graph data, answer the user's question. Be concise, professional, and explain the risk in plain English."
        context += f"\n\nUser: {prompt}"

        try:
            # Call the local Llama model
            stream = ollama.chat(
                model='llama3',
                messages=[{'role': 'user', 'content': context}],
                stream=True
            )
            
            # Simulate typing effect
            for chunk in stream:
                response += chunk['message']['content']
                message_placeholder.markdown(response + "▌")
            
            message_placeholder.markdown(response)
            
        except Exception as e:
            message_placeholder.error(f"Error connecting to local AI: {e}")
            response = "I could not connect to the local AI model. Make sure Ollama is running (`ollama run llama3`)."
            message_placeholder.markdown(response)
            
    # 3. Save assistant response to history
    st.session_state.messages.append({"role": "assistant", "content": response})

# ==========================================
# SECURITY POSTURE TREND
# ==========================================
st.divider()
st.subheader("📈 Historical Security Posture")

history_data = get_history(limit=20)
if history_data:
    # Convert to a pandas DataFrame for Streamlit charting
    df = pd.DataFrame(history_data, columns=["Timestamp", "Risk Score", "Critical Paths"])
    df["Timestamp"] = pd.to_datetime(df["Timestamp"])
    df = df.set_index("Timestamp")
    
    # Draw the line chart
    st.line_chart(df["Risk Score"], color="#ff4b4b")
else:
    st.info("No historical data yet. Run `cloudsentinel graph` to generate scans.")

# ==========================================
# AUDIT LOG
# ==========================================
st.divider()
st.subheader("📋 Security Audit Log")

if has_permission(user['role'], "manage_users"):
    logs = get_audit_log(limit=20)
    if logs:
        import pandas as pd
        df_logs = pd.DataFrame(logs, columns=["Timestamp", "User", "Action", "Details"])
        st.dataframe(df_logs, use_container_width=True)
    else:
        st.info("No audit events recorded yet.")
else:
    st.info("Audit log is only visible to Administrators.")