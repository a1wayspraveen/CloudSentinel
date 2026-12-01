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

# Initialize findings list globally so the AI and Download button can access it
findings = []

# 4. TABS
tab1, tab2, tab3, tab4 = st.tabs(["🗺️ Attack Graph", "🔍 Investigate", "🔬 Drift Detection", "📋 Audit Log"])

with tab1:
    st.subheader("Attack Graph")
    st.write("Hover over nodes to see details. Click and drag to explore.")
    
    # Create the PyVis network
    net = Network(height="600px", width="100%", bgcolor="#222222", font_color="white", directed=True)
    
    # Add nodes with colors based on type/risk
    for node, attrs in G.nodes(data=True):
        color = "#97c2fc"
        shape = "dot"
        if attrs.get("type") == "entry_point":
            color = "#ff4b4b"; shape = "star"
        elif attrs.get("type") == "identity" and attrs.get("privileged"):
            color = "#ff9900"; shape = "triangle"
        elif attrs.get("type") == "storage" and attrs.get("public"):
            color = "#ff4b4b"
        elif attrs.get("type") == "compute":
            color = "#00aaff"; shape = "square"
        elif attrs.get("type") == "database":
            color = "#ff00ff"; shape = "database"
        net.add_node(node, label=attrs.get("label", node), title=str(attrs), color=color, shape=shape)
    
    for source, target, attrs in G.edges(data=True):
        edge_color = "#ff4b4b" if attrs.get("risk") == "CRITICAL" else "#ffffff"
        net.add_edge(source, target, title=attrs.get("relation", ""), color=edge_color, arrows="to")
    
    net.save_graph("snapshots/graph.html")
    HtmlFile = open("snapshots/graph.html", 'r', encoding='utf-8')
    components.html(HtmlFile.read(), height=600)

with tab2:
    st.subheader("🔍 Investigate Findings")
    st.write("Filter and drill into specific findings.")
    
    # Severity filter
    severity_filter = st.selectbox("Filter by severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    
    # Find all paths
    targets = [n for n in G.nodes if G.nodes[n].get("type") in ["storage", "database"]]
    filtered_findings = []
    
    for target in targets:
        try:
            for path in nx.all_simple_paths(G, source="Internet", target=target):
                risk = score_path(path, G)
                if severity_filter == "ALL" or risk["severity"] == severity_filter:
                    filtered_findings.append({"path": path, "risk": risk, "target": target})
        except nx.NetworkXNoPath:
            continue
    
    st.write(f"**{len(filtered_findings)} findings match this filter.**")
    
    for f in filtered_findings:
        fixes = generate_fixes(f["path"], G)
        
        # Save to global findings for the AI and download button
        findings.append({
            "target": f["target"],
            "severity": f["risk"]["severity"],
            "score": f["risk"]["score"],
            "path": f["path"],
            "breakdown": f["risk"]["breakdown"],
            "mitre": f["risk"].get("mitre", []),
            "fixes": fixes
        })

        with st.expander(f"[{f['risk']['severity']}] {' → '.join(f['path'])}"):
            st.markdown(f"**Score:** {f['risk']['score']}/100")
            st.progress(f['risk']['score'] / 100)
            
            st.markdown("**MITRE ATT&CK:**")
            for t in f['risk'].get('mitre', []):
                st.markdown(f"- `{t['id']}` {t['name']}")
            
            for fix in fixes:
                st.warning(f"**{fix['issue']}**")
                st.code(fix['cli'], language="bash")

with tab3:
    st.subheader("🔬 Drift Detection")
    st.write("Compare two snapshots to see what changed.")
    
    from cloudsentinel.engine.verification import detect_drift
    import os
    
    snapshot_files = sorted([f for f in os.listdir("snapshots") if f.endswith(".json") and not f.startswith("snapshot-") and not f.startswith("latest")])
    
    if len(snapshot_files) >= 2:
        col_a, col_b = st.columns(2)
        with col_a:
            before_sel = st.selectbox("Before:", snapshot_files, index=0)
        with col_b:
            after_sel = st.selectbox("After:", snapshot_files, index=len(snapshot_files)-1)
        
        if st.button("Run Drift Analysis"):
            snap_before = Snapshot.model_validate_json(open(f"snapshots/{before_sel}").read())
            snap_after = Snapshot.model_validate_json(open(f"snapshots/{after_sel}").read())
            report = detect_drift(snap_before, snap_after)
            
            st.write(f"**New Resources:** {len(report['new_nodes'])}")
            st.write(f"**New Permissions:** {len(report['new_edges'])}")
            st.write(f"**Removed Permissions:** {len(report['removed_edges'])}")
            
            if report["dangerous_new_edges"]:
                st.error("🚨 DANGEROUS NEW PERMISSIONS DETECTED")
                for e in report["dangerous_new_edges"]:
                    st.write(f"- [{e['risk']}] {e['source']} → {e['target']} ({e['relation']})")
            else:
                st.success("✅ No dangerous drift detected.")
    else:
        st.info("Need at least 2 snapshot files to compare.")

with tab4:
    st.subheader("📋 Security Audit Log")
    if has_permission(user['role'], "manage_users"):
        logs = get_audit_log(limit=50)
        if logs:
            import pandas as pd
            df_logs = pd.DataFrame(logs, columns=["Timestamp", "User", "Action", "Details"])
            st.dataframe(df_logs, use_container_width=True)
        else:
            st.info("No audit events recorded yet.")
    else:
        st.warning("Audit log is only visible to Administrators.")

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
