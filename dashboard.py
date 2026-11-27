import streamlit as st
import networkx as nx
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

# 1. Page Configuration
st.set_page_config(page_title="CloudSentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ CloudSentinel")
st.markdown("Cloud Security & Attack-Path Analyzer")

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
    components.html(HtmlFile.read(), height=600)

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
# AI SECURITY ASSISTANT (Mock / Local Logic)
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
    # Add user message to chat history
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.sidebar.chat_message("user"):
        st.markdown(prompt)

    # Generate AI Response (Mocked Logic)
    with st.sidebar.chat_message("assistant"):
        message_placeholder = st.empty()
        
        # Simulate typing
        response = ""
        
        # Basic "AI" logic based on keywords
        prompt_lower = prompt.lower()
        
        if "critical" in prompt_lower or "risk" in prompt_lower or "path" in prompt_lower:
            response = "Based on my analysis, your highest risk is the multi-hop attack path I found. "
            response += "An attacker can exploit the open SSH port (`sg:open-ssh`), compromise the EC2 instance (`i-1234567890`), "
            response += "and steal the Admin IAM role attached to it. With that role, they can read the sensitive database (`prod-customer-data`). "
            response += "**Recommendation:** Revoke the open 0.0.0.0/0 rule on port 22 immediately, or detach the AdministratorAccess policy from the EC2 role."
        
        elif "fix" in prompt_lower or "remediate" in prompt_lower:
            response = "To break the critical attack paths, you need to run the fixes in the right sidebar. "
            response += "The most important fix is: `aws ec2 revoke-security-group-ingress --group-name open-ssh --protocol tcp --port 22 --cidr 0.0.0.0/0`. "
            response += "You can copy the exact commands from the 'Findings & Remediation' panel."
        
        elif "s3" in prompt_lower or "bucket" in prompt_lower or "storage" in prompt_lower:
            response = "You have a publicly exposed storage resource (`s3:vulnerable-bucket`). "
            response += "Even though it's not the longest attack path, it's a direct exposure because the Public Access Block is disabled. "
            response += "I recommend running the `aws s3api put-public-access-block` command shown in the findings panel."
        
        else:
            response = "I analyzed the graph and found 3 major findings. "
            response += "The most critical is the EC2 -> Admin Role -> Database chain (Score: 100/100). "
            response += "Try asking me: *'What is the most critical risk?'* or *'How do I fix the S3 bucket?'*"

        # Simulate typing effect
        for chunk in response.split():
            response_chunk = chunk + " "
            message_placeholder.markdown(response_chunk)
            time.sleep(0.05)
            
        # Add assistant response to chat history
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
    df.set_index("Timestamp", inplace=True)
    
    # Draw the line chart
    st.line_chart(df["Risk Score"], color="#ff4b4b")
else:
    st.info("No historical data yet. Run `cloudsentinel graph` to generate scans.")           