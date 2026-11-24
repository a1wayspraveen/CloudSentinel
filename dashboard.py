import streamlit as st
import networkx as nx
import json
from pyvis.network import Network
import streamlit.components.v1 as components
from cloudsentinel.engine.graph_builder import build_graph
from cloudsentinel.engine.scoring import score_path
from cloudsentinel.engine.remediation import generate_fixes
from cloudsentinel.models.snapshot import Snapshot

# 1. Page Configuration
st.set_page_config(page_title="CloudSentinel", page_icon="🛡️", layout="wide")
st.title("🛡️ CloudSentinel")
st.markdown("Cloud Security & Attack-Path Analyzer")

# 2. Load the Snapshot
st.sidebar.title("Environment")
env_choice = st.sidebar.selectbox(
    "Select Cloud Snapshot",
    ["AWS (Vulnerable)", "Azure (Vulnerable)", "GCP (Vulnerable)"]
)

if env_choice == "AWS (Vulnerable)":
    snapshot_path = "snapshots/fake-snapshot.json"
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
    
    targets = [n for n in G.nodes if G.nodes[n].get("type") == "storage"]
    
    for target in targets:
        try:
            paths = nx.all_simple_paths(G, source="Internet", target=target)
            for path in paths:
                risk = score_path(path, G)
                
                color = "red" if risk["severity"] == "CRITICAL" else "orange" if risk["severity"] == "HIGH" else "blue"
                
                with st.expander(f"🚨 {risk['severity']}: Path to {target.replace('s3:', '')}", expanded=True):
                    st.markdown(f"**Score:** `{risk['score']}`")
                    st.markdown(f"**Path:** `{' -> '.join(path)}`")
                    st.progress(risk['score'])
                    
                    fixes = generate_fixes(path, G)
                    if fixes:
                        st.write("**Suggested Fixes:**")
                        for fix in fixes:
                            st.warning(f"**{fix['issue']}**")
                            # st.code automatically adds a copy icon!
                            st.code(fix['cli'], language="bash")
                            
        except nx.NetworkXNoPath:
            pass