import { useState, useEffect } from 'react';
import axios from 'axios';
import AIChat from './AIChat';
import CytoscapeComponent from 'react-cytoscapejs';
import './App.css';

function App() {
  const [elements, setElements] = useState([]);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Fetch data from our FastAPI backend
    const fetchData = async () => {
      try {
        const graphRes = await axios.get('http://localhost:8000/api/graph');
        const findingsRes = await axios.get('http://localhost:8000/api/findings');
        
        // Cytoscape needs 'data' nested inside each node/edge
        const formattedNodes = graphRes.data.nodes.map(n => {
          let color = '#00aaff'; // default
          let shape = 'ellipse';
          
          if (n.type === 'entry_point') { color = '#ff4b4b'; shape = 'star'; }
          else if (n.type === 'identity' && n.privileged) { color = '#ff9900'; shape = 'triangle'; }
          else if (n.type === 'storage' && n.public) { color = '#ff4b4b'; shape = 'round-rectangle'; }
          else if (n.type === 'compute') { shape = 'square'; }
          else if (n.type === 'database') { color = '#ff00ff'; shape = 'barrel'; }

          return {
            data: { id: n.id, label: n.label || n.id },
            style: { 'background-color': color, 'shape': shape }
          };
        });

        const formattedEdges = graphRes.data.edges.map(e => ({
          data: { source: e.source, target: e.target, label: e.relation },
          style: e.risk === 'CRITICAL' ? { 'line-color': '#ff4b4b', 'target-arrow-color': '#ff4b4b' } : { 'line-color': '#ffffff' }
        }));

        setElements([...formattedNodes, ...formattedEdges]);
        setFindings(findingsRes.data);
        setLoading(false);
      } catch (error) {
        console.error("Error fetching data:", error);
        setLoading(false);
      }
    };
    fetchData();
  }, []);

  if (loading) return <div style={{color: 'white', padding: '20px'}}>Loading CloudSentinel API...</div>;

  return (
    <div style={{ display: 'flex', height: '100vh', backgroundColor: '#1e1e1e', color: 'white', fontFamily: 'sans-serif' }}>
      
      {/* Left side: Graph */}
      <div style={{ flex: 2, borderRight: '1px solid #333' }}>
        <h2 style={{ padding: '20px', margin: 0, borderBottom: '1px solid #333' }}>🛡️ CloudSentinel Attack Graph</h2>
        <CytoscapeComponent 
          elements={elements} 
          style={{ width: '100%', height: 'calc(100vh - 70px)' }}
          layout={{ name: 'breadthfirst', directed: true, spacingFactor: 1.5 }}
          stylesheet={[
            { selector: 'node', style: { 'label': 'data(label)', 'color': '#fff', 'text-valign': 'bottom', 'text-margin-y': 5 } },
            { selector: 'edge', style: { 'width': 2, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'label': 'data(label)', 'font-size': '10px', 'color': '#aaa', 'text-rotation': 'autorotate' } }
          ]}
        />
      </div>

      {/* Right side: Findings */}
      <div style={{ flex: 1, padding: '20px', overflowY: 'auto' }}>
        <h2>Findings ({findings.length})</h2>
        {findings.map((f, index) => (
          <div key={index} style={{ backgroundColor: '#2d2d2d', padding: '15px', marginBottom: '15px', borderRadius: '8px', borderLeft: `5px solid ${f.severity === 'CRITICAL' ? '#ff4b4b' : '#ff9900'}` }}>
            <h3 style={{ margin: '0 0 10px 0', color: f.severity === 'CRITICAL' ? '#ff4b4b' : '#ff9900' }}>
              {f.severity} (Score: {f.score})
            </h3>
            <p style={{ fontSize: '14px', color: '#ccc' }}><strong>Path:</strong> {f.path.join(' → ')}</p>
            
            <h4 style={{ marginBottom: '5px', marginTop: '15px' }}>MITRE ATT&CK:</h4>
            {f.mitre.map((t, i) => (
              <span key={i} style={{ backgroundColor: '#444', padding: '4px 8px', borderRadius: '4px', fontSize: '12px', marginRight: '5px' }}>
                {t.id}
              </span>
            ))}

            <h4 style={{ marginBottom: '5px', marginTop: '15px' }}>Remediation:</h4>
            {f.fixes.map((fix, i) => (
              <div key={i} style={{ backgroundColor: '#1e1e1e', padding: '10px', borderRadius: '4px', marginBottom: '5px' }}>
                <p style={{ margin: '0 0 5px 0', fontSize: '12px', color: '#ffb86c' }}>{fix.issue}</p>
                <code style={{ fontSize: '12px', color: '#8be9fd', wordBreak: 'break-all' }}>{fix.cli}</code>
              </div>
            ))}
          </div>
        ))}
      </div>

      {/* Floating Chat Assistant */}
      <AIChat />
    </div>
  );
}

export default App;