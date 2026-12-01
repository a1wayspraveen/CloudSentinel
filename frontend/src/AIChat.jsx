import { useState } from 'react';
import axios from 'axios';

function AIChat() {
  const [isOpen, setIsOpen] = useState(false);
  const [messages, setMessages] = useState([
    { role: 'assistant', content: 'Hi! I am CloudSentinel AI. Ask me anything about your attack graph.' }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [managerMode, setManagerMode] = useState(false);

  const sendMessage = async () => {
    if (!input.trim()) return;

    const userMsg = { role: 'user', content: input };
    setMessages((prev) => [...prev, userMsg]);
    setInput('');
    setLoading(true);

    try {
      const res = await axios.post('http://localhost:8000/api/chat', { message: input, manager_mode: managerMode });
      setMessages((prev) => [...prev, { role: 'assistant', content: res.data.response }]);
    } catch (err) {
            console.error("Error fetching data:", err);
      setMessages((prev) => [...prev, { role: 'assistant', content: 'Error connecting to AI backend.' }]);
    }
    setLoading(false);
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') sendMessage();
  };

  return (
    <div style={{ position: 'fixed', bottom: '20px', right: '20px', zIndex: 1000 }}>
      {/* Chat Window */}
      {isOpen && (
        <div style={{ width: '350px', height: '500px', backgroundColor: '#1e1e1e', border: '1px solid #444', borderRadius: '10px', display: 'flex', flexDirection: 'column', marginBottom: '10px', boxShadow: '0 4px 12px rgba(0,0,0,0.5)' }}>
          <div style={{ padding: '15px', borderBottom: '1px solid #444', fontWeight: 'bold', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <span>🤖 AI Security Analyst</span>
            <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
              <label style={{ fontSize: '11px', cursor: 'pointer', color: '#aaa' }}>
                <input 
                  type="checkbox" 
                  checked={managerMode} 
                  onChange={(e) => setManagerMode(e.target.checked)}
                  style={{ marginRight: '5px' }}
                />
                Manager Mode
              </label>
              <span style={{ cursor: 'pointer', color: '#ff4b4b' }} onClick={() => setIsOpen(false)}>✖</span>
            </div>
          </div>
          
          <div style={{ flex: 1, padding: '15px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '10px' }}>
            {messages.map((msg, i) => (
              <div key={i} style={{ alignSelf: msg.role === 'user' ? 'flex-end' : 'flex-start', backgroundColor: msg.role === 'user' ? '#0056b3' : '#333', padding: '10px', borderRadius: '8px', maxWidth: '80%', fontSize: '14px' }}>
                {msg.content}
              </div>
            ))}
            {loading && <div style={{ color: '#aaa', fontSize: '12px' }}>Thinking...</div>}
          </div>

          <div style={{ padding: '10px', borderTop: '1px solid #444', display: 'flex' }}>
            <input 
              type="text" 
              value={input} 
              onChange={(e) => setInput(e.target.value)} 
              onKeyDown={handleKeyDown}
              placeholder="Ask about the attack paths..."
              style={{ flex: 1, padding: '10px', borderRadius: '5px', border: 'none', backgroundColor: '#2d2d2d', color: 'white', outline: 'none' }}
            />
          </div>
        </div>
      )}

      {/* Floating Chat Button */}
      {!isOpen && (
        <button 
          onClick={() => setIsOpen(true)}
          style={{ width: '60px', height: '60px', borderRadius: '50%', backgroundColor: '#0056b3', color: 'white', border: 'none', fontSize: '24px', cursor: 'pointer', boxShadow: '0 4px 12px rgba(0,0,0,0.5)' }}
        >
          💬
        </button>
      )}
    </div>
  );
}

export default AIChat;