
import { BrowserRouter, Routes, Route, NavLink, Navigate } from "react-router-dom";

import Dashboard from "./pages/Dashboard";
import PromptScanner from "./pages/PromptScanner";
import DocumentScanner from "./pages/DocumentScanner";
import SecureChat from "./pages/SecureChat";
import SecurityLogs from "./pages/SecurityLogs";

import "./App.css";

function App() {
  const navigation = [
    { name: "Dashboard", path: "/dashboard", icon: "⌂" },
    { name: "Prompt Scanner", path: "/prompt-scanner", icon: "⌕" },
    { name: "Document Scanner", path: "/document-scanner", icon: "▤" },
    { name: "Secure Chat", path: "/secure-chat", icon: "◉" },
    { name: "Security Logs", path: "/security-logs", icon: "≡" },
  ];

  return (
    <BrowserRouter>
      <div className="app-layout">
        <aside className="sidebar">
          <div className="brand">
            <div className="brand-icon">S</div>
            <div>
              <h2>Sentinel AI</h2>
              <p>AI Security Platform</p>
            </div>
          </div>

          <div className="nav-section">
            <p className="nav-label">MAIN MENU</p>

            <nav>
              {navigation.map((item) => (
                <NavLink
                  key={item.path}
                  to={item.path}
                  className={({ isActive }) =>
                    isActive ? "nav-link active" : "nav-link"
                  }
                >
                  <span className="nav-icon">{item.icon}</span>
                  {item.name}
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="sidebar-footer">
            <div className="security-indicator"></div>
            <div>
              <strong>Security Center</strong>
              <p>Monitoring workspace</p>
            </div>
          </div>
        </aside>

        <main className="main-content">
          <header className="topbar">
            <div>
              <p className="topbar-label">WORKSPACE</p>
              <h3>Security Operations</h3>
            </div>

            <div className="topbar-right">
              <span className="user-avatar">S</span>
            </div>
          </header>

          <div className="page-content">
            <Routes>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/prompt-scanner" element={<PromptScanner />} />
              <Route path="/document-scanner" element={<DocumentScanner />} />
              <Route path="/secure-chat" element={<SecureChat />} />
              <Route path="/security-logs" element={<SecurityLogs />} />
              <Route path="*" element={<Navigate to="/dashboard" replace />} />
            </Routes>
          </div>
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
