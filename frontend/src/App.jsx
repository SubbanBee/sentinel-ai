
import { useState } from "react";
import {
  BrowserRouter,
  Routes,
  Route,
  NavLink,
  Navigate,
  useLocation,
} from "react-router-dom";

import {
  ShieldCheck,
  LayoutDashboard,
  ScanText,
  FileSearch,
  MessageSquareText,
  ScrollText,
  Menu,
  X,
  ChevronRight,
} from "lucide-react";

import Dashboard from "./pages/Dashboard";
import PromptScanner from "./pages/PromptScanner";
import DocumentScanner from "./pages/DocumentScanner";
import SecureChat from "./pages/SecureChat";
import SecurityLogs from "./pages/SecurityLogs";

import "./App.css";

const navigation = [
  {
    name: "Dashboard",
    path: "/dashboard",
    icon: LayoutDashboard,
  },
  {
    name: "Prompt Scanner",
    path: "/prompt-scanner",
    icon: ScanText,
  },
  {
    name: "Document Scanner",
    path: "/document-scanner",
    icon: FileSearch,
  },
  {
    name: "Secure Chat",
    path: "/secure-chat",
    icon: MessageSquareText,
  },
  {
    name: "Security Logs",
    path: "/security-logs",
    icon: ScrollText,
  },
];

function AppLayout() {
  const [menuOpen, setMenuOpen] = useState(false);
  const location = useLocation();

  const currentPage =
    navigation.find((item) => item.path === location.pathname);

  return (
    <div className="app-layout">
      {menuOpen && (
        <button
          className="sidebar-overlay"
          aria-label="Close navigation"
          onClick={() => setMenuOpen(false)}
        />
      )}

      <aside className={`sidebar ${menuOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={25} strokeWidth={2.2} />
          </div>

          <div className="brand-text">
            <h2>Sentinel<span>AI</span></h2>
            <p>SECURITY PLATFORM</p>
          </div>

          <button
            className="mobile-close"
            onClick={() => setMenuOpen(false)}
            aria-label="Close sidebar"
          >
            <X size={21} />
          </button>
        </div>

        <div className="nav-section">
          <p className="nav-label">WORKSPACE</p>

          <nav className="main-navigation">
            {navigation.map((item) => {
              const Icon = item.icon;

              return (
                <NavLink
                  key={item.path}
                  to={item.path}
                  onClick={() => setMenuOpen(false)}
                  className={({ isActive }) =>
                    isActive ? "nav-link active" : "nav-link"
                  }
                >
                  <Icon size={19} strokeWidth={1.9} />
                  <span>{item.name}</span>
                  {location.pathname === item.path && (
                    <ChevronRight className="nav-chevron" size={16} />
                  )}
                </NavLink>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <div className="footer-icon">
            <ShieldCheck size={19} />
          </div>
          <div>
            <strong>Sentinel AI</strong>
            <p>AI security workspace</p>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="mobile-menu"
              onClick={() => setMenuOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={22} />
            </button>

            <div>
              <p className="topbar-label">WORKSPACE / SENTINEL AI</p>
              <h3>{currentPage?.name || "Dashboard"}</h3>
            </div>
          </div>
        </header>

        <div className="page-content">
          <Routes>
            <Route
              path="/"
              element={<Navigate to="/dashboard" replace />}
            />
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/prompt-scanner" element={<PromptScanner />} />
            <Route path="/document-scanner" element={<DocumentScanner />} />
            <Route path="/secure-chat" element={<SecureChat />} />
            <Route path="/security-logs" element={<SecurityLogs />} />
            <Route
              path="*"
              element={<Navigate to="/dashboard" replace />}
            />
          </Routes>
        </div>
      </main>
    </div>
  );
}

function App() {
  return (
    <BrowserRouter>
      <AppLayout />
    </BrowserRouter>
  );
}

export default App;
