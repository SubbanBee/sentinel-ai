
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ShieldCheck,
  ScanText,
  FileSearch,
  MessageSquareText,
  ArrowUpRight,
  Activity,
  LockKeyhole,
  CheckCircle2,
  AlertCircle,
  LoaderCircle,
} from "lucide-react";

import { checkHealth } from "../services/api";

const tools = [
  {
    title: "Prompt Scanner",
    description:
      "Analyze AI prompts for potential injection attacks and security risks.",
    icon: ScanText,
    path: "/prompt-scanner",
    label: "Scan a prompt",
  },
  {
    title: "Document Scanner",
    description:
      "Inspect PDF and TXT documents for suspicious content and sensitive information.",
    icon: FileSearch,
    path: "/document-scanner",
    label: "Inspect a document",
  },
  {
    title: "Secure Chat",
    description:
      "Communicate with the security-aware AI assistant.",
    icon: MessageSquareText,
    path: "/secure-chat",
    label: "Open secure chat",
  },
];

function Dashboard() {
  const [health, setHealth] = useState("Checking...");
  const [error, setError] = useState("");

  useEffect(() => {
    checkHealth()
      .then((data) => {
        setHealth(data.status);
        setError("");
      })
      .catch((err) => {
        setHealth("Unavailable");
        setError(err.message);
      });
  }, []);

  const isHealthy = health.toLowerCase() === "healthy";
  const isChecking = health === "Checking...";

  return (
    <div className="dashboard">
      <section className="page-heading">
        <p className="eyebrow">OVERVIEW / SECURITY CENTER</p>
        <h1>Security Dashboard</h1>
        <p>
          Your central workspace for monitoring and managing AI security.
        </p>
      </section>

      <section className="welcome-card dashboard-hero">
        <div className="hero-content">
          <div className="hero-tag">
            <ShieldCheck size={15} />
            <span>AI SECURITY WORKSPACE</span>
          </div>

          <h2>
            Protect your AI.
            <br />
            <span>Stay in control.</span>
          </h2>

          <p>
            Analyze prompts, inspect documents and interact with an
            AI assistant through your Sentinel AI security workspace.
          </p>

          <Link to="/prompt-scanner" className="hero-button">
            Start scanning
            <ArrowUpRight size={17} />
          </Link>
        </div>

        <div className="hero-visual" aria-hidden="true">
          <div className="hero-glow" />
          <div className="hero-shield">
            <ShieldCheck size={86} strokeWidth={1.25} />
          </div>
          <div className="hero-orbit orbit-one" />
          <div className="hero-orbit orbit-two" />
          <div className="hero-chip">
            <LockKeyhole size={14} />
            <span>AI SECURITY</span>
          </div>
        </div>
      </section>

      <section className="status-card dashboard-status">
        <div className="status-icon">
          <Activity size={21} />
        </div>

        <div className="status-info">
          <h3>Backend Connection</h3>
          <p>Live connection status with Sentinel AI API</p>
          {error && <p className="error-message">{error}</p>}
        </div>

        <div className={`connection-indicator ${
          isChecking ? "checking" : isHealthy ? "connected" : "disconnected"
        }`}>
          {isChecking ? (
            <LoaderCircle size={16} />
          ) : isHealthy ? (
            <CheckCircle2 size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          <span>{health}</span>
        </div>
      </section>

      <section className="dashboard-tools">
        <div className="section-heading">
          <div>
            <p className="eyebrow">YOUR WORKSPACE</p>
            <h2>Security Tools</h2>
            <p>Choose a tool to start protecting your AI workflows.</p>
          </div>
        </div>

        <div className="tool-grid">
          {tools.map((tool) => {
            const Icon = tool.icon;

            return (
              <Link
                to={tool.path}
                className="dashboard-tool-card"
                key={tool.path}
              >
                <div className="tool-card-top">
                  <div className="tool-icon">
                    <Icon size={23} />
                  </div>
                  <ArrowUpRight size={19} className="tool-arrow" />
                </div>

                <h3>{tool.title}</h3>
                <p>{tool.description}</p>

                <span className="tool-action">
                  {tool.label}
                  <ArrowUpRight size={15} />
                </span>
              </Link>
            );
          })}
        </div>
      </section>

      <section className="workflow-section">
        <div>
          <p className="eyebrow">SECURITY WORKFLOW</p>
          <h2>How Sentinel AI works</h2>
          <p className="workflow-description">
            Use the available security tools to inspect inputs and
            interact with your AI environment.
          </p>
        </div>

        <div className="workflow-steps">
          <div className="workflow-step">
            <span className="step-number">01</span>
            <div>
              <h3>Submit</h3>
              <p>Provide a prompt or supported document.</p>
            </div>
          </div>

          <div className="workflow-step">
            <span className="step-number">02</span>
            <div>
              <h3>Analyze</h3>
              <p>Security checks evaluate the submitted content.</p>
            </div>
          </div>

          <div className="workflow-step">
            <span className="step-number">03</span>
            <div>
              <h3>Review</h3>
              <p>Review the classification and security decision.</p>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}

export default Dashboard;
