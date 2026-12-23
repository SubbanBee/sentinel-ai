
import { useEffect, useState } from "react";
import { checkHealth } from "../services/api";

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

  return (
    <div className="dashboard">
      <div className="page-heading">
        <p className="eyebrow">OVERVIEW</p>
        <h1>Security Dashboard</h1>
        <p>Monitor and manage your AI security environment.</p>
      </div>

      <section className="welcome-card">
        <div>
          <p className="eyebrow">SENTINEL AI</p>
          <h2>Your AI Security Command Center</h2>
          <p>
            Scan prompts, inspect documents and communicate
            through a security-aware AI assistant.
          </p>
        </div>
      </section>

      <section className="status-card">
        <div>
          <h3>Backend Connection</h3>
          <p>Live connection status</p>
        </div>

        <span className="status-value">{health}</span>
        {error && <p className="error-message">{error}</p>}
      </section>
    </div>
  );
}

export default Dashboard;
