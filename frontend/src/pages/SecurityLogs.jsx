
import { useEffect, useState } from "react";
import { getSecurityLogs } from "../services/api";

function SecurityLogs() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function loadLogs() {
    setLoading(true);
    setError("");

    try {
      const data = await getSecurityLogs(100);
      setLogs(data.logs || []);
    } catch{
  setError(
    "Security logs are temporarily unavailable. Please try again later."
  );
} finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;

    getSecurityLogs(100)
      .then((data) => {
        if (active) {
          setLogs(data.logs || []);
        }
      })
      .catch(() => {
  if (active) {
    setError(
      "Security logs are temporarily unavailable. Please try again later."
    );
  }
})
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="page-container">
      <div className="page-heading">
        <p className="eyebrow">MONITORING</p>
        <h1>Security Logs</h1>
        <p>Review security events reported by the backend.</p>
      </div>

      <section className="logs-card">
        <div className="logs-header">
          <h2>Recent Security Events</h2>

          <button type="button" onClick={loadLogs} disabled={loading}>
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>

        {loading && <p>Loading security logs...</p>}

        {error && <p className="error-message">{error}</p>}

        {!loading && !error && logs.length === 0 && (
          <p>No security events available.</p>
        )}

        {!loading && !error && logs.length > 0 && (
          <div className="logs-list">
            {logs.map((log) => (
              <article className="log-item" key={log.id}>
                <div>
                  <h3>{log.source} - {log.classification}</h3>
                  <p>
                    <strong>Decision:</strong> {log.decision}
                  </p>
                  <p>
                    <strong>Risk Score:</strong> {log.risk_score}
                  </p>
                  <p>
                    <strong>Time:</strong> {log.created_at}
                  </p>
                  <p>
                    <strong>Request ID:</strong> {log.request_id}
                  </p>
                </div>

                <div>
                  <strong>Findings</strong>

                  {log.findings?.length > 0 ? (
                    log.findings.map((finding, index) => (
                      <p key={index}>
                        {finding.category} - {finding.severity}:{" "}
                        {finding.description}
                      </p>
                    ))
                  ) : (
                    <p>No findings reported.</p>
                  )}
                </div>
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

export default SecurityLogs;
