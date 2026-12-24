
import { useEffect, useState } from "react";
import { getSecurityLogs } from "../services/api";
import {
  ScrollText,
  RefreshCw,
  ShieldCheck,
  ShieldAlert,
  AlertCircle,
  Clock3,
  Fingerprint,
  Activity,
  FileSearch,
  Inbox,
  LoaderCircle,
} from "lucide-react";

function SecurityLogs() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function loadLogs() {
    setLoading(true);
    setError("");

    try {
      const data = await getSecurityLogs(100);
      setLogs(Array.isArray(data.logs) ? data.logs : []);
    } catch {
      setError(
        "Security logs are temporarily unavailable. Please try again later."
      );
      setLogs([]);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let active = true;

    async function fetchLogs() {
      try {
        const data = await getSecurityLogs(100);

        if (active) {
          setLogs(Array.isArray(data.logs) ? data.logs : []);
        }
      } catch {
        if (active) {
          setError(
            "Security logs are temporarily unavailable. Please try again later."
          );
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    fetchLogs();

    return () => {
      active = false;
    };
  }, []);

  const formatLabel = (value) => {
    if (!value) return "Not provided";
    return String(value).replaceAll("_", " ");
  };

  return (
    <div className="page-container security-logs-page">
      <section className="page-heading">
        <p className="eyebrow">MONITORING / SECURITY ACTIVITY</p>
        <h1>Security Logs</h1>
        <p>
          Review security events and analysis information returned by
          the Sentinel AI backend.
        </p>
      </section>

      <section className="logs-intro">
        <div className="logs-intro-icon">
          <ScrollText size={26} />
        </div>
        <div>
          <h2>Security Event Monitoring</h2>
          <p>
            Inspect available security events, their policy decisions
            and reported findings.
          </p>
        </div>
        <div className="logs-monitor-label">
          <Activity size={14} />
          EVENT MONITORING
        </div>
      </section>

      <section className="logs-card redesigned-logs-card">
        <div className="logs-header redesigned-logs-header">
          <div className="logs-heading">
            <div className="logs-heading-icon">
              <FileSearch size={20} />
            </div>
            <div>
              <h2>Recent Security Events</h2>
              <p>Events provided by the backend service</p>
            </div>
          </div>

          <button
            type="button"
            className="logs-refresh-button"
            onClick={loadLogs}
            disabled={loading}
          >
            <RefreshCw
              size={16}
              className={loading ? "refresh-spinning" : ""}
            />
            {loading ? "Loading..." : "Refresh"}
          </button>
        </div>

        <div className="logs-content">
          {loading && (
            <div className="logs-state">
              <LoaderCircle className="logs-loader" size={30} />
              <strong>Loading security events</strong>
              <p>Retrieving available records from the backend.</p>
            </div>
          )}

          {!loading && error && (
            <div className="logs-state logs-error-state" role="alert">
              <div className="logs-state-icon error-icon">
                <AlertCircle size={25} />
              </div>
              <strong>Security logs unavailable</strong>
              <p>{error}</p>
              <button type="button" onClick={loadLogs}>
                <RefreshCw size={15} />
                Try again
              </button>
            </div>
          )}

          {!loading && !error && logs.length === 0 && (
            <div className="logs-state">
              <div className="logs-state-icon">
                <Inbox size={27} />
              </div>
              <strong>No security events available</strong>
              <p>
                The backend has not returned any security event records.
                Check again later.
              </p>
            </div>
          )}

          {!loading && !error && logs.length > 0 && (
            <div className="logs-list redesigned-logs-list">
              {logs.map((log) => {
                const classification = String(
                  log.classification || "UNKNOWN"
                ).toUpperCase();

                const decision = String(
                  log.decision || "UNKNOWN"
                ).toUpperCase();

                return (
                  <article className="log-item redesigned-log-item" key={log.id}>
                    <div className="log-main">
                      <div className="log-title-row">
                        <div className="log-source-icon">
                          {log.source === "DOCUMENT" ? (
                            <FileSearch size={19} />
                          ) : (
                            <ShieldCheck size={19} />
                          )}
                        </div>

                        <div className="log-title-info">
                          <h3>
                            {formatLabel(log.source)} Analysis
                          </h3>
                          <span>
                            {formatLabel(classification)}
                          </span>
                        </div>

                        <div className={`log-decision ${decision.toLowerCase()}`}>
                          {decision === "ALLOW" ? (
                            <ShieldCheck size={15} />
                          ) : (
                            <ShieldAlert size={15} />
                          )}
                          {decision}
                        </div>
                      </div>

                      <div className="log-details-grid">
                        <div className="log-detail">
                          <span>Risk Score</span>
                          <strong>
                            {log.risk_score ?? "N/A"}
                            {log.risk_score != null ? "/100" : ""}
                          </strong>
                        </div>

                        <div className="log-detail">
                          <span>Timestamp</span>
                          <strong>
                            <Clock3 size={13} />
                            {log.created_at || "Not provided"}
                          </strong>
                        </div>

                        <div className="log-detail request-detail">
                          <span>Request ID</span>
                          <strong>
                            <Fingerprint size={13} />
                            {log.request_id || "Not provided"}
                          </strong>
                        </div>
                      </div>

                      <div className="log-findings">
                        <div className="log-findings-heading">
                          <strong>Security Findings</strong>
                          <span>
                            {log.findings?.length || 0} reported
                          </span>
                        </div>

                        {log.findings?.length > 0 ? (
                          <div className="log-findings-list">
                            {log.findings.map((finding, index) => (
                              <div className="log-finding" key={index}>
                                <AlertCircle size={15} />
                                <div>
                                  <strong>
                                    {formatLabel(finding.category || finding.type)}
                                    {" · "}
                                    {formatLabel(finding.severity)}
                                  </strong>
                                  <p>
                                    {finding.description ||
                                      "No description provided."}
                                  </p>
                                </div>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <p className="log-no-findings">
                            No findings reported.
                          </p>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </section>

      <section className="logs-info-footer">
        <ShieldCheck size={20} />
        <div>
          <strong>Backend-reported security activity</strong>
          <p>
            This page displays records returned by the configured
            security logs API. Unavailable records are not simulated.
          </p>
        </div>
      </section>
    </div>
  );
}

export default SecurityLogs;
