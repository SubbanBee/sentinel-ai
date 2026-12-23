
import { useState } from "react";
import { scanPrompt } from "../services/api";
import {
  ScanText,
  ShieldCheck,
  ShieldAlert,
  AlertCircle,
  CheckCircle2,
  LoaderCircle,
  Search,
  FileText,
  ArrowRight,
  Activity,
} from "lucide-react";

function PromptScanner() {
  const [prompt, setPrompt] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleScan(event) {
    event.preventDefault();

    if (!prompt.trim()) {
      setError("Please enter a prompt to scan.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const data = await scanPrompt(prompt);
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  const classification = String(result?.classification || "UNKNOWN").toUpperCase();
  const decision = String(result?.decision || "UNKNOWN").toUpperCase();
  const riskScore = Number(result?.risk_score);
  const hasRiskScore = Number.isFinite(riskScore);
  const safeRiskScore = hasRiskScore
    ? Math.min(100, Math.max(0, riskScore))
    : 0;

  const classificationClass = classification.toLowerCase();
  const decisionClass = decision.toLowerCase();

  return (
    <div className="page-container prompt-scanner-page">
      <section className="page-heading">
        <p className="eyebrow">AI SECURITY / PROMPT ANALYSIS</p>
        <h1>Prompt Scanner</h1>
        <p>
          Inspect AI prompts for potentially malicious instructions,
          injection attempts and security risks.
        </p>
      </section>

      <section className="scanner-intro">
        <div className="scanner-intro-icon">
          <ScanText size={27} />
        </div>
        <div>
          <h2>Prompt Security Analysis</h2>
          <p>
            Submit a prompt to evaluate its security classification,
            risk score and policy decision.
          </p>
        </div>
      </section>

      <form className="scanner-card prompt-editor-card" onSubmit={handleScan}>
        <div className="editor-heading">
          <div>
            <div className="editor-title">
              <FileText size={18} />
              <label htmlFor="prompt">Prompt Input</label>
            </div>
            <p>Enter the content you want Sentinel AI to analyze.</p>
          </div>

          <span className="editor-badge">TEXT ANALYSIS</span>
        </div>

        <textarea
          id="prompt"
          className="prompt-textarea"
          value={prompt}
          onChange={(event) => setPrompt(event.target.value)}
          placeholder="Paste or type your AI prompt here..."
          rows={9}
          disabled={loading}
        />

        <div className="editor-footer">
          <span>{prompt.length} characters</span>
          <span>Review your input before scanning</span>
        </div>

        <div className="scan-button-row">
          <button type="submit" disabled={loading}>
            {loading ? (
              <>
                <LoaderCircle className="button-spinner" size={18} />
                Analyzing prompt...
              </>
            ) : (
              <>
                <Search size={18} />
                Scan Prompt
                <ArrowRight size={17} />
              </>
            )}
          </button>
        </div>
      </form>

      {error && (
        <div className="scanner-error" role="alert">
          <AlertCircle size={19} />
          <div>
            <strong>Scan could not be completed</strong>
            <p>{error}</p>
          </div>
        </div>
      )}

      {result && (
        <section className="result-card prompt-results">
          <div className="results-heading">
            <div className="results-title-icon">
              <Activity size={21} />
            </div>
            <div>
              <p className="eyebrow">ANALYSIS REPORT</p>
              <h2>Scan Results</h2>
              <p>Results returned by the Sentinel AI backend.</p>
            </div>
          </div>

          <div className="result-summary-grid">
            <div className="result-summary-item">
              <span className="result-label">Classification</span>
              <div className={`result-status ${classificationClass}`}>
                {classification === "SAFE" ? (
                  <ShieldCheck size={18} />
                ) : (
                  <ShieldAlert size={18} />
                )}
                {classification}
              </div>
            </div>

            <div className="result-summary-item risk-summary">
              <span className="result-label">Risk Score</span>
              <strong className="risk-number">
                {hasRiskScore ? riskScore : "N/A"}
                {hasRiskScore && <small>/100</small>}
              </strong>
              {hasRiskScore && (
                <div
                  className="risk-progress-track"
                  role="progressbar"
                  aria-label="Risk score"
                  aria-valuenow={safeRiskScore}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    className="risk-progress-fill"
                    style={{ width: `${safeRiskScore}%` }}
                  />
                </div>
              )}
            </div>

            <div className="result-summary-item">
              <span className="result-label">Security Decision</span>
              <div className={`result-status ${decisionClass}`}>
                {decision === "ALLOW" ? (
                  <CheckCircle2 size={18} />
                ) : (
                  <AlertCircle size={18} />
                )}
                {decision}
              </div>
            </div>
          </div>

          <div className="findings-section">
            <div className="findings-heading">
              <div>
                <h3>Security Findings</h3>
                <p>Details reported by the security analysis.</p>
              </div>
              <span className="findings-count">
                {result.findings?.length || 0} findings
              </span>
            </div>

            {result.findings?.length > 0 ? (
              <div className="findings-list">
                {result.findings.map((finding, index) => (
                  <article className="finding-item" key={index}>
                    <div className="finding-icon">
                      <ShieldAlert size={19} />
                    </div>
                    <div className="finding-content">
                      <div className="finding-meta">
                        <strong>{finding.category || "Uncategorized"}</strong>
                        <span className="finding-severity">
                          {finding.severity || "Unspecified"}
                        </span>
                      </div>
                      <p>
                        {finding.description || "No description provided."}
                      </p>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="no-findings">
                <CheckCircle2 size={23} />
                <div>
                  <strong>No security findings reported</strong>
                  <p>The backend did not report any findings for this scan.</p>
                </div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}

export default PromptScanner;
