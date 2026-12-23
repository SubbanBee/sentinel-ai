
import { useState } from "react";
import { scanPrompt } from "../services/api";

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

  return (
    <div className="page-container">
      <div className="page-heading">
        <p className="eyebrow">AI SECURITY</p>
        <h1>Prompt Scanner</h1>
        <p>Analyze prompts and detect potentially malicious instructions.</p>
      </div>

      <form className="scanner-card" onSubmit={handleScan}>
        <label htmlFor="prompt">Enter your prompt</label>

        <textarea
          id="prompt"
          value={prompt}
          onChange={(event) => setPrompt(event.target.value)}
          placeholder="Enter the prompt you want to analyze..."
          rows={7}
        />

        <button type="submit" disabled={loading}>
          {loading ? "Scanning..." : "Scan Prompt"}
        </button>
      </form>

      {error && <p className="error-message">{error}</p>}

      {result && (
        <section className="result-card">
          <h2>Scan Results</h2>

          <p>
            <strong>Classification:</strong> {result.classification}
          </p>

          <p>
            <strong>Risk Score:</strong> {result.risk_score}
          </p>

          <p>
            <strong>Decision:</strong> {result.decision}
          </p>

          <h3>Security Findings</h3>

          {result.findings?.length > 0 ? (
            result.findings.map((finding, index) => (
              <div className="finding-item" key={index}>
                <p><strong>Category:</strong> {finding.category}</p>
                <p><strong>Severity:</strong> {finding.severity}</p>
                <p><strong>Description:</strong> {finding.description}</p>
              </div>
            ))
          ) : (
            <p>No security findings reported.</p>
          )}
        </section>
      )}
    </div>
  );
}

export default PromptScanner;
