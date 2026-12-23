
import { useState } from "react";
import { scanDocument } from "../services/api";
import {
  FileSearch,
  FileText,
  File,
  Upload,
  ShieldCheck,
  ShieldAlert,
  AlertCircle,
  CheckCircle2,
  LoaderCircle,
  X,
  ArrowRight,
  Activity,
  FileCheck2,
} from "lucide-react";

function DocumentScanner() {
  const [file, setFile] = useState(null);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  function handleFileChange(event) {
    const selectedFile = event.target.files[0];

    setResult(null);
    setError("");
    setFile(null);

    if (!selectedFile) return;

    const extension = selectedFile.name.split(".").pop().toLowerCase();

    if (!["pdf", "txt"].includes(extension)) {
      setError("Only PDF and TXT files are supported.");
      event.target.value = "";
      return;
    }

    if (selectedFile.size > 10 * 1024 * 1024) {
      setError("File size must not exceed 10 MB.");
      event.target.value = "";
      return;
    }

    if (selectedFile.size === 0) {
      setError("The selected file is empty. Please choose another file.");
      event.target.value = "";
      return;
    }

    setFile(selectedFile);
  }

  function removeFile() {
    setFile(null);
    setResult(null);
    setError("");

    const input = document.getElementById("document");
    if (input) input.value = "";
  }

  async function handleScan(event) {
    event.preventDefault();

    if (!file) {
      setError("Please select a PDF or TXT file.");
      return;
    }

    setLoading(true);
    setError("");
    setResult(null);

    try {
      const data = await scanDocument(file);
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

  const formatFileSize = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div className="page-container document-scanner-page">
      <section className="page-heading">
        <p className="eyebrow">DOCUMENT SECURITY / FILE ANALYSIS</p>
        <h1>Document Scanner</h1>
        <p>
          Upload and inspect documents for potentially suspicious content
          and security risks.
        </p>
      </section>

      <section className="scanner-intro">
        <div className="scanner-intro-icon">
          <FileSearch size={27} />
        </div>
        <div>
          <h2>Document Security Analysis</h2>
          <p>
            Submit a supported document to receive its security
            classification, risk score and policy decision.
          </p>
        </div>
      </section>

      <form className="scanner-card document-upload-card" onSubmit={handleScan}>
        <div className="editor-heading">
          <div>
            <div className="editor-title">
              <Upload size={19} />
              <label htmlFor="document">Upload Document</label>
            </div>
            <p>Select a PDF or TXT file from your device.</p>
          </div>
          <span className="editor-badge">FILE ANALYSIS</span>
        </div>

        <label className="document-dropzone" htmlFor="document">
          <div className="upload-icon">
            <Upload size={29} />
          </div>
          <strong>Choose a document to upload</strong>
          <span>Click here to browse files from your device</span>

          <div className="supported-formats">
            <span><FileText size={14} /> PDF</span>
            <span><File size={14} /> TXT</span>
            <span>MAX 10 MB</span>
          </div>
        </label>

        <input
          id="document"
          className="document-file-input"
          type="file"
          accept=".pdf,.txt,application/pdf,text/plain"
          onChange={handleFileChange}
          disabled={loading}
        />

        {file && (
          <div className="selected-file-card">
            <div className="selected-file-icon">
              <FileCheck2 size={22} />
            </div>

            <div className="selected-file-info">
              <strong>{file.name}</strong>
              <span>{formatFileSize(file.size)} · {file.name.split(".").pop().toUpperCase()} file</span>
            </div>

            <button
              type="button"
              className="remove-file-button"
              onClick={removeFile}
              disabled={loading}
              aria-label="Remove selected file"
            >
              <X size={18} />
            </button>
          </div>
        )}

        <div className="document-upload-footer">
          <div>
            <ShieldCheck size={16} />
            <span>Supported formats: PDF and TXT</span>
          </div>
          <span>Maximum file size: 10 MB</span>
        </div>

        <div className="scan-button-row">
          <button type="submit" disabled={loading || !file}>
            {loading ? (
              <>
                <LoaderCircle className="button-spinner" size={18} />
                Analyzing document...
              </>
            ) : (
              <>
                <FileSearch size={18} />
                Scan Document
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
            <strong>Document scan could not be completed</strong>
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
              <p className="eyebrow">DOCUMENT ANALYSIS REPORT</p>
              <h2>Scan Results</h2>
              <p>Results returned by the Sentinel AI backend.</p>
            </div>
          </div>

          <div className="document-result-file">
            <FileCheck2 size={20} />
            <div>
              <span>ANALYZED DOCUMENT</span>
              <strong>{result.filename || file?.name || "Document"}</strong>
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
                <p>Details reported by the document security analysis.</p>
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
                  <p>The backend did not report any findings for this document.</p>
                </div>
              </div>
            )}
          </div>
        </section>
      )}
    </div>
  );
}

export default DocumentScanner;
