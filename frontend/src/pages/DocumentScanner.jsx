
import { useState } from "react";
import { scanDocument } from "../services/api";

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

    setFile(selectedFile);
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

  return (
    <div className="page-container">
      <div className="page-heading">
        <p className="eyebrow">DOCUMENT SECURITY</p>
        <h1>Document Scanner</h1>
        <p>Upload documents and analyze them for security risks.</p>
      </div>

      <form className="scanner-card" onSubmit={handleScan}>
        <label htmlFor="document">Choose a document</label>

        <input
          id="document"
          type="file"
          accept=".pdf,.txt,application/pdf,text/plain"
          onChange={handleFileChange}
        />

        <p className="file-hint">Supported: PDF, TXT | Maximum size: 10 MB</p>

        {file && <p>Selected file: {file.name}</p>}

        <button type="submit" disabled={loading || !file}>
          {loading ? "Scanning..." : "Scan Document"}
        </button>
      </form>

      {error && <p className="error-message">{error}</p>}

      {result && (
        <section className="result-card">
          <h2>Document Scan Results</h2>

          <p><strong>Filename:</strong> {result.filename}</p>
          <p><strong>Classification:</strong> {result.classification}</p>
          <p><strong>Risk Score:</strong> {result.risk_score}</p>
          <p><strong>Decision:</strong> {result.decision}</p>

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

export default DocumentScanner;
