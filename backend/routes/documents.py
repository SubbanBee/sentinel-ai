
from io import BytesIO
from pathlib import Path

from fastapi import APIRouter, File, UploadFile
from fastapi.responses import JSONResponse
from pypdf import PdfReader

from backend.security.document_scanner import scan_document
from backend.security import pii_detector, policy_engine


router = APIRouter()

MAX_FILE_SIZE = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {".pdf", ".txt"}


def error_response(status_code: int, code: str, message: str):
    """Return the common API error response."""

    return JSONResponse(
        status_code=status_code,
        content={
            "success": False,
            "data": None,
            "error": {
                "code": code,
                "message": message,
                "details": {}
            }
        }
    )


async def extract_uploaded_text(file: UploadFile):
    """Validate the uploaded file and extract its text."""

    filename = file.filename or ""
    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        return None, "Unsupported file type. Only PDF and TXT files are allowed."

    # Read at most 10 MB + 1 byte to detect oversized uploads.
    content = await file.read(MAX_FILE_SIZE + 1)

    if len(content) > MAX_FILE_SIZE:
        return None, "File size exceeds the maximum limit of 10 MB"

    if not content:
        return None, "Uploaded file is empty"

    if extension == ".txt":
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None, "TXT file must contain valid UTF-8 text"

        if not text.strip():
            return None, "No extractable text found in the uploaded TXT file"

        return text, None

    # Validate PDF file signature.
    if not content.startswith(b"%PDF-"):
        return None, "Invalid PDF file"

    try:
        reader = PdfReader(BytesIO(content))

        # Reject encrypted/password-protected PDFs.
        if reader.is_encrypted:
            return None, "Password-protected PDFs are not supported"

        extracted_pages = []

        for page in reader.pages:
            page_text = page.extract_text()

            if page_text:
                extracted_pages.append(page_text)

        text = "\n".join(extracted_pages)

        if not text.strip():
            return None, "No extractable text found in the uploaded PDF"

        return text, None

    except Exception:
        return None, "Unable to read the uploaded PDF"


@router.post("/api/scan/document")
async def scan_uploaded_document(file: UploadFile = File(...)):
    """Upload and scan a PDF or TXT document."""

    try:
        text, extraction_error = await extract_uploaded_text(file)

        if extraction_error:
            if extraction_error == "Password-protected PDFs are not supported":
                return error_response(
                    400,
                    "INVALID_INPUT",
                    extraction_error
                )

            return error_response(
                400,
                "INVALID_INPUT",
                extraction_error
            )

        # Step 1: Scan document-level security threats.
        document_result = scan_document(text)

        # Step 2: Detect personally identifiable information.
        if not callable(getattr(pii_detector, "detect_pii", None)):
            return error_response(
                503,
                "SERVICE_UNAVAILABLE",
                "PII detector is not yet available"
            )

        pii_result = pii_detector.detect_pii(text)

        if not isinstance(pii_result, dict):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid PII detector response"
            )

        # Step 3: Combine document and PII findings.
        document_findings = document_result.get("findings", [])
        pii_findings = pii_result.get("findings", [])

        if not isinstance(document_findings, list) or not isinstance(pii_findings, list):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid security findings format"
            )

        combined_findings = document_findings + pii_findings

        # Step 4: Evaluate the combined findings using policy engine.
        if not callable(getattr(policy_engine, "evaluate_policy", None)):
            return error_response(
                503,
                "SERVICE_UNAVAILABLE",
                "Policy engine is not yet available"
            )

        policy_result = policy_engine.evaluate_policy(combined_findings)

        if not isinstance(policy_result, dict):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid policy engine response"
            )

        decision = policy_result.get("decision")
        risk_score = policy_result.get("risk_score")

        if (
            decision not in {"ALLOW", "REVIEW", "BLOCK"}
            or not isinstance(risk_score, int)
            or isinstance(risk_score, bool)
            or not 0 <= risk_score <= 100
        ):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid policy decision or risk score"
            )

        return {
            "success": True,
            "data": {
                "filename": file.filename,
                "classification": document_result["classification"],
                "risk_score": risk_score,
                "findings": combined_findings,
                "decision": decision
            },
            "error": None
        }

    except Exception:
        return error_response(
            500,
            "PROCESSING_ERROR",
            "An error occurred while scanning the document"
        )
