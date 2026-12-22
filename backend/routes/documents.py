
import logging
from io import BytesIO
from pathlib import Path

from fastapi import APIRouter, File, UploadFile
from fastapi.responses import JSONResponse
from pypdf import PdfReader

from backend.security.document_scanner import scan_document
from backend.security import pii_detector, policy_engine


logger = logging.getLogger(__name__)

router = APIRouter()

MAX_FILE_SIZE = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {".pdf", ".txt"}


def error_response(status_code: int, code: str, message: str):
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
    filename = file.filename or ""
    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        return None, "Unsupported file type. Only PDF and TXT files are allowed."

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

    if not content.startswith(b"%PDF-"):
        return None, "Invalid PDF file"

    try:
        reader = PdfReader(BytesIO(content))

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
        logger.exception("PDF extraction failed")
        return None, "Unable to read the uploaded PDF"


@router.post("/api/scan/document")
async def scan_uploaded_document(file: UploadFile = File(...)):
    try:
        text, extraction_error = await extract_uploaded_text(file)

        if extraction_error:
            return error_response(
                400,
                "INVALID_INPUT",
                extraction_error
            )

        # 1. Document-level threat detection.
        document_result = scan_document(text)

        if not isinstance(document_result, dict):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid document scanner response"
            )

        classification = document_result.get("classification")
        document_findings = document_result.get("findings")

        if (
            classification not in {"SAFE", "SUSPICIOUS", "MALICIOUS"}
            or not isinstance(document_findings, list)
        ):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid document scanner response"
            )

        # 2. PII detection.
        if not callable(getattr(pii_detector, "detect_pii", None)):
            return error_response(
                503,
                "SERVICE_UNAVAILABLE",
                "PII detector is not available"
            )

        pii_result = pii_detector.detect_pii(text)

        if not isinstance(pii_result, dict):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid PII detector response"
            )

        pii_findings = pii_result.get("findings")

        if not isinstance(pii_findings, list):
            return error_response(
                500,
                "PROCESSING_ERROR",
                "Invalid PII findings format"
            )

        # Validate PII finding structure without exposing raw PII.
        for finding in pii_findings:
            if (
                not isinstance(finding, dict)
                or finding.get("type") not in {"EMAIL", "PHONE"}
                or not isinstance(finding.get("masked_value"), str)
                or finding.get("severity") not in {
                    "CRITICAL", "HIGH", "MEDIUM", "LOW"
                }
            ):
                return error_response(
                    500,
                    "PROCESSING_ERROR",
                    "Invalid PII finding structure"
                )

        # 3. Combine document and PII findings.
        combined_findings = document_findings + pii_findings

        # 4. Shared Policy Engine calculates risk score and decision.
        if not callable(getattr(policy_engine, "evaluate_policy", None)):
            return error_response(
                503,
                "SERVICE_UNAVAILABLE",
                "Policy engine is not available"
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

        # 5. Strict document security rule:
        # MALICIOUS documents must always be blocked.
        if classification == "MALICIOUS":
            decision = "BLOCK"

        return {
            "success": True,
            "data": {
                "filename": file.filename,
                "classification": classification,
                "risk_score": risk_score,
                "findings": combined_findings,
                "decision": decision
            },
            "error": None
        }

    except Exception:
        logger.exception("Unexpected error during document security scan")

        return error_response(
            500,
            "PROCESSING_ERROR",
            "An error occurred while scanning the document"
        )
