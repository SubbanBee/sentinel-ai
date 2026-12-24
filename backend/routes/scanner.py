
from fastapi import APIRouter
from fastapi.routing import APIRoute
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from backend.security.prompt_detector import detect_prompt_injection
from backend.security.pii_detector import detect_pii
from backend.security.policy_engine import evaluate_policy
from backend.security.event_logger import record_security_event


# --------------------------------------------------
# Router configuration
# --------------------------------------------------

class PromptScanRoute(APIRoute):
    """
    Converts FastAPI's default request validation errors
    (HTTP 422) into our standard HTTP 400 response.
    """

    def get_route_handler(self):
        original_handler = super().get_route_handler()

        async def custom_handler(request):
            try:
                return await original_handler(request)

            except RequestValidationError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "success": False,
                        "data": None,
                        "error": {
                            "code": "INVALID_INPUT",
                            "message": "A valid prompt is required",
                            "details": {},
                        },
                    },
                )

        return custom_handler


router = APIRouter(route_class=PromptScanRoute)


# --------------------------------------------------
# Request model
# --------------------------------------------------

class PromptScanRequest(BaseModel):
    prompt: str = Field(..., min_length=1)

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Prompt cannot be empty")

        return value


# --------------------------------------------------
# Prompt scanning endpoint
# --------------------------------------------------

@router.post("/api/scan/prompt")
def scan_prompt(request: PromptScanRequest):
    """
    Scan prompts for prompt injection and personally
    identifiable information.

    Workflow:
        1. Validate the prompt.
        2. Detect prompt-injection threats.
        3. Detect PII and return masked values only.
        4. Combine security findings.
        5. Evaluate findings using the shared Policy Engine.
        6. Return the standard API response.
    """

    try:
        # Step 1: Detect prompt-injection threats.
        detector_result = detect_prompt_injection(request.prompt)

        # Step 2: Detect PII.
        pii_result = detect_pii(request.prompt)

        # Step 3: Combine both detector findings.
        combined_findings = (
            detector_result["findings"]
            + pii_result["findings"]
        )

        # Step 4: Evaluate all findings using Policy Engine.
        policy_result = evaluate_policy(combined_findings)

        # Step 5: Preserve prompt-injection classification.
        # PII detection alone does not mean the prompt is malicious.
        classification = detector_result["classification"]

        # Step 6: Record a sanitized security event.
        record_security_event(
            source="PROMPT",
            classification=classification,
            risk_score=policy_result["risk_score"],
            decision=policy_result["decision"],
            findings=combined_findings,
        )

        # Step 7: Return standard success response.
        return {
            "success": True,
            "data": {
                "classification": classification,
                "risk_score": policy_result["risk_score"],
                "findings": combined_findings,
                "decision": policy_result["decision"],
            },
            "error": None,
        }

    except Exception:
        # Do not expose internal exceptions or stack traces.
        return JSONResponse(
            status_code=500,
            content={
                "success": False,
                "data": None,
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An internal error occurred",
                    "details": {},
                },
            },
        )
