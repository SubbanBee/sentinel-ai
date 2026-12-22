
import logging

from fastapi import APIRouter
from fastapi.routing import APIRoute
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from backend.security.prompt_detector import detect_prompt_injection


# Configure module-level logger.
logger = logging.getLogger(__name__)


class PromptScanRoute(APIRoute):
    """
    Converts FastAPI's default HTTP 422 validation errors
    into the team's standard HTTP 400 response.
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


class PromptScanRequest(BaseModel):
    prompt: str = Field(..., min_length=1)

    @field_validator("prompt")
    @classmethod
    def validate_prompt(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Prompt cannot be empty")

        return value


@router.post("/api/scan/prompt")
def scan_prompt(request: PromptScanRequest):
    """
    Scan a user prompt for possible prompt-injection attacks.

    Workflow:
        1. Validate the incoming prompt.
        2. Detect possible prompt-injection threats.
        3. Send findings to the shared Policy Engine.
        4. Return the standard API response.
    """

    try:
        detector_result = detect_prompt_injection(request.prompt)

        # Import the shared Policy Engine.
        from backend.security.policy_engine import evaluate_policy

        policy_result = evaluate_policy(detector_result["findings"])

        return {
            "success": True,
            "data": {
                "classification": detector_result["classification"],
                "risk_score": policy_result["risk_score"],
                "findings": detector_result["findings"],
                "decision": policy_result["decision"],
            },
            "error": None,
        }

    except Exception:
        # Record the internal exception and traceback for developers.
        # Never include the user's prompt in the log message.
        logger.exception("Prompt scanning failed")

        # Return a generic response without exposing internal details.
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
