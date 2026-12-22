
from fastapi import APIRouter
from fastapi.routing import APIRoute
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from backend.security.prompt_detector import detect_prompt_injection


# --------------------------------------------------
# Router configuration
# --------------------------------------------------

class PromptScanRoute(APIRoute):
    """
    Converts FastAPI's default request validation errors
    (HTTP 422) into our team's standard HTTP 400 response.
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
    Scan a user prompt for prompt-injection attempts.

    Workflow:
        1. Validate the incoming prompt.
        2. Detect possible prompt-injection threats.
        3. Send findings to the policy engine.
        4. Return the standard API response.
    """

    try:
        # Step 1: Detect prompt-injection threats.
        detector_result = detect_prompt_injection(request.prompt)

        # Step 2: Import and call the shared policy engine.
        # Importing here allows this router to load even while
        # the policy engine is still being implemented.
        from backend.security.policy_engine import evaluate_policy

        policy_result = evaluate_policy(detector_result["findings"])

        # Step 3: Build the approved success response.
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
