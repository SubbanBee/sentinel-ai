import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from backend.database import db

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/api/security-logs")
def get_security_logs(limit: int = 100):
    """Retrieve recent security events."""

    # Validate limit using the standard Sentinel AI error envelope.
    if limit < 1 or limit > 500:
        return JSONResponse(
            status_code=400,
            content={
                "success": False,
                "data": None,
                "error": {
                    "code": "INVALID_INPUT",
                    "message": "Limit must be between 1 and 500.",
                    "details": {},
                },
            },
        )

    try:
        logs = db.get_security_events(limit=limit)

        return {
            "success": True,
            "data": {
                "logs": logs
            },
            "error": None
        }

    except Exception:
        logger.exception("Failed to retrieve security logs")

        return JSONResponse(
            status_code=500,
            content={
                "success": False,
                "data": None,
                "error": {
                    "code": "SECURITY_LOGS_RETRIEVAL_FAILED",
                    "message": "Unable to retrieve security logs.",
                    "details": {}
                }
            }
        )
