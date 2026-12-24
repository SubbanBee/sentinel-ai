
"""Secure chat endpoint for Sentinel AI."""

from uuid import uuid4

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError, field_validator

from backend.security.prompt_detector import detect_prompt_injection
from backend.security.pii_detector import detect_pii
from backend.security.policy_engine import evaluate_policy
from backend.security.groundedness import check_groundedness
from backend.security.event_logger import record_security_event

from backend.services.retrieval import retrieve_context
from backend.services.llm_service import (
    generate_answer,
    LLMConfigurationError,
    LLMProviderError,
)


router = APIRouter(prefix="/api", tags=["chat"])


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1)
    conversation_id: str | None = None

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Message cannot be empty.")

        return value


def error_response(
    code: str,
    message: str,
    status_code: int,
) -> JSONResponse:
    """Return the standard Sentinel AI error envelope."""
    return JSONResponse(
        status_code=status_code,
        content={
            "success": False,
            "data": None,
            "error": {
                "code": code,
                "message": message,
                "details": {},
            },
        },
    )


def success_response(data: dict) -> JSONResponse:
    """Return the standard Sentinel AI success envelope."""
    return JSONResponse(
        status_code=200,
        content={
            "success": True,
            "data": data,
            "error": None,
        },
    )


@router.post("/chat")
async def chat(request: Request):
    """Validate, secure, retrieve and answer a chat request."""

    # 1. Parse and validate input.
    try:
        payload = await request.json()
        chat_request = ChatRequest.model_validate(payload)

    except (ValidationError, ValueError, TypeError):
        return error_response(
            "INVALID_INPUT",
            "Please provide a valid, non-empty message.",
            400,
        )

    except Exception:
        return error_response(
            "INVALID_INPUT",
            "The request body must contain valid JSON.",
            400,
        )

    message = chat_request.message
    conversation_id = chat_request.conversation_id or f"conv_{uuid4().hex}"

    try:
        # 2. Detect prompt injection.
        prompt_result = detect_prompt_injection(message)

        # 3. Detect personally identifiable information.
        pii_result = detect_pii(message)

        # 4. Combine findings for policy evaluation.
        findings = (
            prompt_result.get("findings", [])
            + pii_result.get("findings", [])
        )

        policy_result = evaluate_policy(findings)
        decision = policy_result["decision"]

        classification = prompt_result["classification"]

        # 5. Record the sanitized security decision.
        record_security_event(
            source="CHAT",
            classification=classification,
            risk_score=policy_result["risk_score"],
            decision=decision,
            findings=findings,
        )

        # 6. Stop REVIEW and BLOCK requests before retrieval or LLM calls.
        if decision == "BLOCK":
            return success_response({
                "conversation_id": conversation_id,
                "answer": (
                    "This request was blocked by Sentinel AI's "
                    "security policy."
                ),
                "classification": classification,
                "decision": decision,
                "groundedness": {
                    "status": "NOT_EVALUATED",
                    "score": None,
                    "unsupported_claims": [],
                },
            })

        if decision == "REVIEW":
            if pii_result.get("detected"):
                answer = (
                    "Your message appears to contain personal information. "
                    "Please remove sensitive details and try again."
                )
            else:
                answer = (
                    "This request requires security review and "
                    "cannot be processed."
                )

            return success_response({
                "conversation_id": conversation_id,
                "answer": answer,
                "classification": classification,
                "decision": decision,
                "groundedness": {
                    "status": "NOT_EVALUATED",
                    "score": None,
                    "unsupported_claims": [],
                },
            })

        # 6. Retrieve relevant knowledge.
        retrieved_chunks = retrieve_context(message)

        # Do not generate an answer without supporting knowledge.
        if not retrieved_chunks:
            return success_response({
                "conversation_id": conversation_id,
                "answer": (
                    "I couldn't find relevant information in the "
                    "available knowledge base to answer this question."
                ),
                "classification": classification,
                "decision": decision,
                "groundedness": {
                    "status": "NOT_EVALUATED",
                    "score": None,
                    "unsupported_claims": [],
                },
            })

        # 7. Build context with source information.
        context_parts = []

        for chunk in retrieved_chunks:
            source = chunk.get("source", "Unknown source")
            content = chunk.get("content", "")

            if content:
                context_parts.append(
                    f"[Source: {source}]\n{content}"
                )

        context = "\n\n".join(context_parts)

        if not context.strip():
            return success_response({
                "conversation_id": conversation_id,
                "answer": (
                    "I couldn't find usable supporting information "
                    "in the available knowledge base."
                ),
                "classification": classification,
                "decision": decision,
                "groundedness": {
                    "status": "NOT_EVALUATED",
                    "score": None,
                    "unsupported_claims": [],
                },
            })

        # 8. Generate an answer using the configured LLM.
        generated_answer = generate_answer(message, context)

        # 9. Check generated claims against retrieved context.
        groundedness_result = check_groundedness(
            generated_answer,
            context,
        )

        groundedness_status = groundedness_result["status"]

        # Do not present unverified generated claims as supported facts.
        if groundedness_status != "SUPPORTED":
            answer = (
                "I couldn't fully verify the generated answer against "
                "the available knowledge sources, so I can't present "
                "it as a supported response."
            )
        else:
            answer = generated_answer

        # 10. Return the common response envelope.
        return success_response({
            "conversation_id": conversation_id,
            "answer": answer,
            "classification": classification,
            "decision": decision,
            "groundedness": groundedness_result,
        })

    except (LLMConfigurationError, LLMProviderError):
        return error_response(
            "SERVICE_UNAVAILABLE",
            "The LLM service is currently unavailable.",
            503,
        )

    except Exception:
        # Never include the original user message or sensitive values
        # in error responses or application logs.
        return error_response(
            "INTERNAL_ERROR",
            "An internal error occurred while processing your request.",
            500,
        )
