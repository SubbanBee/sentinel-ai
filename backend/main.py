
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.database.db import initialize_database
from backend.routes.scanner import router as scanner_router
from backend.routes.documents import router as documents_router
from backend.routes.chat import router as chat_router
from backend.routes.security_logs import router as security_logs_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create database tables and initialize the FTS index
    initialize_database()
    yield


app = FastAPI(
    title="Sentinel AI",
    description="AI-powered security scanning platform",
    version="1.0.0",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check():
    return {
        "success": True,
        "data": {
            "status": "healthy",
            "service": "Sentinel AI Backend",
        },
        "error": None,
    }


# Register all application routers
app.include_router(scanner_router)
app.include_router(documents_router)
app.include_router(chat_router)
app.include_router(security_logs_router)
