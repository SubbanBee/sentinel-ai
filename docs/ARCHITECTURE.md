# Sentinel AI - System Architecture

## 1. Project Overview

Sentinel AI is an AI security application designed to
provide secure interactions with Large Language Models.

## 2. Technology Stack

- Backend: Python, FastAPI
- Frontend: React
- Database: SQLite
- Search: SQLite FTS5
- LLM Providers: OpenAI and Google Gemini
- Testing: Pytest

## 3. Backend Architecture

### Main Application
backend/main.py

Responsible for:
- FastAPI application initialization
- Router registration
- Application configuration

### Routes
backend/routes/

- chat.py
- documents.py
- scanner.py

Responsible for handling HTTP requests and responses.

### Security
backend/security/

- document_scanner.py
- groundedness.py
- pii_detector.py
- policy_engine.py
- prompt_detector.py

Responsible for security detection, validation and policy enforcement.

### Services
backend/services/

- llm_service.py
- retrieval.py

Responsible for LLM communication and document retrieval.

### Database
backend/database/db.py

Responsible for database initialization and connectivity.

## 4. Frontend Architecture

frontend/src/

- App.jsx
- main.jsx
- pages/

The frontend communicates with the backend through HTTP APIs.

## 5. Integration Principles

- Each team member owns their allocated module.
- Existing API contracts must be followed.
- Modules must remain independently testable.
- Secrets must be stored in environment variables.
- Never commit .env files.
- All integration changes must be tested.

## 6. Git Workflow

- Each member works on their assigned feature branch.
- Changes are submitted through Pull Requests.
- Team lead reviews integration and test results.
- Main branch must remain stable.
