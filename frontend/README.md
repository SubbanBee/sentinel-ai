# Sentinel AI – Frontend

The frontend for Sentinel AI is built using React and Vite. It provides the user interface for prompt scanning, document scanning, secure chat, dashboard monitoring, and security logs.

## Prerequisites

Make sure you have the following installed:

- Node.js (LTS version recommended)
- npm
- Sentinel AI backend (FastAPI)

## Installation

1. Navigate to the frontend directory:

   ```bash
   cd frontend
   ```

2. Install dependencies:

   ```bash
   npm install
   ```

## Environment Configuration

The frontend requires the backend API URL to communicate with the FastAPI server.

1. Create a `.env` file in the frontend directory by copying `.env.example`.

   **Windows PowerShell:**
   ```powershell
   Copy-Item .env.example .env
   ```

   **Command Prompt:**
   ```cmd
   copy .env.example .env
   ```

2. Open `.env` and configure the backend URL:

   ```env
   VITE_API_BASE_URL=http://localhost:8000
   ```

   Replace the URL if your backend runs on a different host or port.

**Note:** Do not commit your `.env` file. It is intended for local configuration. The `.env.example` file provides the sample configuration.

## Running the Frontend

Start the Vite development server:

```bash
npm run dev
```

Open the local URL displayed in your terminal (usually `http://localhost:5173`).

Make sure the FastAPI backend is running at the configured API URL.

## Validation

Run the production build:

```bash
npm run build
```

Run ESLint:

```bash
npm run lint
```

## Tech Stack

- React
- Vite
- React Router
- Lucide React
- CSS
- FastAPI backend integration