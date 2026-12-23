
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL;

async function apiRequest(endpoint, options = {}) {
  if (!API_BASE_URL) {
    throw new Error("Backend API URL is not configured.");
  }
  try {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, options);
    const result = await response.json();

    if (!response.ok || result.success === false) {
      throw new Error(result.error?.message || "Something went wrong");
    }

    return result.data;
  } catch (error) {
  if (error instanceof TypeError) {
    throw new Error(
      "Cannot connect to Sentinel AI backend. Please check if the server is running.",
      { cause: error }
    );
  }
  throw error;
}
}

// 1. Check backend health
export function checkHealth() {
  return apiRequest("/api/health");
}

// 2. Scan a prompt
export function scanPrompt(prompt) {
  return apiRequest("/api/scan/prompt", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ prompt }),
  });
}

// 3. Scan a document
export function scanDocument(file) {
  const formData = new FormData();
  formData.append("file", file);

  return apiRequest("/api/scan/document", {
    method: "POST",
    body: formData,
  });
}

// 4. Send a chat message
export function sendChatMessage(message, conversationId) {
  return apiRequest("/api/chat", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      message,
      conversation_id: conversationId,
    }),
  });
}

// 5. Get security logs
export function getSecurityLogs(limit = 100) {
  return apiRequest(`/api/security-logs?limit=${limit}`);
}
