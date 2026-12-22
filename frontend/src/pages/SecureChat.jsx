
import { useState } from "react";
import { sendChatMessage } from "../services/api";

function SecureChat() {
  const [message, setMessage] = useState("");
  const [messages, setMessages] = useState([]);
  const [conversationId, setConversationId] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSend(event) {
    event.preventDefault();

    if (!message.trim() || loading) return;

    const userMessage = message.trim();

    setLoading(true);
    setError("");
    setMessage("");

    setMessages((previous) => [
      ...previous,
      { role: "user", content: userMessage },
    ]);

    try {
      const data = await sendChatMessage(userMessage, conversationId);

      setConversationId(data.conversation_id);

      setMessages((previous) => [
        ...previous,
        {
          role: "assistant",
          content: data.answer,
          classification: data.classification,
          decision: data.decision,
          groundedness: data.groundedness,
        },
      ]);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page-container">
      <div className="page-heading">
        <p className="eyebrow">AI ASSISTANT</p>
        <h1>Secure Chat</h1>
        <p>Interact with an AI assistant in a security-aware environment.</p>
      </div>

      <section className="chat-card">
        <div className="chat-messages">
          {messages.length === 0 && (
            <p className="chat-empty">
              Start a conversation by sending your first message.
            </p>
          )}

          {messages.map((item, index) => (
            <div className={`chat-message ${item.role}`} key={index}>
              <strong>
                {item.role === "user" ? "You" : "Sentinel AI"}
              </strong>

              <p>{item.content}</p>

              {item.role === "assistant" && (
                <div className="chat-security">
                  <p>
                    <strong>Classification:</strong> {item.classification}
                  </p>
                  <p>
                    <strong>Decision:</strong> {item.decision}
                  </p>

                  {item.groundedness && (
                    <>
                      <p>
                        <strong>Groundedness:</strong>{" "}
                        {item.groundedness.status}
                      </p>
                      <p>
                        <strong>Score:</strong>{" "}
                        {item.groundedness.score}
                      </p>
                    </>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>

        {error && <p className="error-message">{error}</p>}

        <form className="chat-form" onSubmit={handleSend}>
          <input
            type="text"
            value={message}
            onChange={(event) => setMessage(event.target.value)}
            placeholder="Type your message..."
            disabled={loading}
          />

          <button type="submit" disabled={loading || !message.trim()}>
            {loading ? "Sending..." : "Send"}
          </button>
        </form>

        {conversationId && (
          <p className="conversation-info">
            Conversation ID: {conversationId}
          </p>
        )}
      </section>
    </div>
  );
}

export default SecureChat;
