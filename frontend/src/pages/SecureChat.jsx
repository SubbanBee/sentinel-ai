
import { useState } from "react";
import { sendChatMessage } from "../services/api";
import {
  ShieldCheck,
  Bot,
  UserRound,
  Send,
  LockKeyhole,
  ShieldAlert,
  AlertCircle,
  LoaderCircle,
  MessageSquare,
  Activity,
  Fingerprint,
} from "lucide-react";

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

  const formatLabel = (value) => {
    if (!value) return "Not provided";
    return String(value).replaceAll("_", " ");
  };

  return (
    <div className="page-container secure-chat-page">
      <section className="page-heading">
        <p className="eyebrow">AI ASSISTANT / PROTECTED INTERACTION</p>
        <h1>Secure Chat</h1>
        <p>
          Interact with the AI assistant while receiving security-aware
          response decisions.
        </p>
      </section>

      <section className="chat-intro">
        <div className="chat-intro-icon">
          <ShieldCheck size={26} />
        </div>
        <div>
          <h2>Sentinel AI Assistant</h2>
          <p>
            Send a message to begin. Responses and security information
            will appear here.
          </p>
        </div>
        <div className="chat-mode-label">
          <Activity size={14} />
          AI ASSISTANT
        </div>
      </section>

      <section className="chat-card redesigned-chat-card">
        <div className="chat-header">
          <div className="chat-header-avatar">
            <Bot size={22} />
          </div>
          <div className="chat-header-info">
            <strong>Sentinel AI</strong>
            <span>Security-aware AI assistant</span>
          </div>
          <div className="chat-header-status">
            <span className="chat-status-dot" />
            Conversation
          </div>
        </div>

        <div className="chat-messages redesigned-chat-messages">
          {messages.length === 0 && (
            <div className="chat-welcome">
              <div className="chat-welcome-icon">
                <MessageSquare size={29} />
              </div>
              <h3>Start a secure conversation</h3>
              <p>
                Ask your question below. Sentinel AI will process your
                message and return the available response and security
                information.
              </p>
              <div className="chat-welcome-note">
                <LockKeyhole size={15} />
                <span>Security decisions are returned by the backend.</span>
              </div>
            </div>
          )}

          {messages.map((item, index) => (
            <article
              className={`chat-message redesigned-message ${item.role}`}
              key={index}
            >
              <div className="message-avatar">
                {item.role === "user" ? (
                  <UserRound size={18} />
                ) : (
                  <Bot size={19} />
                )}
              </div>

              <div className="message-body">
                <div className="message-author">
                  <strong>
                    {item.role === "user" ? "You" : "Sentinel AI"}
                  </strong>
                  {item.role === "assistant" && (
                    <span className="ai-message-label">AI RESPONSE</span>
                  )}
                </div>

                <div className="message-bubble">
                  <p>{item.content}</p>
                </div>

                {item.role === "assistant" && (
                  <div className="chat-security-panel">
                    <div className="chat-security-heading">
                      <ShieldCheck size={16} />
                      <strong>Response Security Information</strong>
                    </div>

                    <div className="chat-security-grid">
                      <div className="chat-security-item">
                        <span>Classification</span>
                        <strong>
                          {formatLabel(item.classification)}
                        </strong>
                      </div>

                      <div className="chat-security-item">
                        <span>Decision</span>
                        <strong className={`decision-${String(item.decision || "").toLowerCase()}`}>
                          {formatLabel(item.decision)}
                        </strong>
                      </div>

                      {item.groundedness && (
                        <>
                          <div className="chat-security-item">
                            <span>Groundedness</span>
                            <strong>
                              {formatLabel(item.groundedness.status)}
                            </strong>
                          </div>

                          <div className="chat-security-item">
                            <span>Groundedness Score</span>
                            <strong>
                              {item.groundedness.score ?? "Not provided"}
                            </strong>
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </article>
          ))}

          {loading && (
            <div className="chat-loading-row">
              <div className="message-avatar assistant-avatar">
                <Bot size={19} />
              </div>
              <div className="chat-loading-bubble">
                <LoaderCircle className="chat-spinner" size={17} />
                Sentinel AI is processing your message...
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="chat-error" role="alert">
            <AlertCircle size={18} />
            <div>
              <strong>Message could not be sent</strong>
              <p>{error}</p>
            </div>
          </div>
        )}

        <form className="chat-form redesigned-chat-form" onSubmit={handleSend}>
          <div className="chat-input-wrapper">
            <input
              type="text"
              value={message}
              onChange={(event) => setMessage(event.target.value)}
              placeholder="Ask Sentinel AI a question..."
              disabled={loading}
              aria-label="Message Sentinel AI"
            />

            <button
              type="submit"
              disabled={loading || !message.trim()}
              aria-label="Send message"
            >
              {loading ? (
                <LoaderCircle className="chat-spinner" size={19} />
              ) : (
                <>
                  <Send size={17} />
                  <span>Send</span>
                </>
              )}
            </button>
          </div>

          <div className="chat-input-footer">
            <span>
              <LockKeyhole size={13} />
              Responses are subject to backend security checks.
            </span>
            <span>Press Send to submit</span>
          </div>
        </form>

        {conversationId && (
          <div className="conversation-info redesigned-conversation-info">
            <Fingerprint size={15} />
            <span>Conversation ID:</span>
            <code>{conversationId}</code>
          </div>
        )}
      </section>

      <section className="chat-info-footer">
        <div className="chat-info-icon">
          <ShieldAlert size={20} />
        </div>
        <div>
          <strong>Security-aware responses</strong>
          <p>
            Classification, decisions and groundedness details are shown
            only when provided by the backend.
          </p>
        </div>
      </section>
    </div>
  );
}

export default SecureChat;
