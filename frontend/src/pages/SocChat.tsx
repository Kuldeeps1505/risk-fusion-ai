import { useState, useRef, useEffect, useCallback } from 'react';
import { streamChat, type ChatMessage } from '@/api/client';
import { Bot, User, Send, Trash2, Zap, ChevronDown, ChevronRight } from 'lucide-react';
import { toast } from 'sonner';

// ── Suggested questions ───────────────────────────────────────────────────────

const SUGGESTIONS = [
  "What's the top attack pattern today?",
  "Summarise the last 5 critical incidents",
  "How many events in the last 24 hours?",
  "Any lateral movement this week?",
  "Compare this week vs last week",
  "What MITRE techniques were detected today?",
];

// ── Intent badge ──────────────────────────────────────────────────────────────

const INTENT_LABELS: Record<string, { label: string; color: string }> = {
  user_behaviour:   { label: 'User Behaviour',  color: 'text-primary bg-primary/10 border-primary/20' },
  top_patterns:     { label: 'Attack Patterns', color: 'text-severity-high bg-severity-high/10 border-severity-high/20' },
  critical_summary: { label: 'Incidents',       color: 'text-severity-critical bg-severity-critical/10 border-severity-critical/20' },
  ip_lookup:        { label: 'IP Lookup',       color: 'text-severity-medium bg-severity-medium/10 border-severity-medium/20' },
  stats:            { label: 'Statistics',      color: 'text-severity-low bg-severity-low/10 border-severity-low/20' },
  threat_hunt:      { label: 'Threat Hunt',     color: 'text-severity-high bg-severity-high/10 border-severity-high/20' },
  comparison:       { label: 'Comparison',      color: 'text-primary bg-primary/10 border-primary/20' },
  general:          { label: 'General',         color: 'text-muted-foreground bg-muted border-border' },
};

// ── Context data viewer ───────────────────────────────────────────────────────

function ContextViewer({ context }: { context: { intent: string; data: Record<string, unknown> } }) {
  const [open, setOpen] = useState(false);
  const badge = INTENT_LABELS[context.intent] ?? INTENT_LABELS.general;

  return (
    <div className="mt-2">
      <button onClick={() => setOpen(o => !o)}
        className="flex items-center gap-2 text-xs text-muted-foreground hover:text-foreground transition-colors">
        {open ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
        <span className={`px-2 py-0.5 rounded border text-xs font-mono font-bold ${badge.color}`}>
          {badge.label}
        </span>
        <span className="text-muted-foreground">ES data used</span>
      </button>
      {open && (
        <pre className="mt-2 text-xs font-mono text-muted-foreground bg-navy-hover rounded-lg p-3 border border-border overflow-x-auto max-h-48 overflow-y-auto">
          {JSON.stringify(context.data, null, 2)}
        </pre>
      )}
    </div>
  );
}

// ── Message bubble ────────────────────────────────────────────────────────────

function MessageBubble({ msg }: { msg: ChatMessage }) {
  const isUser = msg.role === 'user';

  return (
    <div className={`flex gap-3 ${isUser ? 'flex-row-reverse' : 'flex-row'}`}>
      {/* Avatar */}
      <div className={`h-8 w-8 rounded-full flex items-center justify-center flex-shrink-0 ${
        isUser ? 'bg-primary/20 border border-primary/30' : 'bg-navy-elevated border border-border'
      }`}>
        {isUser
          ? <User className="h-4 w-4 text-primary" />
          : <Bot  className="h-4 w-4 text-primary" style={{ filter: 'drop-shadow(0 0 4px hsl(195,100%,50%))' }} />
        }
      </div>

      {/* Bubble */}
      <div className={`max-w-[75%] ${isUser ? 'items-end' : 'items-start'} flex flex-col gap-1`}>
        <div className={`rounded-2xl px-4 py-3 text-sm leading-relaxed ${
          isUser
            ? 'bg-primary/15 text-foreground border border-primary/20 rounded-tr-sm'
            : 'bg-navy-elevated text-foreground border border-border rounded-tl-sm'
        }`}>
          {msg.content || <span className="animate-pulse text-muted-foreground">Thinking…</span>}
        </div>

        {/* Context data (assistant only) */}
        {!isUser && msg.context && <ContextViewer context={msg.context} />}

        <span className="text-[10px] text-muted-foreground font-mono px-1">
          {msg.timestamp.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
        </span>
      </div>
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function SocChat() {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: 'assistant',
      content: "Hello! I'm your SOC Assistant. I have real-time access to your Elasticsearch security data. Ask me anything about your environment — user behaviour, attack patterns, incidents, IP reputation, or threat hunting.",
      timestamp: new Date(),
    }
  ]);
  const [input, setInput] = useState('');
  const [streaming, setStreaming] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef  = useRef<HTMLInputElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const sendMessage = useCallback(async (question: string) => {
    if (!question.trim() || streaming) return;

    const userMsg: ChatMessage = { role: 'user', content: question.trim(), timestamp: new Date() };
    const assistantMsg: ChatMessage = { role: 'assistant', content: '', timestamp: new Date() };

    setMessages(prev => [...prev, userMsg, assistantMsg]);
    setInput('');
    setStreaming(true);

    let contextData: ChatMessage['context'] | undefined;
    let fullText = '';

    try {
      for await (const token of streamChat(question)) {
        // First token may be the context metadata line
        if (token.startsWith('__CONTEXT__')) {
          const lines = token.split('\n');
          for (const line of lines) {
            if (line.startsWith('__CONTEXT__')) {
              try {
                contextData = JSON.parse(line.replace('__CONTEXT__', ''));
              } catch { /* ignore */ }
            } else if (line) {
              fullText += line;
            }
          }
        } else {
          fullText += token;
        }

        // Update the last assistant message in real time
        setMessages(prev => {
          const updated = [...prev];
          updated[updated.length - 1] = {
            ...updated[updated.length - 1],
            content: fullText,
            context: contextData,
          };
          return updated;
        });
      }
    } catch (e) {
      const errMsg = e instanceof Error ? e.message : 'Failed to get response';
      setMessages(prev => {
        const updated = [...prev];
        updated[updated.length - 1] = {
          ...updated[updated.length - 1],
          content: `Error: ${errMsg}. Is the backend running?`,
        };
        return updated;
      });
      toast.error(errMsg);
    } finally {
      setStreaming(false);
      inputRef.current?.focus();
    }
  }, [streaming]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    sendMessage(input);
  };

  const clearChat = () => {
    setMessages([{
      role: 'assistant',
      content: "Chat cleared. How can I help you?",
      timestamp: new Date(),
    }]);
    fetch('/api/chat/history', { method: 'DELETE' }).catch(() => {});
  };

  return (
    <div className="flex flex-col h-[calc(100vh-2rem)] p-6 gap-4">

      {/* Header */}
      <div className="page-header flex-shrink-0">
        <div className="flex items-center gap-3">
          <div className="relative">
            <Bot className="h-6 w-6 text-primary" style={{ filter: 'drop-shadow(0 0 6px hsl(195,100%,50%))' }} />
            <span className="absolute -top-0.5 -right-0.5 h-2 w-2 rounded-full status-live" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-foreground">SOC Assistant</h1>
            <p className="text-xs text-muted-foreground font-mono">AI analyst · Real-time ES access · Ollama/Mistral</p>
          </div>
        </div>
        <button onClick={clearChat}
          className="flex items-center gap-2 px-3 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
          <Trash2 className="h-3.5 w-3.5" /> Clear
        </button>
      </div>

      {/* Suggestions (shown when only the welcome message exists) */}
      {messages.length === 1 && (
        <div className="flex-shrink-0">
          <p className="text-xs text-muted-foreground mb-3">Try asking:</p>
          <div className="flex flex-wrap gap-2">
            {SUGGESTIONS.map(s => (
              <button key={s} onClick={() => sendMessage(s)}
                className="flex items-center gap-2 px-3 py-2 rounded-lg bg-navy-elevated text-sm text-muted-foreground hover:text-foreground hover:bg-primary/10 border border-border hover:border-primary/30 transition-all">
                <Zap className="h-3 w-3 text-primary flex-shrink-0" />
                {s}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Messages */}
      <div className="flex-1 overflow-y-auto space-y-5 pr-2">
        {messages.map((msg, i) => (
          <MessageBubble key={i} msg={msg} />
        ))}
        <div ref={bottomRef} />
      </div>

      {/* Input */}
      <form onSubmit={handleSubmit} className="flex-shrink-0">
        <div className="flex gap-3 items-center cyber-card p-3">
          <input
            ref={inputRef}
            value={input}
            onChange={e => setInput(e.target.value)}
            placeholder="Ask anything about your security data… e.g. 'Is john.doe behaving normally?'"
            disabled={streaming}
            className="flex-1 bg-transparent text-sm text-foreground placeholder:text-muted-foreground focus:outline-none disabled:opacity-50"
          />
          <button type="submit" disabled={!input.trim() || streaming}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-40 disabled:cursor-not-allowed flex-shrink-0">
            {streaming
              ? <div className="h-4 w-4 rounded-full border-2 border-primary border-t-transparent animate-spin" />
              : <Send className="h-4 w-4" />
            }
            {streaming ? 'Thinking…' : 'Ask'}
          </button>
        </div>
        <p className="text-[10px] text-muted-foreground mt-1.5 text-center font-mono">
          Queries real Elasticsearch data · Interpreted by Mistral 7B · Responses stream in real time
        </p>
      </form>
    </div>
  );
}
