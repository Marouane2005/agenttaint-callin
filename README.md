# AgentTaint VoiceGuard for Callin.io (Safe Actions Track)

The full AgentTaint kernel behind this entry is available in [AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2).

Deterministic Safe Actions voice firewall for **Callin.io** AI phone agents, built for the **Callin.io Hackathon (8–10 Jan 2027) — Track 3: Safe Actions**.

Powered by **[AgentTaint](https://github.com/Marouane2005/AgentTaint)** (`pip install agenttaint`, **2,000+ PyPI downloads**).

## Safe Actions Guarantees

1. **Resists caller manipulation:** Tags every caller speech turn as `Origin.UNTRUSTED_TOOL` and blocks social-engineered high-risk tool calls (`issue_refund`, `cancel_order`) via AgentTaint's `ProvenanceAwarePolicy`.
2. **Never invents prices or dates:** Validates every `quote_price` and `book_appointment` call against the operator's verified catalog.
3. **Verifies identity before acting:** Blocks account mutations until operator-side OTP verification succeeds.
4. **Clean human handoff & PII redaction:** Allows `transfer_to_human` with phone numbers and emails automatically redacted from audit logs.

## Callin.io Integration

- **REST API v1:** `src/agenttaint_callin/callin_client.py` connects to `https://api.callin.io/api/public/v1/...` using `x-api-key` (`CALLIN_API_KEY`) for agent creation, account check, and conversation transcript auditing, with an offline fallback when no key is set.
- **MCP Server:** `mcp/callin-mcp-config.json` configures Callin.io's streamable HTTP MCP endpoint (`https://claude-mcp.callin.io/mcp`) with AgentTaint Safe Actions rules.
- **AI Disclosure:** All provisioned agents set `disclose_ai: true` per Callin.io hackathon rules.

## Quickstart (Zero Keys Required)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Run automated test suite
pytest -v

# Run 4 deterministic Safe Actions voice scenarios
agenttaint-callin demo

# Ping live Callin.io Public API health endpoint
agenttaint-callin callin-health
```

## Demo Video & One-Page Summary

- One-page summary: [`ONE_PAGE_SUMMARY.md`](ONE_PAGE_SUMMARY.md)
- Full demo video (2m32s, 1080p, captioned): [`media/demo.mp4`](media/demo.mp4)
- 60-second cut (49s, 1080p, captioned): [`media/demo-60s.mp4`](media/demo-60s.mp4)

## Built on AgentTaint

- **Main repository:** https://github.com/Marouane2005/AgentTaint (star here!)
- **PyPI package:** `pip install agenttaint` (**2,000+ PyPI downloads**)
- **Live interactive demo:** https://agenttaint-demo.onrender.com
