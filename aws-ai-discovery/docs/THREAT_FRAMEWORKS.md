# Threat Frameworks & L0–L4 Coverage Model

## Integrated Frameworks
1. **MITRE ATT&CK Enterprise `20.1`** (`mitre-attack-enterprise`)
2. **MITRE ATLAS `2026.11`** (`mitre-atlas`)
3. **OWASP Top 10 for LLM Applications `2026`** (`owasp-llm-top10`)
4. **OWASP Top 10 for Agentic Applications `2026`** (`owasp-agentic-top10`)

## L0–L4 Coverage Levels
- **L0_Unknown**: Insufficient telemetry or evidence. Missing telemetry is never treated as passed.
- **L1_Observable**: Required telemetry (e.g., CloudTrail or VPC Flow Logs) exists.
- **L2_Detected**: A detection analytic or finding identifies the behavior (`observed`, `inferred`, or `simulated`).
- **L3_Enforced**: A control (e.g., ActShield) blocks (`BLOCK`) or gates (`REQUIRE_APPROVAL`) the behavior.
- **L4_Validated**: A controlled test or live validation demonstrates control effectiveness.
