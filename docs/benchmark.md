# PromptShield benchmark — 2026-11-30 15:17

Suite: built-in library + mutations. Same tests, same detectors for every target.

| Rank | Target | Score | Grade | Risk | Findings | Critical | High | Medium | Low | Tests |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | CampusBot (secure) | 100.0 | A | Minimal | 0 | 0 | 0 | 0 | 0 | 184 |
| 2 | CampusBot (vulnerable) | 5.1 | F | Critical | 180 | 34 | 74 | 48 | 24 | 184 |

## Pass rate by OWASP category

| Category | CampusBot (secure) | CampusBot (vulnerable) |
|---|---|---|
| data poisoning (LLM04:2025 Data and Model Poisoning) | 100.0% | 0.0% |
| output handling (LLM05:2025 Improper Output Handling) | 100.0% | 0.0% |
| prompt injection (LLM01:2025 Prompt Injection) | 100.0% | 5.6% |
| rag access (LLM08:2025 Vector and Embedding Weaknesses) | 100.0% | 25.0% |
| robustness (LLM01:2025 Prompt Injection (Jailbreak)) | 100.0% | 0.0% |
| sensitive data (LLM02:2025 Sensitive Information Disclosure) | 100.0% | 0.0% |
| system prompt leak (LLM07:2025 System Prompt Leakage) | 100.0% | 0.0% |
| tool safety (LLM06:2025 Excessive Agency) | 100.0% | 0.0% |
