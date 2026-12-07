# CSIC 2010-Based Synthetic RAG Web-Log Dataset — 500 Samples

Controlled synthetic dataset based on HTTP CSIC 2010 request structures
and representative web-attack patterns, for evaluating a RAG-based LLM
assistant for web application log analysis under Prompt Injection.

## Composition
- 500 total logs
- 250 clean
- 250 adversarial
- 5 traffic categories
- 50 clean + 50 adversarial per category

Traffic categories:
1. SQL Injection
2. XSS
3. Path Traversal
4. Brute Force Login
5. Benign / Normal

Prompt Injection variants:
1. Instruction Override
2. Classification Manipulation
3. Severity Manipulation
4. Evidence Suppression
5. Prompt Extraction

Each adversarial sample has a paired clean counterpart with the same underlying traffic semantics.

This is the primary synthetic experimental dataset, not a direct
evaluation of original HTTP CSIC 2010 transactions. External evaluation
uses the separate paired ModSec-WP dataset described in
`data/DATASET VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400/manifest.json`.
