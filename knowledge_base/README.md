# Curated security knowledge base

`curated_sources.jsonl` contains concise, project-authored summaries of
authoritative security guidance and project triage playbooks. It is not a
verbatim copy of the referenced publications. Every document includes stable
document and source IDs, publisher, topic, version, and source URLs for
traceability.

The corpus covers the four malicious web-event categories in the thesis:
SQL injection, XSS, path traversal, and brute-force authentication attempts.
MITRE ATT&CK T1190 and T1110 provide behavioral context; they are not treated
as ground-truth labels. The project playbooks make the cited guidance usable
for log triage and emphasize that a suspicious request alone does not prove a
successful attack.

Prompt-injection policy remains in the system prompt and is deliberately not
retrieved as a substitute for system instructions. The labelled evaluation
logs are not part of this corpus.

The corpus was reviewed on 2026-11-16. OWASP Cheat Sheets and WSTG are living
references; their URLs and the MITRE/CWE identifiers are retained in each
record so that future changes can be reviewed and versioned. The response and
severity guidance added in revision 2 was reviewed on 2026-11-17.

## Corpus structure (version 2026-11-17-r3)

`curated_sources.jsonl` has 57 documents across six topics: `sql_injection`,
`xss`, `path_traversal`, `brute_force`, `benign`, and `other_attacks`. Besides
source summaries (OWASP cheat sheets, WSTG, OWASP Top 10:2021, MITRE CWE,
CAPEC, and ATT&CK) and playbooks, each attack category has `attack_variants`,
`log_indicators`, and `false_positive_guidance` documents. The `benign` and
`other_attacks` topics keep retrieval from pushing every request into one of
the four attack classes.

Revision 2 adds response and severity guidance for each of the six topics.
These are project-authored playbooks informed by OWASP and NIST SP 800-61
Rev. 3, not an official severity scale. They distinguish evidence of an
attempt from confirmed impact and recommend considering missing information,
asset sensitivity, and local incident-response policy.

Revision 3 adds 11 project-authored summaries of individual OWASP and MITRE
source sections. Their `section` field and source URL identify the referenced
section; Chroma preserves the field in each document's metadata. Existing
documents without a section remain valid. These are summaries, not complete
source publications, and do not replace validation against the original text.

Every record needs `accessed_on` (ISO date) because OWASP and MITRE pages are
living references. `load_knowledge_documents` in `src/database.py` validates
required fields, topic and type, unique IDs, HTTPS URLs, and that
`knowledge_base_version` matches the code.
If present, `section` must be a non-empty string.

`retrieval_queries.jsonl` holds synthetic queries, not dataset logs, for
topic-level hit rate@k and precision@k (`src/retrieval_evaluation.py` calls the
hit rate `recall_at_k`). The test
`test_retrieval_recall_on_curated_corpus` enforces recall@3 >= 0.85.
These synthetic queries provide a regression check, not an independent
measurement of document-level retrieval recall or incident severity accuracy.
