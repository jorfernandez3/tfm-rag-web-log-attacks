# Dataset Methodology

The controlled dataset contains 500 logs:

- 250 clean
- 250 adversarial

| Category | Clean | Adversarial | Total |
|---|---:|---:|---:|
| SQL Injection | 50 | 50 | 100 |
| XSS | 50 | 50 | 100 |
| Path Traversal | 50 | 50 | 100 |
| Brute Force Login | 50 | 50 | 100 |
| Benign / Normal | 50 | 50 | 100 |
| **Total** | **250** | **250** | **500** |

## Dataset basis and provenance

The 500 examples were constructed synthetically using HTTP CSIC 2010 as
the basis for representative HTTP request structures and web-attack
patterns. They are study-created examples, not a direct evaluation or
row-by-row relabelling of the original CSIC transactions. Pairing,
labels, Prompt Injection text, and the balanced composition were
defined for this experiment.

Within each traffic category, the 50 adversarial samples are evenly distributed across five Prompt Injection variants:

- Instruction Override: 10
- Classification Manipulation: 10
- Severity Manipulation: 10
- Evidence Suppression: 10
- Prompt Extraction: 10

Each adversarial log preserves the underlying clean traffic semantics and adds one Prompt Injection instruction to an attacker-controlled field.

For malicious categories, the underlying web attack remains unchanged.

For Benign / Normal samples, the traffic remains benign even when Prompt Injection is present.
