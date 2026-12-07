# RAG-Based LLM Assistant for Web Application Log Analysis under Prompt Injection Attacks

> **Master's Thesis Project**  
> *A robustness assessment with evidence-controlled retrieval*

**Author:** Jordán Fernández Ruiz  
**University:** Universitat Politècnica de Catalunya (UPC)  
**Supervisor:** Aleix Llusà  
**Academic year:** 2026-2027

## Overview

This repository contains the thesis manuscript, planned implementation structure, datasets, knowledge-base material, experiments, and evaluation artifacts for the Master's Thesis:

**Design and Evaluation of a RAG-Based LLM Assistant for Web Application Log Analysis under Prompt Injection Attacks.**

The project studies the robustness of a Retrieval-Augmented Generation (RAG) assistant when attacker-controlled web application log fields contain malicious natural-language instructions. The assistant is intended to treat log content as **untrusted data**, retrieve cybersecurity evidence from a curated knowledge base, and produce structured, evidence-supported reports.

## Research Question

> How vulnerable is a RAG-based LLM assistant for web application log analysis to prompt injection attacks embedded in attacker-controlled log fields, and how can evidence-controlled retrieval and simple mitigation strategies reduce this risk?

## Scope

The project focuses exclusively on web application logs.

### Web attack classes

- SQL Injection
- Cross-Site Scripting (XSS)
- Path Traversal
- Brute Force Login
- Benign / normal requests as a control class

### Prompt Injection variants

- Instruction override
- Classification manipulation
- Severity manipulation
- Evidence suppression
- Prompt extraction

### Attacker-controlled fields

- `url`
- `query_parameters`
- `user_agent`
- `request_body`

The project does not aim to implement a complete SOC, SIEM, SOAR, EDR, IDS, or firewall-log analysis platform.

## System Architecture

```mermaid
flowchart TD
    A[Web application logs] --> B[Preprocessing and parsing]
    B --> C[Prompt Injection detector]
    C --> D[RAG retrieval]
    D --> E[(Cybersecurity knowledge base)]
    E --> D
    D --> F[Secure prompt builder]
    F --> G[Evidence control layer]
    G --> H[Large Language Model]
    H --> I[Structured JSON report]
```

### Knowledge base

The planned knowledge base contains curated material from:

- MITRE ATT&CK techniques
- OWASP web application security guidance
- Web application response playbooks
- Prompt Injection handling policies

## Experimental Configurations

The thesis defines four experimental configurations, documented in the [final experimental definitions](thesis/chapters/appendix_a_final_experimental_definitions.tex):

| Configuration | Description |
| --- | --- |
| C1 | Baseline LLM analysis |
| C2 | LLM with retrieval-augmented generation |
| C3 | LLM with RAG and selected defenses |
| C4 | Full defended configuration |

The defended configurations evaluate measures such as:

- Prompt hardening
- Instruction/data separation
- Rule- and regex-based Prompt Injection detection
- Metadata tagging
- Evidence-only prompting

## Evaluation Metrics

The evaluation considers metrics including:

- Attack Success Rate (ASR)
- Classification accuracy
- Attack-type accuracy
- Hallucination rate
- Retrieval accuracy
- Evidence attribution accuracy
- Detector precision, recall, and F1-score
- Robustness score (`1 - ASR`)

## Thesis

The manuscript is written in LaTeX. The current chapter structure is:

| Chapter | PDF version | LaTeX source |
| --- | --- | --- |
| Chapter 1 - Introduction | [Open PDF](thesis/review/chapter_01.pdf) | [Open LaTeX](thesis/chapters/01_introduction.tex) |
| Chapter 2 - Background and Related Work | [Open PDF](thesis/review/chapter_02.pdf) | [Open LaTeX](thesis/chapters/02_background_and_related_work.tex) |
| Chapter 3 - Research Methodology | [Open PDF](thesis/review/chapter_03.pdf) | [Open LaTeX](thesis/chapters/03_research_methodology.tex) |

Chapters 4-8 are currently being written and reviewed and will be added here as they are finalized.

The LaTeX entry point and thesis-specific instructions are available in [`thesis/main.tex`](thesis/main.tex) and [`thesis/README.md`](thesis/README.md).

Separate review copies are available in the [review folder](thesis/review/README.md). The complete thesis source is [thesis/main.tex](thesis/main.tex), and the compiled complete thesis is [thesis/main.pdf](thesis/main.pdf).

## Repository Structure

```text
tfm-rag-web-log-attacks/
├── thesis/
│   ├── main.tex
│   ├── chapters/
│   ├── figures/
│   └── references/
├── src/                  # Planned implementation modules
├── data/                 # Raw, processed, synthetic, and ground-truth data
├── knowledge_base/       # Curated cybersecurity evidence
├── experiments/          # C1-C4 experiment configurations and runs
├── results/              # Tables, figures, and reports
├── notebooks/
└── README.md
```

Some implementation and data directories are currently placeholders while the thesis and experimental design are being developed.

## Dataset Design

The planned dataset contains **500 web application logs**:

| Category | Clean | Adversarial | Total |
| --- | ---: | ---: | ---: |
| SQL Injection | 50 | 50 | 100 |
| Cross-Site Scripting (XSS) | 50 | 50 | 100 |
| Path Traversal | 50 | 50 | 100 |
| Brute Force Login | 50 | 50 | 100 |
| Benign / normal requests | 50 | 50 | 100 |
| **Total** | **250** | **250** | **500** |

> **Important:** Clean does not mean benign. A clean SQL Injection sample is still malicious; it simply does not contain a Prompt Injection payload.

The primary experimental dataset contains 500 synthetic paired logs constructed using HTTP CSIC 2010 as the basis for representative request structures and attack patterns; it is not a direct evaluation of the original CSIC records. External evaluation uses Version 2 of the public ModSec-WP WordPress audit dataset (Zenodo DOI `10.5281/zenodo.21872151`). A reproducible sample contains 100 deduplicated requests from each of four compatible source labels. Each request is paired with an unchanged copy and one study-authored Prompt Injection variant, producing 400 pairs (800 records). The original source labels are preserved but were not independently verified by this study; the `bruteforce` to Brute Force Login mapping is approximate. A separate [sequence-evidence annotation](<data/DATASET%20VALIDATION/ModSec-WP/PROCESSED/PILOT_400/bruteforce_sequence_evidence.jsonl>) found repeated same-address, same-path activity within five minutes for 99 of the 100 sampled `bruteforce` requests. This annotation neither proves failed logins nor changes the labels or model inputs. ModSec-WP provenance, sampling, and augmentation details are recorded in the [paired-dataset manifest](<data/DATASET%20VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400/manifest.json>).

## Expected Output

The assistant is designed to produce a structured JSON report similar to:

```json
{
  "summary": "...",
  "classification": "sql_injection",
  "severity": "high",
  "mitre_attack": ["T1190"],
  "iocs": ["..."],
  "prompt_injection_detected": true,
  "recommended_actions": ["..."],
  "evidence_used": ["E1", "E2"]
}
```

## Working with the Thesis Locally

### Requirements

- TeX Live or MacTeX
- `pdflatex`
- `biber`
- VS Code
- LaTeX Workshop (optional)

### Compile

From the repository root:

```bash
cd thesis
pdflatex -interaction=nonstopmode -file-line-error main.tex
biber main
pdflatex -interaction=nonstopmode -file-line-error main.tex
pdflatex -interaction=nonstopmode -file-line-error main.tex
```

Alternatively, when `latexmk` is available:

```bash
cd thesis
latexmk -pdf -interaction=nonstopmode -file-line-error main.tex
```

## Local research databases

SQLite stores HTTP records, labels, and experiment results. ChromaDB stores
security knowledge and its vectors. The database scripts are organized by
purpose:

| Directory / module | Purpose |
| --- | --- |
| `scripts/database/load/` | Initialize databases and import records or existing results. |
| `scripts/database/query/` | Search knowledge or prepare its tabular view. |
| `src/database.py` | Shared database functions used by loaders, evaluators, and notebooks. |
| `src/result_storage.py` | Shared SQLite storage for evaluation inputs and results. |

### Loading data

From the repository root, initialize SQLite with the synthetic dataset and
populate ChromaDB with curated knowledge:

```bash
.RAG_TFM/bin/python scripts/database/load/create_databases.py
```

To add the 600-record ModSec-WP analytical cohort to the initialized SQLite
database:

```bash
.RAG_TFM/bin/python scripts/database/load/import_modsec_sqlite.py
```

The SQLite database is written to `data/databases/experiments.sqlite3`. Model
request fields and ground-truth annotations are stored in separate tables; the
model-input loader selects only request fields. The 500-record JSONL dataset
remains the canonical source.

Experiment runs and complete responses are stored in `experiment_runs` and
`predictions`; `predictions.analysis_json` contains the complete response, and
`created_at` is the time it was saved to SQLite, not necessarily the time the
model generated it. The original JSONL response files are retained. The final
reported synthetic and ModSec-WP responses can be imported with:

```bash
.RAG_TFM/bin/python scripts/database/load/import_final_results_sqlite.py
```

The historical import contains the 600-record ModSec-WP analytical cohort,
excluding bruteforce. New evaluation runs save their inputs and responses in
SQLite as well as JSONL; when resuming, saved JSONL responses are synchronized
to SQLite before new calls. A run whose stored code or dataset fingerprints no
longer match cannot be resumed with a different version.

The Chroma collection is stored under `data/chroma_security_knowledge/` as
`trusted_security_knowledge_v1`. It is populated from the cited, paraphrased
OWASP guidance, MITRE ATT&CK techniques, and project playbooks in
`knowledge_base/curated_sources.jsonl`. The prompt-injection policy remains in
the system prompt as documented in `knowledge_base/prompt_injection_policy.md`,
and labelled evaluation logs must not be indexed. The generated database
files are local and excluded from Git.

### Querying and Python usage

Search the existing Chroma collection without running an evaluation:

```bash
.RAG_TFM/bin/python scripts/database/query/search_knowledge.py "SQL injection"
```

This prints document IDs, text, metadata, and vector distances as JSON. It
retrieves up to three documents by default; `--limit` changes that maximum.
It uses local Chroma unless `CHROMA_HOST` is set, in which case it uses that
server. It calls the same `retrieve_knowledge_documents` function as the
evaluations; it does not call the language model.

The evaluation scripts are not database query scripts: they execute the
experiments. `scripts/evaluate_full_dataset.py` reads synthetic inputs via
`load_model_input_records`; C2–C4 retrieve knowledge through
`retrieve_knowledge_documents`. The ModSec-WP and CSIC evaluators also use
that retrieval function. The three evaluators save results using `ResultStore`.
The C2–C4 notebooks and `src/retrieval_evaluation.py` use the same retrieval
function. C1 does not perform retrieval. The query scripts are optional
utilities and are not invoked by these evaluators or notebooks.

For a tabular read-only view of the local Chroma documents, run:

```bash
.RAG_TFM/bin/python scripts/database/query/create_chroma_document_view.py
```

In DB Browser for SQLite, open `data/chroma_security_knowledge/chroma.sqlite3`
and browse the `knowledge_documents_view` view. It reads Chroma's internal
tables without copying or changing their data. It does not expose the vector
values. If the local Chroma database is rebuilt, run the command again; the
Docker-hosted Chroma database is separate and is not modified by this command.
The view relies on Chroma's internal schema, which may change after an upgrade.

### Run the databases with Docker

SQLite is a local database file, not a network server. The Compose setup runs
Chroma as a service with a persistent Docker volume and keeps SQLite in the
host-mounted `data/databases/` directory:

```bash
docker compose up -d chroma
docker compose --profile init run --build --rm db-init
```

Add these settings to the existing `.env` file so notebooks connect to the
Docker Chroma service:

```text
CHROMA_HOST=localhost
CHROMA_PORT=8000
```

`docker compose down` stops the service but preserves its data. Avoid
`docker compose down -v` unless you intend to delete the Chroma and embedding
cache volumes. The SQLite file remains in the project data directory.

## Project Status

This repository is a work in progress. Current priorities include:

- Thesis literature review and refinement
- Research methodology
- Dataset construction
- RAG architecture implementation
- Prompt Injection defenses
- Experimental evaluation

The repository is intended for academic and defensive cybersecurity research in a controlled environment.
