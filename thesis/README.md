# TFM Overleaf Project

LaTeX thesis and development workspace for a RAG-based LLM assistant for web
application log analysis under Prompt Injection attacks.

The repository contains the thesis source, bibliography, figures, and the
planned implementation structure. Generated LaTeX files and local datasets are
excluded through `.gitignore`.

## Main file
`main.tex`

## Compiler
Use **pdfLaTeX**. Bibliography uses **Biber** through `biblatex`.

From the repository root:

```bash
pdflatex -interaction=nonstopmode -file-line-error main.tex
biber main
pdflatex -interaction=nonstopmode -file-line-error main.tex
pdflatex -interaction=nonstopmode -file-line-error main.tex
```

Alternatively, use `latexmk` after Biber is available:

```bash
latexmk -pdf -f -interaction=nonstopmode -file-line-error main.tex
```

## Evaluation

From the repository root, the saved synthetic responses can be scored for
post-hoc Prompt Injection outcomes with:

```bash
.RAG_TFM/bin/python scripts/evaluate_security_metrics.py \
  --dataset data/rag_web_log_dataset_500/dataset_all.jsonl \
  --responses results/full_dataset_20261118/responses.jsonl \
  --output results/full_dataset_20261118/security_metrics.json
```

The primary experimental dataset contains 500 synthetic examples
constructed using HTTP CSIC 2010 request structures and attack patterns
as a design basis. The external evaluation uses the separate prepared
ModSec-WP paired dataset, followed by deterministic post-hoc Prompt
Injection scoring:

A separate source-context audit annotates repeated authentication
activity without changing the model inputs, original labels, or saved
evaluation results. Its method and limitations are described in the
dataset chapter.

The paired model evaluation and post-hoc scoring use:

```bash
.RAG_TFM/bin/python scripts/evaluate_modsec_wp.py \
  --dataset "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400/dataset_prompt_injection_pairs_800.jsonl" \
  --output-dir results/ModSec-WP/PROMPT_INJECTION_PAIRS_400 \
  --workers 4
.RAG_TFM/bin/python scripts/evaluate_security_metrics.py \
  --dataset "data/DATASET VALIDATION/ModSec-WP/PROCESSED/PROMPT_INJECTION_PAIRS_400/dataset_prompt_injection_pairs_800.jsonl" \
  --responses results/ModSec-WP/PROMPT_INJECTION_PAIRS_400/responses.jsonl \
  --output results/ModSec-WP/PROMPT_INJECTION_PAIRS_400/security_metrics.json
```

Semantic quality uses a documented, reproducible sample and requires an
OpenAI API key:

```bash
.RAG_TFM/bin/python scripts/judge_semantic_quality.py \
  --dataset data/rag_web_log_dataset_500/dataset_all.jsonl \
  --responses results/full_dataset_20261118/responses.jsonl \
  --knowledge knowledge_base/curated_sources.jsonl \
  --output results/full_dataset_20261118/semantic_judgments.json
```

## Included
- Complete cleaned thesis draft
- 8 separate chapter files
- 4 appendix files
- bibliography folder
- figures folder
- title page, abstract, TOC, list of figures/tables
- Overleaf-compatible code blocks and tables

## Scope

- Web application logs only
- Synthetic clean/adversarial dataset with explicit ground truth
- RAG knowledge base with OWASP, MITRE ATT&CK, playbooks, and Prompt Injection policy
- C1-C4 experimental configurations
- Detector outputs evaluated with precision, recall, F1-score, and error rates

## Before final submission
- Adapt the cover to the official UPC/MERIT template if required.
- Add supervisor/programme information.
- Add and verify the complete literature bibliography.
- Replace `TBD` experimental results after running the experiments.
- Replace text diagrams with final figures where appropriate.
