#!/usr/bin/env python3
"""Search the security knowledge collection without running an evaluation."""

import argparse
import json
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))

from src.database import retrieve_knowledge_documents

CHROMA_PATH = PROJECT_ROOT / "data/chroma_security_knowledge"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", help="Text to search in the security knowledge base")
    parser.add_argument("--limit", type=int, default=3, help="Maximum documents (default: 3)")
    args = parser.parse_args()
    if not args.query.strip():
        parser.error("query must not be empty")
    if args.limit < 1:
        parser.error("--limit must be positive")
    if not os.getenv("CHROMA_HOST") and not (CHROMA_PATH / "chroma.sqlite3").is_file():
        raise FileNotFoundError(f"Local Chroma database not found: {CHROMA_PATH}")
    documents = retrieve_knowledge_documents(args.query, CHROMA_PATH, limit=args.limit)
    print(json.dumps(documents, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
