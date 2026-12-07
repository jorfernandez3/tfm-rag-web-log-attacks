# CSIC manual reviewer

This is a legacy utility for reviewing the archived CSIC 2010 sample. The
final thesis external evaluation uses ModSec-WP; this reviewer is not
used to produce the reported results.

Open `csic_reviewer.html` in a browser. No extension, server, or additional package is required.

1. Select `data/CSIC 2010/csic_external_validation_200.jsonl`.
2. Filter by confidence or review status. Start with `low` confidence.
3. Select a record, inspect its original HTTP request and candidate reason.
4. Choose the reviewed binary label, reviewed subtype, and review status.
5. Add a comment and save the review.
6. Export `csic_external_validation_200_reviewed.jsonl` or the CSV review log.

Saving a review also stores progress in the browser's local storage. When
the same JSONL is loaded again, reviewed records are restored automatically.
The original JSONL is never overwritten. Export regularly and import the
exported file into version control only after checking it.
