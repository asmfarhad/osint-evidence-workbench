---
name: osint-catalogue
description: "Use for tool directory search, catalogue metadata, parameter inventory, exact URL counts, catalogue diffs and duplicate review."
---

# Catalogue Intelligence

1. Use osint_catalog_summary and osint_catalog_compare on supplied catalogue trees where available. For large local catalogue files use the bundled CLI.
2. Keep snapshot digests. Distinguish resource rows, literal URL values, category contexts and link-check queue counts.
3. Match unique resource identities by path, raw name and exact URL. Preserve ambiguous duplicates, distinguish missing metadata and keep numeric positions scoped to one snapshot.
4. Treat publisher status as metadata, and distinguish a link from user-authorized feature operation.

Run the fallback with `python3 scripts/catalog_delta.py before.json after.json`.
