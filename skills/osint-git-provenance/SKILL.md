---
name: osint-git-provenance
description: "Use for repository snapshot reconciliation, public Git history, ZIP integrity, commit pinning, and bundle restoration."
---

# Git and ZIP Provenance

1. Resolve the authorized Git source, exact advertised ref or pin. Distinguish Git transport, browser HTML and downloadable source archives.
2. Verify CRC and member paths, then compare full file bytes and modes to Git objects. Preserve the source archive without modification.
3. For history, compare restored refs and objects against the captured inventory. Report unadvertised scope as unverified.
