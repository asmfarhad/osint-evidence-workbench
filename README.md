# OSINT Evidence Workbench

OSINT Evidence Workbench compares catalogue snapshots, checks evidence links and turns outstanding claims into a research queue. It provides ChatGPT skills, a lightweight web comparison UI, a JSON-RPC MCP adapter and a standalone CLI. Core operations use Node.js built-ins and no paid model or API key. The ChatGPT plugin uses the access already available in the host account.

## ChatGPT workflows

The 12 skills under `skills/` cover research orchestration, public-source retrieval, records, source capture, Git and ZIP provenance, directories, media, defensive public-domain context, claim verification, reporting, labs and research boundaries. The MCP service exposes six tools.

| Tool | Input and output |
|---|---|
| `osint_baseline` | Returns the pinned public catalogue reference |
| `osint_catalog_summary` | Summarizes resource rows, URL and label groups |
| `osint_catalog_compare` | Compares structured rows, metadata changes and position drift |
| `osint_capture_digest` | Returns the SHA-256 and byte count of supplied UTF-8 text |
| `osint_claim_matrix` | Validates claim statuses and evidence references |
| `osint_case_review` | Returns a prioritized queue and verifies its input record structure |

The case queue supports a researcher in deciding what to verify next. It does not acquire evidence or make a claim true. Use local byte hashing such as `sha256sum` for arbitrary binary files. The catalogue comparison retains ambiguous duplicate records and uses exact file-independent resource identities.

## Run and verify

Node.js 22 or later. No dependency installation is needed.

```sh
npm test
node bin/workbench.mjs baseline
node bin/workbench.mjs compare before.json after.json
node bin/workbench.mjs review case.json
node bin/workbench.mjs serve
```

The local server binds to `127.0.0.1:8765`. The browser UI compares two user-selected files and offers a JSON result download. For production hosting, expose the Worker from `src/workbench.mjs` behind your chosen authenticated gateway. The private Sites instance supplies the hosting access boundary. Keep generic production deployments behind an authenticated ingress and configure appropriate request limits outside the app.

Example case input:

```json
{
  "objective": "Verify the publication date of a public report",
  "claims": [{"id":"C1","statement":"The report was published on this date","status":"UNRESOLVED","evidence_ids":[]}],
  "evidence": []
}
```

The standalone service uses no paid dependencies and makes no outbound calls on submitted catalogues or cases. Provider availability and ChatGPT plugin access depend on the host account. The repository holds the implementation, tests and skills. The OSINT Framework public catalogue is referenced by commit and digest. See the [upstream project](https://github.com/lockfale/OSINT-Framework) for its source and license.
