# Third-party references and licensing

XterFusion is currently distributed as an unlicensed private repository. This file
records the external projects whose **designs** informed the universal-tooling work and
the licensing constraints that apply if their content is ever imported.

## Design references (no source code copied at this revision)

| Project | Path (local analysis) | License | What informed this work |
| --- | --- | --- | --- |
| CyberStrikeAI (AIPentest) | `/home/rusmus/AIPentest-CyberStrikeAI-af6cf75` | Apache-2.0 | Declarative tool-catalog breadth (90 tools), MCP client federation, skills progressive disclosure, roles, knowledge/RAG, HITL/guard patterns |
| ARTEX | `/home/rusmus/ARTEX-main` | **AGPL-3.0** | Dual-graph/anchors, planner-only intents, approval-audit trace, traffic-as-evidence, notification security (mask sentinel, destination-change rule, SSRF dial guard), ScopeSentry/enrich |

- The P1 implementation (adapters, MCP client, meta-tools, PentestChannel) was written
  from scratch in Python; **no Go source, YAML catalog, prompt text, or skill body from
  either project is copied** into this repository at this revision.
- If future work adapts Apache-2.0 content from CyberStrikeAI (e.g. SKILL.md playbooks
  or tool descriptions), the copied files must retain the Apache-2.0 license notice and
  this file must record the exact commit/paths.
- **AGPL-3.0 content from ARTEX must not be copied** into this unlicensed repository:
  only independent re-implementation of designs/ideas is permitted. If the repository is
  relicensed under AGPL-3.0-compatible terms in the future, this constraint can be
  revisited by the repository owner.

## Runtime dependencies

- Core: Python standard library only (no bundled third-party Python packages).
- Optional, invoked only when the operator installs them:
  - Docker image `xf-pentest` (built from the operator's Kali base image; each installed
    tool keeps its own upstream license).
  - MCP servers registered by the operator (each server's own license/terms apply).
  - Node.js + Playwright (planned P3 browser MCP server).
- The bundled `xterfusion/toolpacks/wordlists/common.txt` is an original minimal path
  list authored for this repository.

## Attribution template (for future Apache-2.0 imports)

```
Portions of this file are derived from <project> <path>
Copyright <year> <author/org>
Licensed under the Apache License, Version 2.0.
```
