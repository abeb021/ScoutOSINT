# Analysis: `Frangelbarrera/osint-agent-skills` → ScoutOSINT integration

> **Analyzed:** 2026-12-20  
> **Upstream commit:** `5d4bc7bcc6f611c7361998ed50826727ad422e14` (repository reports v1.6.x / MCP server v1.7.0)  
> **Upstream license:** MIT (attribution kept in `src/scout/knowledge/skills.json` and this note)  
> **Decision:** Adopt curated OSINT discipline, playbook guidance and selected passive tools; do not vendor the prompt verbatim or depend on the repository at runtime.

## What the upstream repository is

`osint-agent-skills` is an agent-agnostic OSINT knowledge base plus a small Node MCP server:

- `system-prompt.md` — a long (~3k word) "senior OSINT analyst" persona built around the intelligence cycle, anti-hallucination, source verification, OPSEC, structured analytic techniques (ACH/KAC/Devil's Advocacy), reporting standards and hard ethical refusals.
- `knowledge/` — methodologies, domain guides (`person`, `domain`, `company`, `phone`, `crypto`, `geoint`, `breach`, …), techniques and 9 canonical pivot playbooks (`username-to-identity`, `domain-to-infrastructure`, `email-to-username`, `metadata-to-attribution`, …).
- `ethics/` — anti-hallucination rules, code of conduct, privacy guidelines, jurisdiction/legal frameworks and OPSEC rules.
- `templates/` — report, evidence-log, graph (Mermaid/DOT/JSON), investigation-plan and timeline templates.
- `tools/` + `tools/mcp-server.js` — YAML/JSON tool registries and 24 Node MCP tools (DoH, RDAP, crt.sh, Wayback CDX, Shodan InternetDB, GitHub, urlscan, HIBP, Gravatar, VirusTotal, SecurityTrails, Hunter, Nominatim, BTC/ETH, Mastodon, hash verification).

### Strengths worth adopting

1. **Evidence discipline is explicit and operational** — never fabricate identifiers/tool output; separate tool failure from empty results; label observed vs inferred; cite or retract. This complements Scout's evidence IDs and deterministic claim verifier.
2. **Confidence vocabulary and 2-source rule** — Confirmed/Probable/Unverified/Inferred/Speculative and independence of sources (mirrors/aggregators are not independent).
3. **Source verification frameworks** — CRAAP, lateral reading/SIFT, provenance/originality/context for UGC and red flags.
4. **Structured analytic tradecraft** — competing hypotheses/ACH, key assumptions, devil's advocacy before identity/attribution claims. Scout already has hypothesis/gap/contradiction nodes; guidance maps cleanly onto them.
5. **Passive pivot chains and domain pitfalls** — username/identity pitfalls, registrar vs registrant, CDN vs origin, email-auth interpretation, same-name entity collisions, legal/privacy boundaries.
6. **Selected passive infrastructure tools** — crt.sh, Wayback CDX and Shodan InternetDB fill gaps in Scout's domain/infrastructure workflow without active scanning or keys.

### Caveats / why not copy it verbatim

- **Not a harness:** it assumes an agent with filesystem access to read local Markdown and execute listed CLI tools. Scout is a local harness where only manifests in the configured MCP registry are callable; a verbatim prompt would encourage nonexistent tools or hallucinated capability references. Scout's prompt must defer to `state.tools`.
- **Prompt bloat and duplication:** the upstream prompt repeats ethics/OPSEC/reporting rules across multiple sections and encodes a strict persona/output template. Scout needs a lean, structured-output action planner prompt; long persona text crowds state and harms schema adherence.
- **Policy contradictions:** "pivot by default" and automatic free-tool prefetch conflict with Scout's case scope/authorization and policy/approval gates. Scout keeps pivots passive, in-scope and tool-registry-bound.
- **Legal/jurisdictional overreach:** upstream defaults to a US legal framework and makes broad definitive legal statements. Scout should not present legal advice or assume jurisdiction; it uses the user's case authorization and conservative refusal/approval boundaries.
- **Active/sensitive tool suggestions:** the registry includes active scanners (`nuclei`) and sensitive techniques (facial recognition, breach credential retrieval, dark-web sources). These are explicitly excluded/flagged in Scout's passive-by-default policy and are not bundled.
- **Maintenance inconsistencies:** versions drift (`agent-config.yaml` says 1.5.0, package 1.6.0, server.json 1.7.0), some cross-references point to missing files, and a few technical statements conflict (e.g., calling DoH "authoritative DNS" or suggesting direct authoritative nameserver queries despite the OPSEC rule). Curated distillation avoids propagating those errors.
- **No evidence storage/verification:** upstream uses Markdown evidence logs and `output_hash` helpers. Scout already has SQLite hash-chained events, content-addressed blobs, evidence IDs and claim verification, so the knowledge pack integrates with those instead of duplicating them.

## What was implemented in Scout

1. **Hardened planner system prompt** (`src/scout/runtime/prompts.py`)
   - Rebuilt around Scout's harness contract: only registered tools, evidence IDs, action JSON schema, stopping/budget rules, link-chart actions.
   - Adds anti-fabrication, empty-result vs tool-failure separation, confidence vocabulary, independent-source triangulation, source verification, analytic tradecraft, scope/passive-first/OPSEC/privacy rules, and prompt-injection isolation.
   - Active playbook skill guidance is appended dynamically from the built-in pack (no hardcoded per-playbook prompt duplication).

2. **Built-in OSINT skills pack** (`src/scout/knowledge/`)
   - 10 curated skills: `evidence-integrity`, `source-verification`, `triangulation-confidence`, `analytic-tradecraft`, `scoped-passive-opsec`, `reporting-quality`, plus vertical guidance for `person-username`, `domain-infrastructure`, `company-registry` and `passive-pivots`.
   - Each skill has summary, guidance, checklist, pitfalls and source references; pack metadata records MIT attribution and upstream commit.
   - Playbook names normalize (`person_username` ↔ `person-username`), so all existing playbooks gain prompt guidance automatically.

3. **First-class skill access beyond the prompt**
   - API: `GET /api/skills`, `GET /api/skills/{skill_id}?format=json|markdown`.
   - Scout MCP server tools: `scout_list_skills`, `scout_get_skill`.
   - Python SDK: `ScoutClient.list_skills()`, `ScoutClient.get_skill(id, format=...)`.
   - CLI: `scout skills [skill_id] [--format json|markdown]`.

4. **Selected passive tools from upstream's catalog**
   - Added to the built-in `web` MCP server: `certificate_transparency` (crt.sh), `wayback_snapshots` (Wayback CDX) and `ip_exposure_profile` (Shodan InternetDB, public IP only).
   - Bounded timeouts, input validation, deduped/normalized output, passive-only; no active scanning or target contact.
   - Template policy overrides mark them passive/low-noise with per-minute limits; skills reference them as available only when configured.

## Follow-up opportunities (not done in this pass)

- Add per-finding confidence metadata to the map/report schema and render confidence labels in reports/dossiers (currently confidence guidance is in prompts/summaries; relationship edges already have optional confidence).
- Add optional ACH/assumption-check artifacts or report fields derived from hypotheses/contradictions/gaps.
- Add more upstream passive APIs only behind keys/explicit approval: RDAP IP/ASN enrichment, HIBP breach exposure (never credentials), urlscan, Gravatar.
- Add a sources/limitations section builder directly from gaps/hypotheses/failed tool calls in `ReportBuilder`/dossier exports.
