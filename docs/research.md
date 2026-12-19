# AI OSINT Market Research: Alternatives & Competitors

**Date:** December 2026  
**Scope:** AI-powered open-source intelligence (OSINT) platforms, investigation workspaces, threat-intelligence suites, open-source agents/api frameworks and adjacent research tools.  
**Method:** Vendor sites, official pricing pages, product documentation, funding/press coverage, third-party buyer data (Vendr, Capterra) and industry survey coverage.  
**Caveat:** Vendor claims are not independently verified. Prices are listed or indexed as of December 2026; enterprise quotes vary. Vendr/Capterra figures are third-party buyer estimates, not vendor list prices.

---

## Executive Summary

The generic “AI chatbot + OSINT search” space is crowded and commoditizing. The market is splitting into three groups:

1. **Enterprise OSINT and threat-intelligence suites** adding agentic AI and MCP.
2. **AI-native investigation workspaces** selling cited, source-linked research at self-serve prices.
3. **Open-source and local-first agents** setting the floor price at $0.

The opening is not more data or another chat box. It is:

- **An OSINT-specific harness** — a runtime that governs tools, models, evidence, policy and evaluation.
- **Evidence-grade, continuously monitored, workflow-specific investigation** for buyers priced out of enterprise suites and underserved by technical open-source tools.

**Implication for Scout AI:** do not build another packaged OSINT application. Build the harness layer: research map, evidence model, MCP tool governance, reproducible agent runs and evaluation. See [`docs/gap-and-goals.md`](./gap-and-goals.md).

---

## 1. Market Map

| Layer | Representative players | What they sell | Price signal |
|---|---|---|---|
| **Enterprise CTI / dark web** | Recorded Future, Flashpoint, ZeroFox, Cybersixgill, Intel 471, Flare | Threat intelligence, dark-web data, brand/risk monitoring, AI assistants, MCP/API | Recorded Future median ~$72.7k/yr (range $27k–$215k, Vendr); Flashpoint quote-only |
| **Government / law-enforcement suites** | Babel Street, Fivecast, Penlink, Blackdot Videris, Tadaweb, ShadowDragon | Broad collection, monitoring, identity resolution, link analysis, evidence, compliance | Quote-only; typically five/six figures annually |
| **Investigation / link-analysis platforms** | Maltego, Social Links, Skopenow | Graph analysis, data connectors, social/dark-web collection, case reports | Maltego €0 / €3k / €7.5k per year; Skopenow median ~$23.8k/yr; Social Links quote-only |
| **AI-native agentic OSINT** | Nexus, Sixtyfour, Intrace, OSINT Pilot, Y2 | Natural-language research agents, cited findings, case workspaces, APIs | ~€119–€390/mo, usage credits, or ~$18–$20/investigation |
| **Prosumer / local-first** | DeepState, Aether | Desktop case boards, research assistant, evidence logs, bring-your-own model | $29–$49/mo; Aether free/open source |
| **Open-source agents / tool bundles** | OpenOSINT, Aether, SpiderFoot | Self-hosted agents, tool wrappers, MCP servers, graph views | Free; paid hosting/support optional |
| **General agent frameworks** | LangGraph, PydanticAI, OpenAI Agents SDK, Claude Agent SDK | Tool calling, graphs, memory, deployment primitives | Open source or usage-based |
| **Horizontal AI substitutes** | ChatGPT, Claude, Gemini, Perplexity Deep Research | Open-web research and synthesis | $20–$200/mo; weak provenance and case management |

---

## 2. Competitor Profiles

### 2.1 AI-Native Agentic OSINT

#### Nexus by Next Sight
- **Positioning:** Agentic OSINT workspace for public- and private-sector investigators.
- **Strengths:**
  - 47 investigative skills across research, identity, business/financial risk, media, infrastructure, Web3 and relationship analysis.
  - Source-linked findings with retained evidence records and citations.
  - Case files, BLUF briefs, PDF export, graph analysis on Agency plan, optional chain of custody.
  - Public-profile discovery across 200+ social platforms.
  - EU company and EU data hosting.
- **Pricing:** Pro €119/mo (400 credits, 43 skills); Agency €219/mo (800 credits, all 47 skills, graph, encrypted notes). Annual billing 5% less. No free plan or trial.
- **Opening:** No monitoring/alerts; teams plan not yet available; no proprietary data moat; credits may constrain heavy use. Closest direct competitor for a prosumer/SMB agentic OSINT product.

#### Sixtyfour
- **Positioning:** AI research agents for people and companies; “research infrastructure for decisions that can’t afford to be wrong.”
- **Strengths:**
  - Cited findings across public records, web pages, archives and documents.
  - Research APIs, Atlas deep investigations, Lattice cross-research relationship graph, Agentic KYB.
  - Publishes the RECON benchmark: 23 systems tested; Sixtyfour XHigh ranked first at 70.6% weighted accuracy, with 85.9% precision.
  - Strong fit for financial crime, fraud/trust and safety, workforce risk, threat investigations.
- **Pricing:** Free 64 credits; credit-based self-serve plans and enterprise/custom tiers; advanced tiers/Atlas on request.
- **Opening:** People/company-centric rather than a general OSINT case and monitoring suite; deepest capabilities gated to enterprise.

#### OSINT Pilot by Pentester
- **Positioning:** Automated AI investigations for law enforcement.
- **Strengths:**
  - Six parallel agents covering breach intelligence, social footprint, public records, identity resolution and browser automation.
  - Reports with sourced findings and confidence scores in roughly 10–20 minutes.
  - Usage-based pricing: $200 for 10 investigations (~$20 each); 100 for $1,800 (~$18 each).
  - Carahsoft public-sector partnership announced December 2026.
- **Opening:** Law-enforcement-only and US/breach-heavy; limited public detail on provenance and evidence handling.

#### Intrace
- **Positioning:** Protective intelligence and OSINT investigation platform for corporate security, executive protection, law enforcement and due diligence.
- **Strengths:** Real-time digital and physical risk monitoring; OSINT search; graph; social vault; AI-synthesized profiles; investigations suite.
- **Pricing:** Quote-based; Capterra lists from ~$390/user/mo.
- **Opening:** Higher price point and corporate-security focus; less general-purpose research workflow.

#### Y2
- **Positioning:** Real-time OSINT platform and intelligence API.
- **Strengths:** Situation Room with 100+ feeds, multi-model AI chat, private projects, briefings, automations, API and MCP.
- **Pricing:** Lite $50/yr, Pro $200/yr, Elite $2,000/yr (annual billing).
- **Opening:** Monitoring and briefing-first, not a deep case/evidence workspace.

### 2.2 Incumbents Adding AI

#### Maltego
- **Positioning:** Category incumbent for link analysis and digital investigations.
- **Strengths:**
  - Graph, Search, Monitor, Evidence, Hunchly web capture and a large data/connector ecosystem.
  - Maltego One browser platform launched 2025; AI Assistant in Graph (Browser) and Search for summaries, Q&A, data cleaning and reporting.
  - Strong government, law-enforcement and enterprise footprint.
- **Pricing:** Basic free (200 credits/mo); Entry €3,000/yr; Professional €7,500/yr; Enterprise custom.
- **Opening:** Expensive and steep learning curve; AI is an assistant inside a graph/data platform rather than agent-first from scratch. Desktop legacy.

#### Social Links
- **Positioning:** OSINT data and investigation platform for government, law enforcement, cybersecurity and corporate investigations.
- **Strengths:**
  - 850+ open sources and 1,700 extraction methods across social media, messengers, blockchains and dark web.
  - SL Crimewall investigation workspace, OSINT API, AI-powered link analysis and automation.
  - Strong identity and social-media coverage.
- **Pricing:** Quote-only; API packages volume-based.
- **Opening:** Enterprise sales motion and opaque pricing; platform-heavy.

#### Skopenow
- **Positioning:** AI-powered OSINT for fraud, threat, insurance, law-enforcement and corporate investigations.
- **Strengths:** Workbench reports, Link Analysis, Grid, Pre-Check; captured pages, metadata and hashes; reports exportable as PDF.
- **Pricing:** Quote-only; Vendr reports a median of ~$23,760/yr (range ~$14,850–$32,438).
- **Opening:** Annual-contract pricing and enterprise buying; less self-serve.

#### Fivecast / Babel Street / Penlink / Blackdot / Tadaweb / ShadowDragon
- **Fivecast:** ONYX, MATRIX, LUNEX; generative and agentic AI; user-trainable models; billions of data points; private segregated SaaS; ISO 27001; government/defense/LE focus.
- **Babel Street:** Insights Investigator launched May 2026; agentic AI across thousands of sources in 200+ languages; identity, threat and vendor risk.
- **Penlink:** CoAnalyst360 persistent multi-agent framework across OSINT, digital evidence and live communications; 1,000+ agencies; CJIS/SOC 2/ISO compliance.
- **Blackdot Solutions:** Videris Automate agentic AI for collection, entity disambiguation, network/risk analysis and reporting; auditability and human-in-the-loop; financial-crime and public-sector focus.
- **Tadaweb:** “Small Data OSINT” operating system; AI-enhanced, human-centric; raised $20M in June 2025.
- **ShadowDragon:** Horizon platform with Identity, Investigate (link analysis), Monitor and SocialNet API; SOC 2 Type II; LE/government/corporate.
- **Pricing:** All quote-only; typically enterprise-level contracts.
- **Opening:** Long sales cycles, high cost and heavy platforms. Room for fast, self-serve, narrowly focused tools.

#### Recorded Future / Flashpoint
- **Recorded Future:** Intelligence Graph over a million sources; Recorded Future AI; MCP generally available with 80+ tools, including write-capable watchlists. Enterprise CTI buyer.
- **Flashpoint:** Open/deep/dark-web data, AI assistant, MCP server, expert analysis; Forrester Wave customer favorite in 2026.
- **Pricing:** Recorded Future median ~$72.7k/yr (Vendr); Flashpoint quote-only.
- **Opening:** Different buyer and price point; overkill for general OSINT and SMB/prosumer cases.

### 2.3 Prosumer, Local-First and Open Source

#### DeepState
- **Positioning:** Local-first investigation workspace and research assistant.
- **Strengths:** Desktop app for Windows/macOS/Linux; 70+ research tools; cases, client records, evidence log and hash-chained evidence trail; PDF dossiers and encrypted sharing; included AI or BYO Claude/ChatGPT/OpenRouter/Ollama; 14-day trial.
- **Pricing:** $29/mo Personal; $49/mo Pro; enterprise $29–$49/seat/mo.
- **Opening:** Mostly public/open sources and your own APIs rather than commercial breach/dark-web data; desktop-first; smaller ecosystem.

#### OpenOSINT
- **Positioning:** Open-source OSINT agent and hosted Investigator Board; the closest existing application to the original Scout idea.
- **Strengths:**
  - MIT license; 21 public-source tools; natural-language chat; MCP server; Claude Code plugin; CLI and local web UI with graph and globe.
  - Passive-by-default tool policy with noise labels, tool-call caps and explicit active-tool opt-in.
  - Real Python tool execution; findings tied to the tool call that produced them.
  - Hosted Investigator Board with sourced company lookups, confirmed connections and signed PDF reports; browser-encrypted saved cases.
  - Hosted board is free for verified law-enforcement/public agencies.
- **Pricing:** Agent and code are free under MIT. Commercial support/contract plans: Starter €300/yr, Business €600/yr, Enterprise €1,000+/yr. No product paywall.
- **Traction:** ~2,100 GitHub stars, ~327 forks, active releases (v2.41.0 as of research), solo maintainer.
- **Limitations as a harness:** Fixed ~21-tool set; an application rather than a general tool registry/runtime; entity provenance graph rather than a full research map of questions/hypotheses/evidence/gaps; limited monitoring, team review, policy engine, evaluation and orchestration extensibility.
- **Relevance to Scout AI:** Prior art only. It validates demand for AI OSINT and local/agentic workflows, but it is not a dependency, base, fork target or integration. Scout operates at the harness layer.

#### Aether
- **Positioning:** Desktop AI OSINT agent with a live knowledge graph.
- **Strengths:** MIT license; macOS/Windows (Linux via dev setup); Claude/ChatGPT/Gemini/Ollama; ~20 bundled command modules plus API modules; numbered evidence log; graph with confirmed/lead/candidate/excluded states; permission levels and OS sandbox; hosted version at aetheria.tools.
- **Pricing:** Free/open source; hosted option.
- **Opening:** Desktop-first, technical, no enterprise data or compliance suite. Strong signal that graph + citations + local models are becoming commodity expectations.

#### SpiderFoot and OSINT Framework
- **Positioning:** Legacy open-source scanner (SpiderFoot, 200+ modules) and curated directory of OSINT resources.
- **Opening:** Broad but standalone/scanner-oriented; not agent-native case workspaces. Useful as data/tool sources or comparison points.

---

## 3. Market Dynamics

1. **Agentic AI is now table stakes.**  
   Babel Street launched Insights Investigator in May 2026; Penlink launched CoAnalyst360; Blackdot shipped Videris Automate; Maltego launched Maltego One with an AI Assistant; Fivecast markets generative and agentic AI. A “chat with sources” product is no longer differentiated.

2. **MCP is becoming the distribution layer.**  
   Recorded Future MCP exposes 80+ tools; Flashpoint has an MCP server; OpenOSINT, Sixtyfour and Y2 expose MCP/API. Buyers increasingly want intelligence inside Claude/ChatGPT/Cursor rather than another destination tool. This creates demand for a harness that can govern many MCP tools rather than another single tool server.

3. **Evidence and auditability are the trust battleground.**  
   Citations alone are not enough. Leading products separate supported findings from possible matches, contradictions and information gaps; retain evidence records; hash reports; log chain of custody; and defend against prompt injection from web content.

4. **Buyers face both data glut and data scarcity.**  
   Blackdot’s *State of OSINT 2025* found data access and information overload are the top barriers. Around three-quarters expect AI’s greatest impact in collection, processing and analysis. Public-sector respondents are less optimistic about AI (62% positive vs 70% overall). This argues for curated sources, transparent limits and human review.

5. **Pricing is barbelled.**  
   Self-serve tools sit around $29–€219/mo or $18–$20 per investigation. Enterprise platforms are €3k–$70k+/yr with quote-only sales. There is room for a transparent $100–$500/mo team product with a free trial and monitoring, and for developer/OSS adoption.

6. **Consolidation and funding are active.**  
   Maltego acquired Hunchly in May 2025; Penlink merged with Cobwebs in 2023; Tadaweb raised $20M; Golden Owl raised €1.4M. Incumbents will keep buying capture, data and agentic capabilities.

7. **General agent frameworks solve the loop, not the domain.**  
   LangGraph, PydanticAI, OpenAI Agents SDK and Claude Agent SDK provide tool calling, state machines and deployment. None provides an OSINT research-map schema, evidence model, tool-risk taxonomy, policy gates or domain benchmark. That is the harness gap.

---

## 4. Whitespace and Opportunities

Ranked by attractiveness:

1. **An OSINT-specific harness, not another app.**  
   The market has many packaged agents and many generic agent frameworks, but no widely adopted OSINT-specific harness that owns research state, provenance, tool governance, replay and evaluation. This is Scout AI’s core thesis.

2. **Evidence-first, continuously monitored, team-ready mid-market workspace.**  
   Nexus validates the agentic OSINT workspace but does not monitor/alert, has no trial, and team plans are not yet available. DeepState is local and lacks commercial data. Skopenow/Maltego are expensive. A team product combining always-on monitoring, on-demand deep investigation, source-linked evidence and a free trial is a clear gap.

3. **Private/local-first + bring-your-own model, keys and data + MCP-native.**  
   Aether and OpenOSINT prove demand but are packaged tools rather than harnesses. An open-core or private-deployment harness for regulated SMBs, EU teams and journalists could differentiate on trust and cost.

4. **Vertical depth instead of generic OSINT.**  
   Pick one workflow where Scout can own the outputs and connectors:
   - SMB third-party due diligence and vendor fraud
   - Insurance claims/fraud investigation
   - Investigative journalism verification
   - Financial-crime EDD/KYC for mid-market
   - Security/domain and identity investigations

5. **Verification and benchmarking as a feature/moat.**  
   Only Sixtyfour publishes a real benchmark (RECON). A public benchmark covering citation accuracy, false-positive rate, identity resolution, time-to-result and cost-per-case would make “evidence-first” credible.

6. **Distribution through MCP, API and browser extension.**  
   Land inside Claude/ChatGPT/Cursor with an MCP server or browser extension; let users escalate from quick research to a Scout case workspace. Pair MCP with evidence retention, monitoring and team workflow to avoid commoditization.

**Avoid head-on:** generic people-search lookups, raw data aggregation, horizontal chat research and enterprise CTI feeds. Those are commoditized by ChatGPT/Perplexity or defended by incumbent data and compliance moats.

---

## 5. Implication for Scout AI

The market scan supports the harness thesis:

- **No dominant OSINT-specific harness exists.** Existing open-source projects are apps with fixed tools; enterprise platforms are closed suites; general frameworks lack domain semantics.
- **The research map is a real gap.** Competitors offer entity graphs, citations and case files, but rarely a typed model of questions, hypotheses, leads, evidence, findings, contradictions and gaps.
- **MCP needs governance, not just connectivity.** More tools makes scope, noise, cost, authorization and provenance control more valuable.
- **Evaluation is rare.** A benchmark and replayable runs would differentiate Scout immediately.
- **OpenOSINT et al. are prior art, not foundations.** They prove the application layer is being built; Scout should own the layer underneath and above it: the harness, evidence model and orchestration.

See [`docs/gap-and-goals.md`](./gap-and-goals.md) for the full product thesis, principles, roadmap and open decisions.

---

## 6. Validation Plan

1. **Pick one ICP and wedge:** mid-market due diligence, insurance fraud, journalism, private investigations or developer tooling.
2. **Run hands-on tests** against Nexus, Sixtyfour, DeepState, Maltego free and Y2 free. Treat OpenOSINT as prior art/baseline only; do not adopt it.
3. **Use the same 5 tasks:** person, company, domain, username and image/geolocation.
4. **Score:** citation accuracy, false positives, time-to-result, export quality, evidence retention, privacy and cost per case.
5. **Interview 10 buyers/developers** in the chosen niche; ask what they currently pay for and where the workflow breaks.
6. **Build only after the benchmark and pricing test**, then publish the methodology and results.

---

## 7. Key Sources

- [Maltego pricing](https://www.maltego.com/pricing/)
- [Maltego One launch](https://maltego.com/blog/introducing-a-new-investigation-platform-maltego-one)
- [Social Links](https://sociallinks.io/)
- [Skopenow](https://skopenow.com/)
- [Skopenow pricing data](https://vendr.com/marketplace/skopenow)
- [Fivecast platform](https://fivecast.com/platform-overview)
- [Babel Street agentic launch](https://babelstreet.com/about-us/newsroom/babel-street-launches-agentic-risk-intelligence)
- [Recorded Future platform](https://www.recordedfuture.com/platform)
- [Recorded Future MCP](https://www.recordedfuture.com/blog/mcp-intelligence-layer)
- [Recorded Future pricing data](https://vendr.com/buyer-guides/recorded-future)
- [Flashpoint](https://flashpoint.io/why-flashpoint/)
- [Penlink](https://www.penlink.com/)
- [Blackdot Videris Automate](https://blackdotsolutions.com/blog/announcing-videris-automate)
- [Tadaweb funding](https://tech.eu/2025/06/19/tadaweb-raises-20m-to-scale-human-centric-osint-platform)
- [ShadowDragon](https://shadowdragon.io/)
- [Nexus](https://nexus-osint.ai)
- [Sixtyfour](https://sixtyfour.ai/)
- [Sixtyfour RECON benchmark](https://sixtyfour.ai/research/recon)
- [DeepState](https://getdeepstate.app)
- [OpenOSINT](https://github.com/OpenOSINT/OpenOSINT)
- [OpenOSINT commercial plan](https://openosint.tech/commercial/)
- [OpenOSINT law-enforcement page](https://openosint.tech/law-enforcement/)
- [Aether](https://github.com/fknMega/Aether)
- [Y2 pricing](https://y2.dev/pricing)
- [OSINT Pilot](https://osintpilot.com/)
- [Intrace](https://intrace.ai/)
- [Blackdot State of OSINT 2025 coverage](https://securitybrief.co.uk/story/osint-investigators-battle-data-glut-scarcity-with-ai)

---

## 8. Open Questions

1. Who is the primary buyer: solo investigators/PIs, SMB security/risk teams, enterprise CTI, law enforcement, journalists, or developers building OSINT agents?
2. Is Scout an open-source harness/SDK, a product with a UI, or open-core?
3. Which workflow should Scout own first?
4. Is the deployment model cloud SaaS, local-first/desktop, private cloud, or hybrid?
5. Is the data strategy bring-your-own API keys, reseller/partner data, or proprietary collection?
6. What price point and trial/self-serve motion are acceptable?
