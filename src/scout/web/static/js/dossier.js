import { esc, externalAnchor, fmtTime, hydrateProxiedPhotos, icon, isRenderUnchanged, prefersReducedMotion, safeUrl, state } from "./core.js";
import { openDeleteEntityModal, openEditEntityModal, openMergeEntityModal } from "./diagram.js";
import { selectEvidence } from "./evidence.js";
import { switchTab } from "./shell.js";

function dossierValueText(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "object") {
    if (["string", "number"].includes(typeof value.value)) return String(value.value);
    if (typeof value.identifier === "string") return value.identifier;
    if (typeof value.handle === "string") return value.handle;
    try {
      return JSON.stringify(value);
    } catch (_) {
      return String(value);
    }
  }
  return String(value);
}

function dossierIdentifierList(identifiers) {
  if (Array.isArray(identifiers)) {
    return identifiers.map(dossierValueText).filter(Boolean);
  }
  if (typeof identifiers === "string" && identifiers.trim()) {
    return identifiers.split(",").map((part) => part.trim()).filter(Boolean);
  }
  if (identifiers && typeof identifiers === "object") {
    return Object.entries(identifiers).map(([key, value]) => `${key}: ${dossierValueText(value)}`);
  }
  return [];
}

function dossierAttrEntries(attrs) {
  if (!attrs) return [];
  if (Array.isArray(attrs)) return attrs.map((value, index) => [`#${index + 1}`, value]);
  if (typeof attrs === "object") return Object.entries(attrs);
  return [["value", attrs]];
}

function dossierStatusClass(status) {
  const value = String(status || "").toLowerCase();
  if (["confirmed", "completed", "ok", "closed", "resolved", "verified"].includes(value)) return "pass";
  if (["rejected", "failed", "contradiction", "refuted"].includes(value)) return "fail";
  if (["pending", "awaiting_approval", "needs_review", "open", "candidate", "gap", "suggested"].includes(value)) return "status-awaiting_approval";
  return "";
}

function dossierFormatArgs(args) {
  if (args === null || args === undefined || args === "") return "—";
  let text;
  if (typeof args === "string") {
    text = args;
  } else {
    try {
      text = JSON.stringify(args);
    } catch (_) {
      text = String(args);
    }
  }
  if (!text) return "—";
  return text.length > 140 ? `${text.slice(0, 139)}…` : text;
}

function dossierInitials(value) {
  const text = String(value || "").replace(/^@/, "").trim();
  if (!text) return "?";
  const parts = text.split(/\s+/).filter(Boolean);
  if (parts.length > 1) return parts.slice(0, 2).map((part) => part[0]).join("").toUpperCase();
  return text.slice(0, 2).toUpperCase();
}

function dossierPhotoUrl(item) {
  return safeUrl(item?.photo_url || item?.avatar_url || "");
}

function dossierHeroAvatarMarkup(name, item) {
  const photo = dossierPhotoUrl(item);
  return `
    <div class="dossier-avatar ${photo ? "has-photo" : ""}" aria-hidden="true">
      <span>${esc(dossierInitials(name))}</span>
      ${photo ? `<img data-identity-photo data-photo-url="${esc(photo)}" alt="" loading="lazy" hidden>` : ""}
    </div>
  `;
}

function dossierIdentityAvatarMarkup(name, item, extraClass = "") {
  const photo = dossierPhotoUrl(item);
  return `
    <div class="identity-avatar ${esc(extraClass)}" aria-hidden="true">
      <span class="identity-avatar-initials">${esc(dossierInitials(name))}</span>
      ${photo ? `<img data-identity-photo data-photo-url="${esc(photo)}" alt="" loading="lazy" hidden>` : ""}
    </div>
  `;
}

function dossierIdentityFields(item) {
  const pairs = [];
  const add = (label, value, url = false) => {
    const text = String(value ?? "").trim();
    if (text) pairs.push({ label, value: text, url });
  };
  if (item?.username) {
    const handle = String(item.username).trim();
    add("Username", handle.startsWith("@") ? handle : `@${handle}`);
  }
  add("Email", item?.email);
  add("Phone", item?.phone);
  add("Organization", item?.organization);
  add("Location", item?.location);
  const platforms = Array.isArray(item?.platforms) ? item.platforms.filter(Boolean) : [];
  if (platforms.length) add("Platforms", platforms.join(" · "));
  const profileUrl = safeUrl(item?.profile_url);
  if (profileUrl) add("Profile URL", profileUrl, true);
  return pairs;
}

function dossierIdentityStatusPills(item) {
  const bits = [];
  const status = String(item?.status || "").toLowerCase();
  if (status) {
    bits.push(`<span class="pill identity-status-pill status-${esc(status)}">${esc(status)}</span>`);
  }
  if (item?.confidence !== null && item?.confidence !== undefined) {
    bits.push(`<span class="pill">confidence ${esc(item.confidence)}</span>`);
  }
  return bits.join("");
}

function dossierIdentityEvidenceChips(item) {
  const evidenceIds = Array.isArray(item?.evidence_ids)
    ? item.evidence_ids.filter(Boolean)
    : dossierIdentifierList(item?.evidence_ids);
  if (!evidenceIds.length) return "";
  return `
    <div class="row wrap gap-sm entity-evidence-row">
      <span class="eyebrow">EVIDENCE</span>
      ${evidenceIds.map((evidenceId) => `<button type="button" class="chip-link" data-open-evidence="${esc(evidenceId)}">${esc(evidenceId)}</button>`).join("")}
    </div>
  `;
}

function dossierIdentityFieldRows(item) {
  const pairs = dossierIdentityFields(item);
  if (!pairs.length) return "";
  return `
    <div class="entity-identity-fields">
      ${pairs.map((pair) => `
        <div class="entity-identity-field">
          <span class="lbl">${esc(pair.label)}</span>
          <span class="val">${pair.url ? externalAnchor(pair.value, pair.value, "identity-fact-link") : esc(pair.value)}</span>
        </div>
      `).join("")}
    </div>
  `;
}

function dossierEmptyMarkup() {
  return `
    <div class="dossier-empty">
      <div class="dossier-empty-mark" aria-hidden="true">${icon("compass")}</div>
      <div class="eyebrow accent">DOSSIER EMPTY</div>
      <h3>No dossier data yet</h3>
      <p>Run an investigation to populate the dossier — Scout searches public sources and links every claim to retained evidence.</p>
      <div class="dossier-empty-actions">
        <button class="btn btn-primary" data-dossier-run>Run investigation</button>
        <button class="btn btn-ghost" data-dossier-open-tab="evidence">View retained evidence</button>
      </div>
      <div class="dossier-empty-steps">
        <div><span class="step-num">01</span><strong>Run</strong><span class="muted">Scout plans queries and retains every source snapshot.</span></div>
        <div><span class="step-num">02</span><strong>Link</strong><span class="muted">Profiles, entities, findings and timeline assemble here.</span></div>
        <div><span class="step-num">03</span><strong>Review</strong><span class="muted">Confirm or reject claims, then export a source-linked report.</span></div>
      </div>
    </div>
  `;
}

function dossierSection(id, eyebrow, title, count, body, emptyMarkup, action = "") {
  const countHtml = count === null || count === undefined
    ? ""
    : ` <span class="count">${esc(count)}</span>`;
  return `
    <section class="dossier-section" id="dossier-section-${esc(id)}">
      <div class="dossier-section-head">
        <div>
          <div class="eyebrow">${esc(eyebrow)}</div>
          <h3 class="dossier-section-title">${esc(title)}${countHtml}</h3>
        </div>
        ${action}
      </div>
      ${count === 0 ? `<div class="empty-note">${emptyMarkup}</div>` : body}
    </section>
  `;
}

function dossierFindingCard(finding) {
  const evidence = Array.isArray(finding?.evidence) ? finding.evidence : [];
  const status = finding?.status || "unknown";
  const statusClass = dossierStatusClass(status);
  const citations = evidence.length
    ? evidence.map((ev) => {
        const sourceUrl = ev?.source_url || "";
        const link = safeUrl(sourceUrl)
          ? externalAnchor(sourceUrl, sourceUrl, "citation-url")
          : (sourceUrl ? `<span class="muted small">${esc(sourceUrl)}</span>` : "");
        return `
          <div class="citation-row">
            <button class="chip-link" data-open-evidence="${esc(ev?.id || "")}">${esc(ev?.id || "evidence")}</button>
            ${ev?.domain ? `<span class="citation-domain">${esc(ev.domain)}</span>` : ""}
            ${ev?.title ? `<span class="citation-title">${esc(ev.title)}</span>` : ""}
            ${link}
          </div>
        `;
      }).join("")
    : `<div class="muted small">No linked evidence.</div>`;
  return `
    <article class="dossier-finding">
      <div class="row wrap gap-sm">
        <span class="pill ${statusClass}">${esc(status)}</span>
        ${finding?.confidence ? `<span class="pill">${esc(finding.confidence)}</span>` : ""}
        ${finding?.id ? `<span class="mono muted small">${esc(finding.id)}</span>` : ""}
      </div>
      <div class="finding-claim">${esc(finding?.claim || "Untitled finding")}</div>
      ${finding?.analyst_note ? `
        <div class="analyst-note">
          <span class="eyebrow">ANALYST NOTE</span>
          <p>${esc(finding.analyst_note)}</p>
        </div>
      ` : ""}
      <div class="citation-list">${citations}</div>
    </article>
  `;
}

function renderDossier() {
  const container = document.getElementById("dossier-body");
  if (!container) return;
  const generated = document.getElementById("dossier-generated");
  const dossier = state.dossier;
  const signature = JSON.stringify([
    state.dossierLoading,
    dossier,
    state.activeCase?.title,
    state.activeCase?.question,
    state.activeCase?.selector,
  ]);
  if (isRenderUnchanged("dossier", signature)) return;
  if (!dossier || typeof dossier !== "object") {
    if (generated) generated.textContent = "";
    if (state.dossierLoading) {
      container.innerHTML = `<div class="empty-note" role="status">Loading dossier…</div>`;
      return;
    }
    container.innerHTML = dossierEmptyMarkup();
    bindDossierEvents(container);
    return;
  }
  const summary = dossier.summary && typeof dossier.summary === "object" ? dossier.summary : {};
  const target = dossier.target && typeof dossier.target === "object" ? dossier.target : null;
  const caseInfo = dossier.case && typeof dossier.case === "object" ? dossier.case : (state.activeCase || {});
  const entities = Array.isArray(dossier.entities) ? dossier.entities : [];
  const profiles = Array.isArray(dossier.profiles) ? dossier.profiles : [];
  const queries = Array.isArray(dossier.queries) ? dossier.queries : [];
  const findingsRaw = dossier.findings && typeof dossier.findings === "object" ? dossier.findings : {};
  const confirmed = Array.isArray(findingsRaw.confirmed) ? findingsRaw.confirmed : [];
  const needsReview = Array.isArray(findingsRaw.needs_review) ? findingsRaw.needs_review : [];
  const rejected = Array.isArray(findingsRaw.rejected) ? findingsRaw.rejected : [];
  const timeline = Array.isArray(dossier.timeline) ? dossier.timeline : [];
  const sources = Array.isArray(dossier.sources) ? dossier.sources : [];
  const gaps = Array.isArray(dossier.gaps) ? dossier.gaps : [];
  const identities = Array.isArray(dossier.identities) ? dossier.identities : [];
  const relationships = Array.isArray(dossier.relationships) ? dossier.relationships : [];
  const navigation = dossier.navigation && typeof dossier.navigation === "object" ? dossier.navigation : {};
  const openQuestions = Array.isArray(navigation.open_questions) ? navigation.open_questions : [];
  const hypotheses = Array.isArray(navigation.hypotheses) ? navigation.hypotheses : [];
  const contradictions = Array.isArray(navigation.contradictions) ? navigation.contradictions : [];
  const summaryHasData = ["entities", "findings", "confirmed_findings", "needs_review_findings", "evidence", "sources", "domains", "queries", "gaps", "identities"]
    .some((key) => Number(summary[key] || 0) > 0);
  const hasAny = Boolean(target) || summaryHasData || entities.length || profiles.length || queries.length
    || confirmed.length || needsReview.length || rejected.length || timeline.length || sources.length
    || gaps.length || identities.length || relationships.length || openQuestions.length || hypotheses.length || contradictions.length;
  if (generated) {
    generated.textContent = dossier.generated_at ? `Generated ${fmtTime(dossier.generated_at)}` : "";
  }
  if (!hasAny) {
    container.innerHTML = dossierEmptyMarkup();
    bindDossierEvents(container);
    return;
  }

  const targetName = target?.name || caseInfo.selector || state.activeCase?.selector || "Unassigned subject";
  const targetType = target?.entity_type || "subject";
  const identifiers = dossierIdentifierList(target?.identifiers);
  const aliases = dossierIdentifierList(target?.aliases);
  const notes = target?.notes || "";
  const caseId = caseInfo.id || dossier.case_id || state.activeCaseId || "";
  const domainCount = new Set(sources.map((item) => item?.domain).filter(Boolean)).size;
  const heroTargetRows = dossierIdentityFieldRows(target);
  const heroTargetPills = dossierIdentityStatusPills(target);
  const heroTargetEvidence = dossierIdentityEvidenceChips(target);

  const statChip = (label, value, tone = "") => `
    <div class="dossier-stat ${esc(tone)}">
      <span class="dossier-stat-value">${esc(value ?? 0)}</span>
      <span class="dossier-stat-label">${esc(label)}</span>
    </div>
  `;

  const hero = `
    <div class="dossier-hero">
      <div class="dossier-hero-top">
        <div class="dossier-hero-main">
          ${dossierHeroAvatarMarkup(targetName, target)}
          <div class="dossier-identity">
            <div class="eyebrow accent">${esc(caseId)}</div>
            <h3 class="dossier-target-name">${esc(targetName)}</h3>
            <div class="row wrap gap-sm dossier-target-meta">
              <span class="pill">${esc(targetType)}</span>
              ${heroTargetPills}
              ${identifiers.map((item) => `<span class="pill dossier-identifier">${esc(item)}</span>`).join("")}
            </div>
            ${heroTargetRows}
            ${heroTargetEvidence}
            ${aliases.length ? `<div class="dossier-alias-line"><span class="eyebrow">ALIASES</span> ${aliases.map((item) => `<span class="pill">${esc(item)}</span>`).join(" ")}</div>` : ""}
            ${notes ? `<p class="dossier-notes">${esc(notes)}</p>` : ""}
          </div>
        </div>
        <div class="dossier-case-facts">
          <div class="dossier-fact"><span class="lbl">Case</span><span>${esc(caseInfo.title || state.activeCase?.title || "—")}</span></div>
          <div class="dossier-fact"><span class="lbl">Question</span><span>${esc(caseInfo.question || state.activeCase?.question || "—")}</span></div>
          <div class="dossier-fact"><span class="lbl">Selector</span><span class="mono">${esc(caseInfo.selector || state.activeCase?.selector || "—")}</span></div>
        </div>
      </div>
      <div class="dossier-stats">
        ${statChip("sources", summary.sources ?? sources.length)}
        ${statChip("profiles", summary.profiles ?? profiles.length)}
        ${statChip("confirmed", summary.confirmed_findings ?? confirmed.length, "tone-green")}
        ${statChip("to review", summary.needs_review_findings ?? needsReview.length, "tone-amber")}
        ${statChip("queries", summary.queries ?? queries.length)}
        ${statChip("domains", summary.domains ?? domainCount)}
        ${statChip("entities", summary.entities ?? entities.length)}
        ${statChip("gaps", summary.gaps ?? gaps.length)}
      </div>
    </div>
  `;

  const profilesBody = `
    <div class="dossier-card-grid">
      ${profiles.map((profile) => {
        const url = profile?.url || "";
        const href = safeUrl(url);
        const evidenceIds = Array.isArray(profile?.evidence_ids) ? profile.evidence_ids : dossierIdentifierList(profile?.evidence_ids);
        const fetched = Boolean(profile?.fetched);
        const status = profile?.status || (fetched ? "fetched" : "unfetched");
        return `
          <article class="profile-card">
            <div class="profile-card-head">
              <div class="row wrap gap-sm">
                <span class="pill">${esc(profile?.domain || "web")}</span>
                <span class="pill ${fetched ? "pass" : "status-awaiting_approval"}">${esc(status)}</span>
              </div>
              <span class="muted small">${esc(profile?.provider || "—")}</span>
            </div>
            <div class="profile-title">
              ${externalAnchor(url, profile?.title || url || profile?.domain || "Untitled profile", "profile-link")}
            </div>
            ${url ? `<div class="profile-url mono small">${href ? externalAnchor(url, url, "profile-url") : esc(url)}</div>` : ""}
            <p class="profile-snippet">${esc(profile?.snippet || "No snippet retained.")}</p>
            <div class="profile-foot">
              <span class="eyebrow">EVIDENCE</span>
              <div class="row wrap gap-sm">
                ${evidenceIds.length
                  ? evidenceIds.map((evId) => `<button class="chip-link" data-open-evidence="${esc(evId)}">${esc(evId)}</button>`).join("")
                  : `<span class="muted small">—</span>`}
              </div>
            </div>
          </article>
        `;
      }).join("")}
    </div>
  `;

  const findingsCount = confirmed.length + needsReview.length;
  const findingsBody = `
    <div class="dossier-two-col">
      <div class="dossier-subsection">
        <div class="dossier-subhead">
          <h4>Confirmed findings</h4>
          <span class="count">${confirmed.length}</span>
        </div>
        <div class="stack">
          ${confirmed.length
            ? confirmed.map(dossierFindingCard).join("")
            : `<div class="empty-note">No confirmed findings yet. Confirm a reviewed finding to add it here.</div>`}
        </div>
      </div>
      <div class="dossier-subsection">
        <div class="dossier-subhead">
          <h4>Needs review</h4>
          <span class="count">${needsReview.length}</span>
        </div>
        <div class="stack">
          ${needsReview.length
            ? needsReview.map(dossierFindingCard).join("")
            : `<div class="empty-note">No findings waiting for review.</div>`}
        </div>
      </div>
    </div>
    ${rejected.length ? `
      <details class="dossier-details">
        <summary>Rejected findings (${rejected.length})</summary>
        <div class="stack">${rejected.map(dossierFindingCard).join("")}</div>
      </details>
    ` : ""}
  `;

  const entitiesBody = `
    <div class="dossier-card-grid">
      ${entities.map((entity) => {
        const entIdentifiers = dossierIdentifierList(entity?.identifiers);
        const attrEntries = dossierAttrEntries(entity?.attributes);
        const identityRows = dossierIdentityFieldRows(entity);
        const statusPills = dossierIdentityStatusPills(entity);
        const evidenceChips = dossierIdentityEvidenceChips(entity);
        return `
          <article class="entity-card entity-identity-card">
            <div class="entity-card-head">
              ${dossierIdentityAvatarMarkup(entity?.name, entity, "identity-avatar-md")}
              <div class="entity-card-title-wrap">
                <div class="row wrap gap-sm">
                  <span class="pill">${esc(entity?.entity_type || "entity")}</span>
                  ${statusPills}
                  ${entity?.id ? `<span class="mono muted small">${esc(entity.id)}</span>` : ""}
                </div>
                <div class="entity-name">${esc(entity?.name || "Unnamed entity")}</div>
              </div>
            </div>
            ${identityRows}
            ${entIdentifiers.length ? `<div class="row wrap gap-sm">${entIdentifiers.map((item) => `<span class="pill">${esc(item)}</span>`).join("")}</div>` : ""}
            ${evidenceChips}
            ${attrEntries.length ? `
              <div class="entity-attrs">
                ${attrEntries.map(([key, value]) => `
                  <div class="entity-attr"><span class="lbl">${esc(key)}</span><span>${esc(dossierValueText(value))}</span></div>
                `).join("")}
              </div>
            ` : ""}
            ${entity?.notes ? `<p class="muted small entity-notes">${esc(entity.notes)}</p>` : ""}
            ${entity?.id ? `
              <div class="entity-card-actions row wrap gap-sm">
                <button type="button" class="btn btn-ghost btn-sm" data-dossier-edit-entity="${esc(entity.id)}">Edit</button>
                <button type="button" class="btn btn-ghost btn-sm" data-dossier-merge-entity="${esc(entity.id)}">Merge duplicate</button>
                <button type="button" class="btn btn-danger btn-sm" data-dossier-delete-entity="${esc(entity.id)}">Delete</button>
              </div>
            ` : ""}
            <div class="entity-meta mono muted small">
              ${entity?.created_by ? `by ${esc(entity.created_by)} · ` : ""}${esc(fmtTime(entity?.created_at))}
            </div>
          </article>
        `;
      }).join("")}
    </div>
  `;

  const relationshipsBody = `
    <div class="dossier-card-grid identity-rel-grid">
      ${relationships.map((edge) => {
        const evidenceIds = Array.isArray(edge?.evidence_ids) ? edge.evidence_ids.filter(Boolean) : [];
        const status = String(edge?.status || "").toLowerCase();
        return `
          <article class="identity-dossier-rel">
            <div class="row wrap gap-sm identity-rel-head">
              <span class="identity-rel-endpoints">${esc(edge?.source_name || edge?.source_id || "?")} <span class="accent">→</span> ${esc(edge?.target_name || edge?.target_id || "?")}</span>
              <span class="pill">${esc(edge?.label || String(edge?.kind || "related").replace(/_/g, " "))}</span>
              ${status ? `<span class="pill identity-status-pill status-${esc(status)}">${esc(status)}</span>` : ""}
              ${edge?.confidence !== null && edge?.confidence !== undefined ? `<span class="pill">confidence ${esc(edge.confidence)}</span>` : ""}
            </div>
            ${edge?.note ? `<p class="muted small">${esc(edge.note)}</p>` : ""}
            ${evidenceIds.length ? `
              <div class="row wrap gap-sm entity-evidence-row">
                <span class="eyebrow">EVIDENCE</span>
                ${evidenceIds.map((evidenceId) => `<button type="button" class="chip-link" data-open-evidence="${esc(evidenceId)}">${esc(evidenceId)}</button>`).join("")}
              </div>
            ` : ""}
            ${edge?.id ? `<div class="mono muted small">${esc(edge.id)}</div>` : ""}
          </article>
        `;
      }).join("")}
    </div>
  `;

  const queriesBody = `
    <div class="table-scroll">
      <table class="data-table dossier-table">
        <thead>
          <tr><th>Query</th><th>Provider / tool</th><th>When</th><th>Arguments</th></tr>
        </thead>
        <tbody>
          ${queries.map((item) => {
            const toolLabel = item?.tool || item?.tool_name || "";
            const provider = item?.provider || "";
            return `
              <tr>
                <td><span class="query-text">${esc(item?.query || "—")}</span></td>
                <td>
                  ${provider ? `<span class="pill">${esc(provider)}</span>` : ""}
                  ${toolLabel ? `<div class="mono muted small">${esc(toolLabel)}</div>` : ""}
                </td>
                <td class="mono small">${esc(fmtTime(item?.at))}</td>
                <td class="mono small query-args">${esc(dossierFormatArgs(item?.arguments))}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
  `;

  const sourcesBody = `
    <div class="dossier-card-grid source-card-grid">
      ${sources.map((source) => {
        const url = source?.url || source?.source_url || "";
        const redactions = Array.isArray(source?.redactions) ? source.redactions : [];
        const sha = String(source?.sha256 || "");
        const openHref = safeUrl(url);
        return `
          <article class="source-card">
            <div class="source-card-head">
              <div class="row wrap gap-sm">
                <span class="pill">${esc(source?.domain || "web")}</span>
                ${source?.id ? `<span class="mono muted small">${esc(source.id)}</span>` : ""}
              </div>
              <span class="mono muted small">${esc(fmtTime(source?.retrieved_at))}</span>
            </div>
            <div class="source-title">
              ${externalAnchor(url, source?.title || url || source?.id || "Untitled source", "source-link")}
            </div>
            ${url ? `<div class="source-url mono small">${openHref ? externalAnchor(url, url, "source-url-link") : esc(url)}</div>` : ""}
            <p class="source-preview">${esc(source?.preview || "No preview stored.")}</p>
            <div class="source-meta mono small muted">
              tool ${esc(source?.tool_name || "—")}
              ${sha ? ` · sha ${esc(sha.slice(0, 12))}…` : ""}
              ${source?.size_bytes !== undefined && source?.size_bytes !== null ? ` · ${esc(source.size_bytes)} B` : ""}
              ${source?.parser_version ? ` · parser ${esc(source.parser_version)}` : ""}
            </div>
            ${redactions.length ? `<div class="row wrap gap-sm">${redactions.map((rule) => `<span class="pill">redacted: ${esc(dossierValueText(rule))}</span>`).join("")}</div>` : ""}
            <div class="source-actions">
              <button class="btn btn-ghost btn-sm" data-open-evidence="${esc(source?.id || "")}">Inspect evidence</button>
              ${openHref ? externalAnchor(url, "Open source", "btn btn-ghost btn-sm source-open-link") : ""}
            </div>
          </article>
        `;
      }).join("")}
    </div>
  `;

  const orderedTimeline = [...timeline].sort((a, b) => String(a?.timestamp || "").localeCompare(String(b?.timestamp || "")));
  const timelineBody = `
    <div class="dossier-timeline">
      ${orderedTimeline.map((item) => {
        const linkUrl = item?.url || "";
        return `
          <div class="dossier-timeline-item">
            <div class="dossier-timeline-time mono">${esc(fmtTime(item?.timestamp))}</div>
            <div class="dossier-timeline-dot" aria-hidden="true"></div>
            <div class="dossier-timeline-body">
              <div class="row wrap gap-sm">
                <span class="pill">${esc(item?.kind || "event")}</span>
                <span class="dossier-timeline-title">${esc(item?.title || "—")}</span>
              </div>
              ${item?.detail ? `<p class="muted small">${esc(item.detail)}</p>` : ""}
              ${(item?.evidence_id || safeUrl(linkUrl)) ? `
                <div class="row wrap gap-sm">
                  ${item?.evidence_id ? `<button class="chip-link" data-open-evidence="${esc(item.evidence_id)}">${esc(item.evidence_id)}</button>` : ""}
                  ${safeUrl(linkUrl) ? externalAnchor(linkUrl, linkUrl, "citation-url") : ""}
                </div>
              ` : ""}
            </div>
          </div>
        `;
      }).join("")}
    </div>
  `;

  const navPanel = (title, count, content, emptyText) => `
    <div class="dossier-nav-card">
      <div class="dossier-subhead">
        <h4>${esc(title)}</h4>
        <span class="count">${esc(count)}</span>
      </div>
      ${count ? content : `<div class="empty-note">${esc(emptyText)}</div>`}
    </div>
  `;

  const openQuestionsBody = openQuestions.map((item) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(item?.status)}">${esc(item?.status || "open")}</span>
        ${item?.id ? `<span class="mono muted small">${esc(item.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(item?.question || "Untitled question")}</div>
    </div>
  `).join("");
  const hypothesesBody = hypotheses.map((item) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(item?.status)}">${esc(item?.status || "open")}</span>
        ${item?.id ? `<span class="mono muted small">${esc(item.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(item?.statement || "Untitled hypothesis")}</div>
    </div>
  `).join("");
  const gapsBody = gaps.map((gap) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(gap?.status)}">${esc(gap?.status || "open")}</span>
        ${gap?.id ? `<span class="mono muted small">${esc(gap.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(gap?.question || "Untitled gap")}</div>
      ${gap?.reason ? `<div class="muted small">${esc(gap.reason)}</div>` : ""}
    </div>
  `).join("");
  const identitiesBody = identities.map((identity) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill ${dossierStatusClass(identity?.status)}">${esc(identity?.status || "candidate")}</span>
        ${identity?.id ? `<span class="mono muted small">${esc(identity.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">
        ${esc(identity?.source_name || identity?.source_id || "?")}
        <span class="muted">↔</span>
        ${esc(identity?.target_name || identity?.target_id || "?")}
      </div>
      ${identity?.note ? `<div class="muted small">${esc(identity.note)}</div>` : ""}
    </div>
  `).join("");
  const contradictionsBody = contradictions.map((item) => `
    <div class="mini-item">
      <div class="row wrap gap-sm">
        <span class="pill fail">contradiction</span>
        ${item?.id ? `<span class="mono muted small">${esc(item.id)}</span>` : ""}
      </div>
      <div class="mini-item-title">${esc(item?.description || "Untitled contradiction")}</div>
    </div>
  `).join("");

  const navBody = `
    <div class="dossier-nav-grid">
      ${navPanel("Open questions", openQuestions.length, openQuestionsBody, "No open questions recorded.")}
      ${navPanel("Hypotheses", hypotheses.length, hypothesesBody, "No hypotheses recorded.")}
      ${navPanel("Gaps", gaps.length, gapsBody, "No evidence gaps recorded.")}
      ${navPanel("Identity candidates", identities.length, identitiesBody, "No linked identity candidates.")}
      ${navPanel("Contradictions", contradictions.length, contradictionsBody, "No contradictions detected.")}
    </div>
  `;

  container.innerHTML = `
    <div class="dossier-stack">
      ${hero}
      ${dossierSection("profiles", "ACCOUNTS & PROFILES", "Accounts & profiles / web hits", profiles.length, profilesBody, "No public profiles or web hits recorded yet. Run an investigation to discover accounts linked to this subject.")}
      ${dossierSection("findings", "EVIDENCE-BACKED CLAIMS", "Findings", findingsCount, findingsBody, "No findings yet. Scout links each claim to retained evidence and queues uncertain findings for review.")}
      ${dossierSection("entities", "LINKED IDENTITIES", "Linked identities", entities.length, entitiesBody, "No linked identities yet. Add identities in the Link chart as tools resolve people, handles, emails, domains and organizations.")}
      ${dossierSection("relationships", "IDENTITY RELATIONSHIPS", "Relationships", relationships.length, relationshipsBody, "No identity relationships recorded yet. Connect identities with typed, evidence-linked relationships in the Link chart.")}
      ${dossierSection("queries", "SEARCH TRAIL", "Search trail / queries", queries.length, queriesBody, "No queries recorded yet. Each planner search and tool call will appear here with its arguments.")}
      ${dossierSection("sources", "RETAINED SOURCES", "Sources", sources.length, sourcesBody, "No retained sources yet. Fetched pages are content-addressed and stored locally as evidence.")}
      ${dossierSection("timeline", "CHRONOLOGICAL ACTIVITY", "Timeline", timeline.length, timelineBody, "No timeline events yet. Queries, sources, findings and decisions will populate this timeline.")}
      ${dossierSection("navigation", "OPEN WORK", "Open questions, gaps & identity candidates", openQuestions.length + hypotheses.length + gaps.length + identities.length + contradictions.length, navBody, "No open questions, hypotheses, gaps, identity candidates or contradictions recorded yet.")}
    </div>
  `;
  bindDossierEvents(container);
}

function bindDossierEvents(container) {
  hydrateProxiedPhotos(container);
  container.querySelectorAll("[data-dossier-edit-entity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (typeof openEditEntityModal === "function") openEditEntityModal(btn.dataset.dossierEditEntity);
    });
  });
  container.querySelectorAll("[data-dossier-merge-entity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (typeof openMergeEntityModal === "function") openMergeEntityModal(btn.dataset.dossierMergeEntity);
    });
  });
  container.querySelectorAll("[data-dossier-delete-entity]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (typeof openDeleteEntityModal === "function") openDeleteEntityModal(btn.dataset.dossierDeleteEntity);
    });
  });
  container.querySelectorAll("[data-open-evidence]").forEach((link) => {
    link.addEventListener("click", (event) => {
      event.preventDefault();
      const evidenceId = link.dataset.openEvidence;
      if (!evidenceId) return;
      switchTab("evidence");
      selectEvidence(evidenceId);
    });
  });
  container.querySelectorAll("[data-dossier-run]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const panel = document.querySelector(".chat-composer");
      if (panel) {
        panel.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "center" });
        panel.classList.add("run-panel-highlight");
        setTimeout(() => panel.classList.remove("run-panel-highlight"), 1600);
      }
      const details = document.querySelector(".composer-details");
      if (details) details.open = true;
      const input = document.getElementById("chat-message-input");
      if (input && !input.disabled) {
        setTimeout(() => input.focus({ preventScroll: true }), 320);
      } else {
        const start = document.getElementById("start-run-btn");
        if (start) setTimeout(() => start.focus({ preventScroll: true }), 320);
      }
    });
  });
  container.querySelectorAll("[data-dossier-open-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.dossierOpenTab));
  });
}

export { dossierValueText, dossierIdentifierList, dossierAttrEntries, dossierStatusClass, dossierFormatArgs, dossierInitials, dossierPhotoUrl, dossierHeroAvatarMarkup, dossierIdentityAvatarMarkup, dossierIdentityFields, dossierIdentityStatusPills, dossierIdentityEvidenceChips, dossierIdentityFieldRows, dossierEmptyMarkup, dossierSection, dossierFindingCard, renderDossier, bindDossierEvents };
