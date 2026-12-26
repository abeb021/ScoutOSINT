import { api, esc, fmtTime, isAdmin, isRenderUnchanged, state, toast } from "./core.js";

const TEAM_ROLES = ["viewer", "analyst", "admin"];
const TEAM_ROLE_INFO = {
  viewer: { label: "Viewer", description: "read-only" },
  analyst: { label: "Analyst", description: "create, run, approve, decide" },
  admin: { label: "Admin", description: "manage team, import" },
};

function teamRoleLabel(role) {
  const info = TEAM_ROLE_INFO[role];
  return info ? info.label : String(role || "Unknown");
}

function teamRoleOptionLabel(role) {
  const info = TEAM_ROLE_INFO[role];
  return info ? `${info.label}: ${info.description}` : teamRoleLabel(role);
}

async function loadMe() {
  try {
    state.actor = await api("/api/me");
    state.actorError = "";
    renderTeam();
  } catch (error) {
    state.actorError = (error && error.message) ? String(error.message) : "Could not load current actor";
    renderTeam();
  }
}

async function loadTeam() {
  if (!isAdmin()) {
    state.team = null;
    state.teamError = "";
    renderTeam();
    return;
  }
  try {
    const data = await api("/api/team");
    state.team = data.members || [];
    state.teamError = "";
    const counter = document.getElementById("tab-count-team");
    if (counter) counter.textContent = state.team.length;
    renderTeam();
  } catch (error) {
    state.teamError = (error && error.message) ? String(error.message) : "Could not load team members";
    renderTeam();
    toast(error.message, true);
  }
}

function renderTeam() {
  const box = document.getElementById("team-body");
  if (!box) return;
  if (isRenderUnchanged("team", JSON.stringify([
    state.team,
    state.actor,
    state.newMemberToken,
    state.teamError || "",
    state.actorError || "",
  ]))) return;
  if (!isAdmin()) {
    const actor = state.actor;
    if (!actor) {
      if (state.actorError) {
        box.innerHTML = `
          <div class="empty-note" role="alert">
            Could not load current actor: ${esc(state.actorError)}
            <br><button type="button" class="btn btn-ghost btn-sm" id="retry-actor-btn">Retry</button>
          </div>
        `;
        box.querySelector("#retry-actor-btn")?.addEventListener("click", () => loadMe());
        return;
      }
      box.innerHTML = `<div class="empty-note" role="status">Loading actor information…</div>`;
      return;
    }
    box.innerHTML = `
      <div class="kv-table-wrapper" style="margin-bottom:14px">
        <table class="kv-table">
          <tr><td>Current actor</td><td>${esc(`${actor.name} (${actor.id})`)}</td></tr>
          <tr><td>Role</td><td class="mono">${esc(teamRoleLabel(actor.role))}</td></tr>
          <tr><td>Access model</td><td>${TEAM_ROLES.map((role) => esc(teamRoleOptionLabel(role))).join("; ")}</td></tr>
        </table>
      </div>
      <div class="empty-note" role="status">Admin role required to manage team members.</div>
    `;
    return;
  }
  if (!state.team) {
    if (state.teamError) {
      box.innerHTML = `
        <div class="empty-note" role="alert">
          Could not load team members: ${esc(state.teamError)}
          <br><button type="button" class="btn btn-ghost btn-sm" id="retry-team-btn">Retry</button>
        </div>
      `;
      box.querySelector("#retry-team-btn")?.addEventListener("click", () => loadTeam());
      return;
    }
    box.innerHTML = `<div class="empty-note" role="status">Loading team…</div>`;
    return;
  }
  const actor = state.actor;
  const canManage = actor && actor.role === "admin";
  const membersHtml = state.team.map((member) => {
    const isOwner = member.owner;
    const isSelf = actor && actor.id === member.id;
    const memberTags = [];
    if (isOwner) memberTags.push(`<span class="muted small">Owner</span>`);
    if (isSelf) memberTags.push(`<span class="muted small">You</span>`);
    const tagsMarkup = memberTags.length ? ` ${memberTags.join(" ")}` : "";
    const controls = canManage && !isOwner ? `
      <div class="row wrap gap-sm">
        <select data-team-role="${esc(member.id)}" aria-label="Role for ${esc(member.name)}">
          ${TEAM_ROLES.map((role) => `<option value="${role}" ${member.role === role ? "selected" : ""}>${esc(teamRoleOptionLabel(role))}</option>`).join("")}
        </select>
        <button type="button" class="btn btn-danger btn-sm" data-team-remove="${esc(member.id)}" aria-label="Remove ${esc(member.name)}">Remove</button>
      </div>
    ` : "";
    return `
      <div class="item-card team-member">
        <div>
          <div class="item-card-title">${esc(member.name)}${tagsMarkup}</div>
          <div class="item-card-meta">${esc(member.id)}, ${esc(teamRoleLabel(member.role))}, created ${esc(fmtTime(member.created_at))}</div>
        </div>
        ${controls || `<span class="muted small">${esc(teamRoleLabel(member.role))}</span>`}
      </div>
    `;
  }).join("");
  const tokenBox = state.newMemberToken
    ? `<div class="token-box">
        <div><strong>Token for ${esc(state.newMemberToken.memberName)}</strong>: shown once; store it safely.</div>
        <div style="margin-top:6px">${esc(state.newMemberToken.token)}</div>
        <div class="item-card-actions">
          <button type="button" class="btn btn-ghost btn-sm" id="copy-team-token-btn">Copy token</button>
          <button type="button" class="btn btn-ghost btn-sm" id="dismiss-team-token-btn">Dismiss</button>
        </div>
      </div>`
    : "";
  const addForm = actor && canManage
    ? `<div class="item-card">
        <h3>Add local member</h3>
        <div class="form-grid">
          <div class="field">
            <label for="team-new-name">Display name</label>
            <input id="team-new-name" placeholder="e.g. Dana Analyst">
          </div>
          <div class="field">
            <label for="team-new-role">Role</label>
            <select id="team-new-role">
              ${TEAM_ROLES.map((role) => `<option value="${role}" ${role === "analyst" ? "selected" : ""}>${esc(teamRoleOptionLabel(role))}</option>`).join("")}
            </select>
          </div>
          <button type="button" class="btn btn-primary btn-sm" id="team-add-btn">Create member and token</button>
        </div>
      </div>`
    : state.actorError
      ? `<div class="empty-note">Actor information unavailable. Resolve the error above to manage team members.</div>`
      : !actor
        ? `<div class="empty-note" role="status">Loading actor information…</div>`
        : `<div class="empty-note">Admin role required to manage team members.</div>`;
  const teamErrorNotice = state.teamError
    ? `<div class="empty-note" role="alert" style="margin-bottom:14px">
        Could not refresh team members: ${esc(state.teamError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="retry-team-btn">Retry</button>
      </div>`
    : "";
  const actorErrorNotice = state.actorError
    ? `<div class="empty-note" role="alert" style="margin-bottom:14px">
        Could not load current actor: ${esc(state.actorError)}
        <br><button type="button" class="btn btn-ghost btn-sm" id="retry-actor-btn">Retry</button>
      </div>`
    : "";
  box.innerHTML = `
    ${teamErrorNotice}
    ${actorErrorNotice}
    <div class="kv-table-wrapper" style="margin-bottom:14px">
      <table class="kv-table">
        <tr><td>Current actor</td><td>${esc(actor ? `${actor.name} (${actor.id})` : "None")}</td></tr>
        <tr><td>Role</td><td class="mono">${esc(actor ? teamRoleLabel(actor.role) : "None")}</td></tr>
        <tr><td>Access model</td><td>${TEAM_ROLES.map((role) => esc(teamRoleOptionLabel(role))).join("; ")}</td></tr>
      </table>
    </div>
    ${tokenBox}
    <div class="team-grid">
      <div>
        <h3>Members (${state.team.length})</h3>
        <div class="stack">${membersHtml}</div>
      </div>
      <div>${addForm}</div>
    </div>
  `;
  box.querySelector("#retry-team-btn")?.addEventListener("click", () => loadTeam());
  box.querySelector("#retry-actor-btn")?.addEventListener("click", () => loadMe());
  box.querySelectorAll("[data-team-role]").forEach((select) => {
    select.addEventListener("change", () => updateTeamMember(select.dataset.teamRole, select.value));
  });
  box.querySelectorAll("[data-team-remove]").forEach((button) => {
    button.addEventListener("click", () => removeTeamMember(button.dataset.teamRemove));
  });
  const addButton = document.getElementById("team-add-btn");
  if (addButton) addButton.addEventListener("click", addTeamMember);
  const copyButton = document.getElementById("copy-team-token-btn");
  if (copyButton) {
    copyButton.addEventListener("click", async () => {
      if (!state.newMemberToken) return;
      try {
        await navigator.clipboard.writeText(state.newMemberToken.token);
        toast("Token copied");
      } catch (_) {
        toast("Clipboard unavailable; select the token manually", true);
      }
    });
  }
  const dismissButton = document.getElementById("dismiss-team-token-btn");
  if (dismissButton) {
    dismissButton.addEventListener("click", () => {
      state.newMemberToken = null;
      renderTeam();
    });
  }
}

async function addTeamMember() {
  const nameInput = document.getElementById("team-new-name");
  const roleInput = document.getElementById("team-new-role");
  const name = nameInput ? nameInput.value.trim() : "";
  const role = roleInput ? roleInput.value : "viewer";
  if (!name) {
    toast("Member name is required", true);
    return;
  }
  try {
    const result = await api("/api/team/members", {
      method: "POST",
      body: { name, role },
    });
    state.newMemberToken = { token: result.token, memberName: name };
    toast(`Member created: ${name} (${teamRoleLabel(role)})`);
    await loadTeam();
  } catch (error) {
    toast(error.message, true);
  }
}

async function updateTeamMember(memberId, role) {
  try {
    await api(`/api/team/members/${memberId}`, {
      method: "PATCH",
      body: { role },
    });
    toast(`Role updated to ${teamRoleLabel(role)}`);
    await loadTeam();
  } catch (error) {
    toast(error.message, true);
    await loadTeam();
  }
}

async function removeTeamMember(memberId) {
  try {
    await api(`/api/team/members/${memberId}`, { method: "DELETE" });
    toast("Member removed");
    await loadTeam();
  } catch (error) {
    toast(error.message, true);
  }
}

export { loadMe, loadTeam, renderTeam, addTeamMember, updateTeamMember, removeTeamMember };
