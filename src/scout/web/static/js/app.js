import { downloadReport, exportCase, generateReport, importCaseBundle, loadReport, steerActiveRun } from "./actions.js";
import { loadBenchmark, runBenchmark, runLiveBenchmark } from "./benchmark.js";
import { autoResizeTextarea, handleComposerSend, initChatJumpLatest, initComposerDeliveryMenu, resetToNewChat, sendNewChat, updateComposerState } from "./chat.js";
import { parseAppRoute, state, syncRoute, toast } from "./core.js";
import { initDiagramControls } from "./diagram.js";
import { initEvidenceCompare } from "./evidence.js";
import { renderGraphView, renderMap } from "./map.js";
import { openConfigModal, openMCPModal } from "./modals.js";
import { initComposerModelSelectors, loadProviders, openProvidersModal } from "./providers.js";
import { initResizableLayout, resetResizableLayout } from "./resize.js";
import { decideEdge, initBulkReview } from "./review.js";
import { renderReplay, startRun } from "./runs.js";
import { initGlobalSearch } from "./search.js";
import { applyAppRoute, closeModal, loadCases, loadConfig, openNewCaseModal, refreshCaseData, renderCaseList, switchTab, toggleArtifactsPane } from "./shell.js";
import { initKeyboardShortcuts } from "./shortcuts.js";
import { stopLiveUpdates } from "./stream.js";
import { loadMe, renderTeam } from "./team.js";
import { initThemeToggle } from "./theme.js";
import { initWatchlists } from "./watchlists.js";

async function init() {
  initResizableLayout();
  initDiagramControls();
  initComposerModelSelectors();
  if (typeof initThemeToggle === "function") initThemeToggle();
  if (typeof initEvidenceCompare === "function") initEvidenceCompare();
  if (typeof initBulkReview === "function") initBulkReview();
  if (typeof initGlobalSearch === "function") initGlobalSearch();
  if (typeof initWatchlists === "function") initWatchlists();
  if (typeof initKeyboardShortcuts === "function") initKeyboardShortcuts();
  document.getElementById("new-case-btn").addEventListener("click", resetToNewChat);
  document.getElementById("empty-new-case-btn").addEventListener("click", openNewCaseModal);
  const artifactsToggle = document.getElementById("artifacts-toggle-btn");
  if (artifactsToggle) artifactsToggle.addEventListener("click", toggleArtifactsPane);
  const resetLayoutBtn = document.getElementById("reset-layout-btn");
  if (resetLayoutBtn) {
    resetLayoutBtn.addEventListener("click", () => {
      resetResizableLayout();
      toast("Layout reset");
    });
  }
  const topbarMenu = document.getElementById("topbar-menu");
  if (topbarMenu) {
    const topbarSummary = topbarMenu.querySelector("summary");
    const syncMenuExpanded = () => {
      if (topbarSummary) topbarSummary.setAttribute("aria-expanded", String(topbarMenu.open));
    };
    topbarMenu.addEventListener("toggle", syncMenuExpanded);
    syncMenuExpanded();
    const menuItems = () => [...topbarMenu.querySelectorAll(".menu-item:not(:disabled)")];
    topbarMenu.querySelectorAll(".menu-item").forEach((item) => {
      item.addEventListener("click", () => {
        if (topbarMenu.open) {
          topbarMenu.open = false;
          topbarSummary?.setAttribute("aria-expanded", "false");
        }
        topbarSummary?.focus({ preventScroll: true });
      });
    });
    if (topbarSummary) {
      topbarSummary.addEventListener("keydown", (event) => {
        if (event.key === "ArrowDown") {
          event.preventDefault();
          event.stopPropagation();
          if (!topbarMenu.open) topbarMenu.open = true;
          menuItems()[0]?.focus({ preventScroll: true });
        }
      });
    }
    topbarMenu.addEventListener("keydown", (event) => {
      if (!topbarMenu.open) return;
      const items = menuItems();
      const index = items.indexOf(document.activeElement);
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        topbarMenu.open = false;
        topbarSummary?.setAttribute("aria-expanded", "false");
        topbarSummary?.focus({ preventScroll: true });
      } else if (event.key === "ArrowDown") {
        event.preventDefault();
        items[(index + 1 + items.length) % items.length]?.focus({ preventScroll: true });
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        items[(index - 1 + items.length) % items.length]?.focus({ preventScroll: true });
      } else if (event.key === "Home") {
        event.preventDefault();
        items[0]?.focus({ preventScroll: true });
      } else if (event.key === "End") {
        event.preventDefault();
        items[items.length - 1]?.focus({ preventScroll: true });
      } else if (event.key === "Tab") {
        topbarMenu.open = false;
      }
    });
    document.addEventListener("click", (event) => {
      if (topbarMenu.open && !topbarMenu.contains(event.target)) topbarMenu.open = false;
    });
  }
  const importMenuBtn = document.getElementById("import-menu-btn");
  if (importMenuBtn) {
    importMenuBtn.addEventListener("click", () => {
      document.getElementById("import-file")?.click();
    });
  }
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      const topbarMenu = document.getElementById("topbar-menu");
      if (topbarMenu && topbarMenu.open) {
        topbarMenu.open = false;
        topbarMenu.querySelector("summary")?.setAttribute("aria-expanded", "false");
        topbarMenu.querySelector("summary")?.focus({ preventScroll: true });
        return;
      }
      const artifactMoreMenu = document.getElementById("artifact-more-menu");
      if (artifactMoreMenu && !artifactMoreMenu.classList.contains("hidden")) {
        artifactMoreMenu.classList.add("hidden");
        document.getElementById("artifact-more-btn")?.setAttribute("aria-expanded", "false");
        document.getElementById("artifact-more-btn")?.focus({ preventScroll: true });
        return;
      }
      const deliveryMenu = document.getElementById("delivery-menu");
      if (deliveryMenu && !deliveryMenu.classList.contains("hidden")) return;
    }
    const overlay = document.getElementById("modal-overlay");
    if (!overlay || overlay.classList.contains("hidden")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeModal();
      return;
    }
    if (event.key !== "Tab") return;
    const modal = document.getElementById("modal");
    if (!modal) return;
    const focusables = [...modal.querySelectorAll(
      "button:not([disabled]), [href], input:not([type='hidden']):not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])"
    )].filter((element) => element.offsetParent !== null);
    if (!focusables.length) {
      event.preventDefault();
      modal.focus({ preventScroll: true });
      return;
    }
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    const outside = !active || active === modal || !modal.contains(active);
    if (event.shiftKey && (active === first || outside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || outside)) {
      event.preventDefault();
      first.focus();
    }
  });
  const preferNewlineOnEnter = () => Boolean(
    window.matchMedia
      && (window.matchMedia("(pointer: coarse)").matches
        || (window.matchMedia("(hover: none)").matches && navigator.maxTouchPoints > 0))
  );
  const chatNewInput = document.getElementById("chat-new-input");
  const chatNewSend = document.getElementById("chat-new-send-btn");
  if (chatNewInput) {
    chatNewInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
        if (preferNewlineOnEnter()) return;
        event.preventDefault();
        sendNewChat();
      }
    });
  }
  if (chatNewSend) chatNewSend.addEventListener("click", sendNewChat);
  document.querySelectorAll("[data-new-suggestion]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!chatNewInput) return;
      chatNewInput.value = btn.dataset.newSuggestion || "";
      autoResizeTextarea(chatNewInput);
      chatNewInput.focus();
    });
  });
  const chatMessageInput = document.getElementById("chat-message-input");
  const chatMessageSend = document.getElementById("chat-message-send-btn");
  if (chatMessageInput) {
    chatMessageInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
        if (preferNewlineOnEnter()) return;
        event.preventDefault();
        if ((chatMessageInput.value || "").trim()) handleComposerSend();
      }
    });
    chatMessageInput.addEventListener("input", updateComposerState);
  }
  if (chatMessageSend) chatMessageSend.addEventListener("click", handleComposerSend);
  initComposerDeliveryMenu();
  document.getElementById("close-modal-btn").addEventListener("click", closeModal);
  const modalOverlay = document.getElementById("modal-overlay");
  let overlayPointerDown = false;
  modalOverlay.addEventListener("pointerdown", (event) => {
    overlayPointerDown = event.target === modalOverlay;
  });
  modalOverlay.addEventListener("click", (event) => {
    if (event.target === modalOverlay && overlayPointerDown) closeModal();
    overlayPointerDown = false;
  });
  document.getElementById("open-config-btn").addEventListener("click", openConfigModal);
  document.getElementById("open-providers-btn").addEventListener("click", openProvidersModal);
  const bannerProvidersBtn = document.getElementById("open-providers-banner-btn");
  if (bannerProvidersBtn) bannerProvidersBtn.addEventListener("click", openProvidersModal);
  const providerBadge = document.getElementById("provider-badge");
  if (providerBadge) {
    providerBadge.addEventListener("click", openProvidersModal);
    providerBadge.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openProvidersModal();
      }
    });
  }
  document.getElementById("open-mcp-btn").addEventListener("click", openMCPModal);
  document.getElementById("refresh-btn").addEventListener("click", async () => {
    await refreshCaseData(false);
    if (state.activeTab === "report") await loadReport(false);
    toast("Refreshed");
  });
  document.getElementById("export-btn").addEventListener("click", exportCase);
  document.getElementById("start-run-btn").addEventListener("click", startRun);
  document.getElementById("close-replay-btn").addEventListener("click", () => {
    const closedRunId = state.selectedRunId;
    state.replay = null;
    state.selectedRunId = null;
    renderReplay();
    syncRoute();
    const trigger = [...document.querySelectorAll("[data-replay]")]
      .find((button) => button.dataset.replay === closedRunId);
    const target = trigger || document.getElementById("main-content");
    if (target && typeof target.focus === "function") target.focus({ preventScroll: true });
  });
  document.getElementById("refresh-report-btn").addEventListener("click", () => loadReport(false));
  document.getElementById("generate-report-btn").addEventListener("click", generateReport);
  document.querySelectorAll("[data-download-report]").forEach((btn) => {
    btn.addEventListener("click", () => downloadReport(btn.dataset.downloadReport));
  });
  document.getElementById("run-benchmark-btn").addEventListener("click", runBenchmark);
  document.getElementById("run-live-benchmark-btn").addEventListener("click", runLiveBenchmark);
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  const tabsNav = document.getElementById("tabs");
  if (tabsNav) {
    tabsNav.addEventListener("keydown", (event) => {
      const current = event.target.closest('.tab[role="tab"]');
      if (!current) return;
      const tabs = [...tabsNav.querySelectorAll('.tab[role="tab"]:not(.hidden)')];
      if (!tabs.length) return;
      const index = tabs.indexOf(current);
      let next = null;
      if (event.key === "ArrowRight") next = tabs[(index + 1) % tabs.length];
      else if (event.key === "ArrowLeft") next = tabs[(index - 1 + tabs.length) % tabs.length];
      else if (event.key === "Home") next = tabs[0];
      else if (event.key === "End") next = tabs[tabs.length - 1];
      if (!next) return;
      event.preventDefault();
      switchTab(next.dataset.tab);
      next.focus({ preventScroll: true });
    });
  }
  const artifactMoreBtn = document.getElementById("artifact-more-btn");
  const artifactMoreMenu = document.getElementById("artifact-more-menu");
  if (artifactMoreBtn && artifactMoreMenu) {
    const moreItems = () => [...artifactMoreMenu.querySelectorAll('.tab, [role="menuitem"]')];
    const closeArtifactMore = (returnFocus = false) => {
      artifactMoreMenu.classList.add("hidden");
      artifactMoreBtn.setAttribute("aria-expanded", "false");
      if (returnFocus) artifactMoreBtn.focus({ preventScroll: true });
    };
    artifactMoreBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      const willShow = artifactMoreMenu.classList.contains("hidden");
      artifactMoreMenu.classList.toggle("hidden", !willShow);
      artifactMoreBtn.setAttribute("aria-expanded", String(willShow));
      if (willShow) moreItems()[0]?.focus({ preventScroll: true });
    });
    artifactMoreBtn.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        artifactMoreMenu.classList.remove("hidden");
        artifactMoreBtn.setAttribute("aria-expanded", "true");
        moreItems()[0]?.focus({ preventScroll: true });
      }
    });
    artifactMoreMenu.addEventListener("keydown", (event) => {
      const items = moreItems();
      const index = items.indexOf(document.activeElement);
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        closeArtifactMore(true);
      } else if (event.key === "ArrowDown") {
        event.preventDefault();
        items[(index + 1) % items.length]?.focus({ preventScroll: true });
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        items[(index - 1 + items.length) % items.length]?.focus({ preventScroll: true });
      } else if (event.key === "Home") {
        event.preventDefault();
        items[0]?.focus({ preventScroll: true });
      } else if (event.key === "End") {
        event.preventDefault();
        items[items.length - 1]?.focus({ preventScroll: true });
      } else if (event.key === "Tab") {
        closeArtifactMore(false);
      }
    });
    artifactMoreMenu.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => closeArtifactMore(true));
    });
    document.addEventListener("click", (event) => {
      if (artifactMoreMenu.classList.contains("hidden")) return;
      if (artifactMoreMenu.contains(event.target) || artifactMoreBtn.contains(event.target)) return;
      closeArtifactMore(false);
    });
  }
  if (typeof initChatJumpLatest === "function") initChatJumpLatest();
  document.querySelectorAll("[data-map-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.mapView = btn.dataset.mapView;
      renderMap();
    });
  });
  document.getElementById("steer-btn").addEventListener("click", steerActiveRun);
  document.getElementById("case-search").addEventListener("input", (event) => {
    state.caseSearch = event.target.value || "";
    renderCaseList();
  });
  document.getElementById("import-file").addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    importCaseBundle(file).finally(() => {
      event.target.value = "";
    });
  });

  await loadConfig();
  await loadProviders();
  await loadMe();
  await loadCases();
  await loadBenchmark();
  window.addEventListener("popstate", () => {
    const route = parseAppRoute(window.location);
    applyAppRoute(route, { resetOnNew: true, fallbackOnError: false }).catch((error) => {
      toast(error.message, true);
    });
  });
  window.addEventListener("pagehide", () => {
    if (typeof stopLiveUpdates === "function") stopLiveUpdates();
  });
  const bootRoute = parseAppRoute(window.location);
  if (bootRoute.kind === "search") {
    resetToNewChat({ skipRouteSync: true, focusNew: false });
    await applyAppRoute(bootRoute, { resetOnNew: true, fallbackOnError: false, focus: true });
  } else if (bootRoute.kind === "case") {
    const ok = await applyAppRoute(bootRoute, { resetOnNew: true, fallbackOnError: true });
    if (!ok) resetToNewChat({ skipRouteSync: true });
  } else if (bootRoute.kind === "watchlists") {
    resetToNewChat({ skipRouteSync: true, focusNew: false });
    await applyAppRoute(bootRoute, { resetOnNew: true, fallbackOnError: false, focus: false });
  } else {
    resetToNewChat({ skipRouteSync: true, focusNew: true });
    if (bootRoute.malformed) syncRoute({ replace: true });
  }
}

init().catch((error) => toast(error.message, true));

// Legacy global hooks preserved for tests and integrations.
window.scoutLegacyHooks = {
  renderGraphView,
  renderTeam,
  steerActiveRun,
  importCaseBundle,
  decideEdge,
};

export { init };
