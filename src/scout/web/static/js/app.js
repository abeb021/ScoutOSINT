async function init() {
  initResizableLayout();
  initDiagramControls();
  initComposerModelSelectors();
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
    topbarMenu.querySelectorAll(".menu-item").forEach((item) => {
      item.addEventListener("click", () => {
        topbarMenu.open = false;
      });
    });
    document.addEventListener("click", (event) => {
      if (topbarMenu.open && !topbarMenu.contains(event.target)) topbarMenu.open = false;
    });
  }
  document.addEventListener("keydown", (event) => {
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
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });
  const chatNewInput = document.getElementById("chat-new-input");
  const chatNewSend = document.getElementById("chat-new-send-btn");
  if (chatNewInput) {
    chatNewInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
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
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        handleComposerSend();
      }
    });
  }
  if (chatMessageSend) chatMessageSend.addEventListener("click", handleComposerSend);
  const chatMessageStop = document.getElementById("chat-message-stop-btn");
  if (chatMessageStop) chatMessageStop.addEventListener("click", stopActiveRun);
  const deliveryMode = document.getElementById("message-delivery-mode");
  if (deliveryMode) deliveryMode.addEventListener("change", updateComposerState);
  document.getElementById("close-modal-btn").addEventListener("click", closeModal);
  document.getElementById("modal-overlay").addEventListener("click", (event) => {
    if (event.target === event.currentTarget) closeModal();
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
    state.replay = null;
    renderReplay();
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
  const artifactMoreBtn = document.getElementById("artifact-more-btn");
  const artifactMoreMenu = document.getElementById("artifact-more-menu");
  if (artifactMoreBtn && artifactMoreMenu) {
    const closeArtifactMore = () => {
      artifactMoreMenu.classList.add("hidden");
      artifactMoreBtn.setAttribute("aria-expanded", "false");
    };
    artifactMoreBtn.addEventListener("click", (event) => {
      event.stopPropagation();
      const willShow = artifactMoreMenu.classList.contains("hidden");
      artifactMoreMenu.classList.toggle("hidden", !willShow);
      artifactMoreBtn.setAttribute("aria-expanded", String(willShow));
    });
    artifactMoreMenu.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", closeArtifactMore);
    });
    document.addEventListener("click", (event) => {
      if (artifactMoreMenu.classList.contains("hidden")) return;
      if (artifactMoreMenu.contains(event.target) || artifactMoreBtn.contains(event.target)) return;
      closeArtifactMore();
    });
  }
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
  if (!state.cases.length) {
    document.getElementById("empty-state").classList.remove("hidden");
    document.getElementById("case-view").classList.add("hidden");
  } else {
    document.getElementById("empty-state").classList.add("hidden");
    document.getElementById("case-view").classList.remove("hidden");
    await selectCase(state.cases[0].id);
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
