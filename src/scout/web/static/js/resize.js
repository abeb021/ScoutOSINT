/* Resizable workspace layout: pointer drag + keyboard arrows + persisted sizes. */

const LAYOUT_STORAGE = {
  sidebarWidth: "scout.sidebarWidth",
  chatPanePercent: "scout.chatPanePercent",
};

const LAYOUT_DEFAULTS = {
  sidebarWidth: 276,
  chatPanePercent: 40,
};

const LAYOUT_LIMITS = {
  sidebarMin: 190,
  sidebarMax: 400,
  chatMinPercent: 30,
  chatMaxPercent: 72,
};

function clampNumber(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

function readLayoutNumber(key, fallback, min, max) {
  try {
    const raw = window.localStorage.getItem(key);
    if (raw === null) return fallback;
    const parsed = Number(raw);
    if (!Number.isFinite(parsed)) return fallback;
    return clampNumber(parsed, min, max);
  } catch (_) {
    return fallback;
  }
}

function writeLayoutNumber(key, value) {
  try {
    window.localStorage.setItem(key, String(value));
  } catch (_) {
    // localStorage can be unavailable in privacy modes; layout still works in-memory.
  }
}

function initSidebarResize() {
  const shell = document.querySelector(".app-shell");
  const handle = document.getElementById("sidebar-resizer");
  if (!shell || !handle) return;

  let width = readLayoutNumber(
    LAYOUT_STORAGE.sidebarWidth,
    LAYOUT_DEFAULTS.sidebarWidth,
    LAYOUT_LIMITS.sidebarMin,
    LAYOUT_LIMITS.sidebarMax
  );

  const applyWidth = (next, persist = true) => {
    width = Math.round(clampNumber(next, LAYOUT_LIMITS.sidebarMin, LAYOUT_LIMITS.sidebarMax));
    shell.style.setProperty("--sidebar-width", `${width}px`);
    handle.setAttribute("aria-valuenow", String(width));
    handle.setAttribute("aria-valuetext", `${width} pixels`);
    if (persist) writeLayoutNumber(LAYOUT_STORAGE.sidebarWidth, width);
  };

  applyWidth(width, false);
  sidebarResetHandler = () => applyWidth(LAYOUT_DEFAULTS.sidebarWidth);

  let dragging = false;
  let dragFrame = 0;
  let latestX = 0;
  const flushDrag = () => {
    if (!dragFrame) return;
    cancelAnimationFrame(dragFrame);
    dragFrame = 0;
    applyWidth(latestX);
  };
  const stopDragging = () => {
    if (!dragging) return;
    dragging = false;
    flushDrag();
    handle.classList.remove("is-dragging");
    document.body.classList.remove("is-resizing");
  };

  handle.addEventListener("pointerdown", (event) => {
    if (window.matchMedia("(max-width: 1100px)").matches) return;
    if (event.pointerType && event.pointerType !== "mouse") return;
    if (event.button !== 0 && event.pointerType === "mouse") return;
    dragging = true;
    event.preventDefault();
    handle.classList.add("is-dragging");
    document.body.classList.add("is-resizing");
    if (typeof handle.setPointerCapture === "function") {
      handle.setPointerCapture(event.pointerId);
    }
  });

  handle.addEventListener("pointermove", (event) => {
    if (!dragging) return;
    latestX = event.clientX;
    if (dragFrame) return;
    dragFrame = requestAnimationFrame(() => {
      dragFrame = 0;
      applyWidth(latestX);
    });
  }, { passive: true });

  handle.addEventListener("pointerup", stopDragging);
  handle.addEventListener("pointercancel", stopDragging);
  handle.addEventListener("lostpointercapture", stopDragging);
  handle.addEventListener("dblclick", () => applyWidth(LAYOUT_DEFAULTS.sidebarWidth));

  handle.addEventListener("keydown", (event) => {
    const step = event.shiftKey ? 32 : 16;
    let next = null;
    if (event.key === "ArrowLeft") next = width - step;
    else if (event.key === "ArrowRight") next = width + step;
    else if (event.key === "Home") next = LAYOUT_LIMITS.sidebarMin;
    else if (event.key === "End") next = LAYOUT_LIMITS.sidebarMax;
    if (next === null) return;
    event.preventDefault();
    applyWidth(next);
  });
}

function initWorkspaceResize() {
  const workspace = document.querySelector(".session-workspace");
  const handle = document.getElementById("workspace-resizer");
  if (!workspace || !handle) return;

  let percent = readLayoutNumber(
    LAYOUT_STORAGE.chatPanePercent,
    LAYOUT_DEFAULTS.chatPanePercent,
    LAYOUT_LIMITS.chatMinPercent,
    LAYOUT_LIMITS.chatMaxPercent
  );

  const applyPercent = (next, persist = true) => {
    percent = clampNumber(next, LAYOUT_LIMITS.chatMinPercent, LAYOUT_LIMITS.chatMaxPercent);
    workspace.style.setProperty("--chat-pane-fr", `${percent.toFixed(3)}fr`);
    workspace.style.setProperty("--artifacts-pane-fr", `${(100 - percent).toFixed(3)}fr`);
    handle.setAttribute("aria-valuenow", String(Math.round(percent)));
    handle.setAttribute("aria-valuetext", `${Math.round(percent)} percent`);
    if (persist) writeLayoutNumber(LAYOUT_STORAGE.chatPanePercent, Number(percent.toFixed(2)));
  };

  applyPercent(percent, false);
  workspaceResetHandler = () => applyPercent(LAYOUT_DEFAULTS.chatPanePercent);

  const isDesktopSplit = () =>
    window.matchMedia("(min-width: 1101px)").matches && workspace.classList.contains("artifacts-visible");

  let dragging = false;
  let dragFrame = 0;
  let latestX = 0;
  const applyDrag = () => {
    dragFrame = 0;
    const rect = workspace.getBoundingClientRect();
    if (rect.width <= 0) return;
    applyPercent(((latestX - rect.left) / rect.width) * 100);
  };
  const stopDragging = () => {
    if (!dragging) return;
    dragging = false;
    if (dragFrame) {
      cancelAnimationFrame(dragFrame);
      dragFrame = 0;
      applyDrag();
    }
    handle.classList.remove("is-dragging");
    document.body.classList.remove("is-resizing");
  };

  handle.addEventListener("pointerdown", (event) => {
    if (!isDesktopSplit()) return;
    if (event.pointerType && event.pointerType !== "mouse") return;
    if (event.button !== 0 && event.pointerType === "mouse") return;
    dragging = true;
    event.preventDefault();
    handle.classList.add("is-dragging");
    document.body.classList.add("is-resizing");
    if (typeof handle.setPointerCapture === "function") {
      handle.setPointerCapture(event.pointerId);
    }
  });

  handle.addEventListener("pointermove", (event) => {
    if (!dragging) return;
    latestX = event.clientX;
    if (dragFrame) return;
    dragFrame = requestAnimationFrame(() => {
      dragFrame = 0;
      applyDrag();
    });
  }, { passive: true });

  handle.addEventListener("pointerup", stopDragging);
  handle.addEventListener("pointercancel", stopDragging);
  handle.addEventListener("lostpointercapture", stopDragging);
  handle.addEventListener("dblclick", () => applyPercent(LAYOUT_DEFAULTS.chatPanePercent));

  handle.addEventListener("keydown", (event) => {
    if (!isDesktopSplit()) return;
    const step = event.shiftKey ? 8 : 4;
    let next = null;
    if (event.key === "ArrowLeft") next = percent - step;
    else if (event.key === "ArrowRight") next = percent + step;
    else if (event.key === "Home") next = LAYOUT_LIMITS.chatMinPercent;
    else if (event.key === "End") next = LAYOUT_LIMITS.chatMaxPercent;
    if (next === null) return;
    event.preventDefault();
    applyPercent(next);
  });
}

let sidebarResetHandler = () => {};
let workspaceResetHandler = () => {};
let sidebarDrawerCloser = null;

function closeSidebarDrawer(returnFocus = false) {
  if (typeof sidebarDrawerCloser === "function") return sidebarDrawerCloser(returnFocus);
  return false;
}

function initSidebarToggle() {
  const shell = document.querySelector(".app-shell");
  const button = document.getElementById("sidebar-toggle-btn");
  const backdrop = document.getElementById("sidebar-backdrop");
  const closeButton = document.getElementById("sidebar-close-btn");
  const workspace = document.querySelector(".workspace");
  if (!shell || !button) return;
  const isNarrow = () => window.matchMedia("(max-width: 1100px)").matches;

  const setDrawerBackgroundInert = (inert) => {
    if (!workspace) return;
    if (inert) {
      workspace.setAttribute("inert", "");
      workspace.setAttribute("aria-hidden", "true");
    } else {
      workspace.removeAttribute("inert");
      workspace.removeAttribute("aria-hidden");
    }
  };

  const closeDrawer = (returnFocus = false) => {
    const wasOpen = shell.classList.contains("sidebar-open");
    shell.classList.remove("sidebar-open");
    if (backdrop) backdrop.classList.add("hidden");
    button.setAttribute("aria-expanded", "false");
    setDrawerBackgroundInert(false);
    if (returnFocus && wasOpen) button.focus({ preventScroll: true });
  };
  sidebarDrawerCloser = (returnFocus = false) => {
    if (!isNarrow()) return false;
    const wasOpen = shell.classList.contains("sidebar-open");
    closeDrawer(Boolean(returnFocus && wasOpen));
    return wasOpen;
  };
  const openDrawer = () => {
    shell.classList.add("sidebar-open");
    if (backdrop) backdrop.classList.remove("hidden");
    button.setAttribute("aria-expanded", "true");
    setDrawerBackgroundInert(true);
    window.requestAnimationFrame(() => {
      const target = document.getElementById("case-search");
      if (target && shell.classList.contains("sidebar-open")) target.focus({ preventScroll: true });
    });
  };

  if (isNarrow()) {
    closeDrawer();
  } else {
    button.setAttribute("aria-expanded", String(!shell.classList.contains("sidebar-hidden")));
  }

  button.addEventListener("click", () => {
    if (isNarrow()) {
      if (shell.classList.contains("sidebar-open")) closeDrawer(true);
      else openDrawer();
      return;
    }
    const hidden = !shell.classList.contains("sidebar-hidden");
    shell.classList.toggle("sidebar-hidden", hidden);
    button.setAttribute("aria-expanded", String(!hidden));
  });

  if (backdrop) backdrop.addEventListener("click", () => closeDrawer(true));
  if (closeButton) closeButton.addEventListener("click", () => closeDrawer(true));
  shell.addEventListener("click", (event) => {
    if (!isNarrow()) return;
    if (event.target.closest("#case-list .case-item")) closeDrawer(true);
    else if (event.target.closest("#new-case-btn")) closeDrawer(false);
    else if (event.target.closest("#watchlists-nav-btn")) closeDrawer(false);
    else if (event.target.closest("[data-rail-tab]")) closeDrawer(false);
  });
  document.addEventListener("keydown", (event) => {
    if (!isNarrow() || !shell.classList.contains("sidebar-open")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeDrawer(true);
      return;
    }
    if (event.key !== "Tab") return;
    const sidebar = document.getElementById("sidebar");
    if (!sidebar) return;
    const focusables = [...sidebar.querySelectorAll(
      "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex='-1'])"
    )].filter((element) => element.offsetParent !== null);
    if (!focusables.length) return;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (event.shiftKey && (document.activeElement === first || !sidebar.contains(document.activeElement))) {
      event.preventDefault();
      last.focus({ preventScroll: true });
    } else if (!event.shiftKey && (document.activeElement === last || !sidebar.contains(document.activeElement))) {
      event.preventDefault();
      first.focus({ preventScroll: true });
    }
  });
  let resizeFrame = 0;
  window.addEventListener("resize", () => {
    if (resizeFrame) return;
    resizeFrame = window.requestAnimationFrame(() => {
      resizeFrame = 0;
      if (isNarrow()) {
        shell.classList.remove("sidebar-hidden");
        setDrawerBackgroundInert(shell.classList.contains("sidebar-open"));
        button.setAttribute("aria-expanded", String(shell.classList.contains("sidebar-open")));
      } else {
        shell.classList.remove("sidebar-open");
        if (backdrop) backdrop.classList.add("hidden");
        setDrawerBackgroundInert(false);
        button.setAttribute("aria-expanded", String(!shell.classList.contains("sidebar-hidden")));
      }
    });
  }, { passive: true });
}

function resetResizableLayout() {
  try {
    window.localStorage.removeItem(LAYOUT_STORAGE.sidebarWidth);
    window.localStorage.removeItem(LAYOUT_STORAGE.chatPanePercent);
  } catch (_) {
    // ignore storage failures
  }
  sidebarResetHandler();
  workspaceResetHandler();
  const shell = document.querySelector(".app-shell");
  const backdrop = document.getElementById("sidebar-backdrop");
  const workspace = document.querySelector(".workspace");
  if (shell) {
    shell.classList.remove("sidebar-hidden");
    shell.classList.remove("sidebar-open");
  }
  if (backdrop) backdrop.classList.add("hidden");
  if (workspace) {
    workspace.removeAttribute("inert");
    workspace.removeAttribute("aria-hidden");
  }
  const button = document.getElementById("sidebar-toggle-btn");
  if (button) {
    button.setAttribute(
      "aria-expanded",
      String(window.matchMedia("(max-width: 1100px)").matches ? false : true)
    );
  }
}

function initViewportHeight() {
  const root = document.documentElement;
  let frame = 0;
  const apply = () => {
    frame = 0;
    const narrow = window.matchMedia("(max-width: 1100px)").matches;
    const viewport = window.visualViewport;
    if (
      !narrow
      || !viewport
      || !viewport.height
      || (typeof viewport.scale === "number" && Math.abs(viewport.scale - 1) > 0.01)
    ) {
      root.style.removeProperty("--app-height");
      return;
    }
    root.style.setProperty("--app-height", `${Math.max(240, Math.round(viewport.height))}px`);
  };
  const schedule = () => {
    if (frame) return;
    frame = window.requestAnimationFrame(apply);
  };
  window.addEventListener("resize", schedule, { passive: true });
  window.addEventListener("orientationchange", schedule, { passive: true });
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", schedule, { passive: true });
    window.visualViewport.addEventListener("scroll", schedule, { passive: true });
  }
  schedule();
}

function initResizableLayout() {
  initViewportHeight();
  initSidebarResize();
  initWorkspaceResize();
  initSidebarToggle();
}

export { LAYOUT_STORAGE, LAYOUT_DEFAULTS, LAYOUT_LIMITS, clampNumber, readLayoutNumber, writeLayoutNumber, initSidebarResize, initWorkspaceResize, sidebarResetHandler, workspaceResetHandler, closeSidebarDrawer, initSidebarToggle, resetResizableLayout, initResizableLayout };
