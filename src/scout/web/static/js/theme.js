import { resetThemeColorCache, state, toast } from "./core.js";
import { renderDiagram } from "./diagram.js";
import { renderEvidenceCompare } from "./evidence.js";
import { renderMap } from "./map.js";

const THEME_STORAGE_KEY = "scout-theme";

function currentTheme() {
  return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
}

function updateThemeToggleUi() {
  const theme = currentTheme();
  const label = document.getElementById("theme-toggle-label");
  const icon = document.getElementById("theme-toggle-icon");
  const button = document.getElementById("theme-toggle-btn");
  const next = theme === "dark" ? "Light theme" : "Dark theme";
  if (label) label.textContent = next;
  if (icon) icon.setAttribute("href", theme === "dark" ? "#i-sun" : "#i-moon");
  if (button) {
    button.setAttribute("aria-label", `Switch to ${next.toLowerCase()}`);
    button.title = `Switch to ${next.toLowerCase()}`;
    button.dataset.theme = theme;
  }
}

function applyTheme(theme, options = {}) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  if (typeof resetThemeColorCache === "function") resetThemeColorCache();
  if (options.persist) {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch (_) {
      // Preference stays active for this page view.
    }
  }
  updateThemeToggleUi();
  if (options.rerender !== false && typeof state !== "undefined" && state.activeCaseId) {
    if (typeof renderMap === "function") renderMap();
    if (state.diagram && typeof renderDiagram === "function") renderDiagram();
    if (typeof renderEvidenceCompare === "function" && state.evidenceCompareOpen) renderEvidenceCompare();
  }
}

function toggleTheme() {
  const next = currentTheme() === "dark" ? "light" : "dark";
  applyTheme(next, { persist: true });
  if (typeof toast === "function") {
    toast(next === "light" ? "Light theme enabled" : "Dark theme enabled");
  }
}

function initThemeToggle() {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === "light" || stored === "dark") {
      document.documentElement.setAttribute("data-theme", stored);
    } else if (!document.documentElement.getAttribute("data-theme")) {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  } catch (_) {
    if (!document.documentElement.getAttribute("data-theme")) {
      document.documentElement.setAttribute("data-theme", "dark");
    }
  }
  updateThemeToggleUi();
  const button = document.getElementById("theme-toggle-btn");
  if (button) button.addEventListener("click", toggleTheme);
  updateThemeToggleUi();
}

export { THEME_STORAGE_KEY, currentTheme, updateThemeToggleUi, applyTheme, toggleTheme, initThemeToggle };
