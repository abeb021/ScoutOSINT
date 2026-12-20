import { resetToNewChat } from "./chat.js";
import { isEditableTarget, state } from "./core.js";
import { closeSearchOverlay, openSearchOverlay } from "./search.js";
import { openModal } from "./shell.js";

function openShortcutsHelp() {
  if (typeof openModal !== "function") return;
  openModal("KEYBOARD", "Keyboard shortcuts", `
    <table class="shortcut-table">
      <tbody>
        <tr><td><kbd>/</kbd></td><td>Open global search across cases and artifacts</td></tr>
        <tr><td><kbd>n</kbd></td><td>Start a new chat</td></tr>
        <tr><td><kbd>?</kbd></td><td>Show this keyboard shortcut guide</td></tr>
        <tr><td><kbd>Esc</kbd></td><td>Close menus, search, or the open dialog</td></tr>
        <tr><td><kbd>Enter</kbd></td><td>Send the current composer message (Shift+Enter inserts a new line) or activate the focused item</td></tr>
        <tr><td><kbd>←</kbd> <kbd>→</kbd></td><td>Move between artifact tabs and resize focused splitters</td></tr>
        <tr><td><kbd>↑</kbd> <kbd>↓</kbd></td><td>Move through menus, search results, and identity chart cards</td></tr>
      </tbody>
    </table>
    <p class="shortcut-note">Shortcuts are ignored while typing in an input, select, textarea, or other editable field.</p>
  `);
}

function initKeyboardShortcuts() {
  const helpBtn = document.getElementById("shortcuts-btn");
  if (helpBtn) helpBtn.addEventListener("click", openShortcutsHelp);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (state.searchOpen) {
        event.preventDefault();
        closeSearchOverlay();
      }
      return;
    }
    if (event.defaultPrevented) return;
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (isEditableTarget(event.target)) return;
    const modalOverlay = document.getElementById("modal-overlay");
    const modalOpen = Boolean(modalOverlay && !modalOverlay.classList.contains("hidden"));
    if (modalOpen || state.searchOpen) return;
    if (event.key === "/") {
      event.preventDefault();
      openSearchOverlay("", { updateRoute: true });
      return;
    }
    if (event.key === "?") {
      event.preventDefault();
      openShortcutsHelp();
      return;
    }
    if ((event.key === "n" || event.key === "N") && !event.shiftKey) {
      event.preventDefault();
      if (typeof resetToNewChat === "function") resetToNewChat();
    }
  });
}

export { openShortcutsHelp, initKeyboardShortcuts };
