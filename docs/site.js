"use strict";

const themeKey = "pkt-project-site-theme";
const root = document.documentElement;
const themeButton = document.querySelector(".theme-toggle");
const statusMessage = document.querySelector("#site-status");
let statusTimer;

function notify(message) {
  clearTimeout(statusTimer);
  statusMessage.textContent = message;
  statusTimer = setTimeout(() => { statusMessage.textContent = ""; }, 4500);
}

function applyTheme(theme) {
  root.dataset.theme = theme;
  const label = `Switch to ${theme === "dark" ? "light" : "dark"} theme`;
  themeButton.setAttribute("aria-label", label);
  themeButton.title = label;
}

try {
  const theme = localStorage.getItem(themeKey);
  if (theme === "light" || theme === "dark") applyTheme(theme);
  else if (theme !== null) console.warn("Ignoring an unrecognized pkt website theme.");
} catch (error) {
  console.warn("Cannot read the pkt website theme preference.", error);
}

themeButton.hidden = false;
themeButton.addEventListener("click", () => {
  const theme = root.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(theme);
  try {
    localStorage.setItem(themeKey, theme);
  } catch (error) {
    console.warn("Cannot save the pkt website theme preference.", error);
    notify("Theme changed, but this browser could not save your preference.");
  }
});

for (const button of document.querySelectorAll("[data-copy]")) {
  button.hidden = false;
  button.addEventListener("click", async () => {
    const code = document.getElementById(button.dataset.copy);
    try {
      await navigator.clipboard.writeText(code.textContent.trim());
      button.textContent = "Copied";
      notify("Command copied to clipboard.");
      setTimeout(() => { button.textContent = "Copy"; }, 1800);
    } catch (error) {
      console.warn("Cannot copy the command.", error);
      notify("Copy was blocked. Select the command and copy it manually.");
    }
  });
}

const tabs = [...document.querySelectorAll(".preview-tabs [role=tab]")];
function selectTab(selected, focus) {
  for (const tab of tabs) {
    const active = tab === selected;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    document.getElementById(tab.getAttribute("aria-controls")).hidden = !active;
  }
  if (focus) selected.focus();
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectTab(tab, false));
  tab.addEventListener("keydown", event => {
    let target;
    if (event.key === "ArrowRight") target = tabs[(index + 1) % tabs.length];
    if (event.key === "ArrowLeft") target = tabs[(index + tabs.length - 1) % tabs.length];
    if (event.key === "Home") target = tabs[0];
    if (event.key === "End") target = tabs[tabs.length - 1];
    if (target) { event.preventDefault(); selectTab(target, true); }
  });
});

const sectionLinks = [...document.querySelectorAll(".docs-sidebar a[href^='#']")];
function markCurrentSection(id) {
  for (const link of sectionLinks) {
    if (link.hash === `#${id}`) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
}
if (sectionLinks.length) {
  markCurrentSection(location.hash.slice(1) || "overview");
  for (const link of sectionLinks) {
    link.addEventListener("click", () => markCurrentSection(link.hash.slice(1)));
  }
  window.addEventListener("hashchange", () => markCurrentSection(location.hash.slice(1) || "overview"));
}
