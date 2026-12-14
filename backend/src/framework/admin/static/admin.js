// Chitragupta admin: theme, navigation drawer, keyboard shortcuts, list
// selection, collapsible filters and the role preview. Loaded in <head>, so
// the saved theme applies before the first paint.
(() => {
  const root = document.documentElement;
  const KEY = "cg-theme";
  const saved = localStorage.getItem(KEY);
  if (saved === "light" || saved === "dark") root.dataset.theme = saved;

  const ready = (fn) =>
    document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", fn) : fn();

  ready(() => {
    // Theme: system → light → dark.
    const theme = document.getElementById("theme-toggle");
    const names = { auto: "Theme: match system", light: "Theme: light", dark: "Theme: dark" };
    const show = () => {
      const mode = root.dataset.theme || "auto";
      theme.dataset.mode = mode;
      theme.title = names[mode];
      theme.setAttribute("aria-label", names[mode]);
    };
    if (theme) {
      show();
      theme.addEventListener("click", () => {
        const order = ["auto", "light", "dark"];
        const next = order[(order.indexOf(root.dataset.theme || "auto") + 1) % order.length];
        if (next === "auto") {
          delete root.dataset.theme;
          localStorage.removeItem(KEY);
        } else {
          root.dataset.theme = next;
          localStorage.setItem(KEY, next);
        }
        show();
      });
    }

    // Navigation drawer on phones and tablets.
    const body = document.body;
    const menu = document.getElementById("nav-open");
    const setNav = (open) => {
      body.classList.toggle("nav-open", open);
      if (menu) menu.setAttribute("aria-expanded", String(open));
    };
    if (menu) menu.addEventListener("click", () => setNav(!body.classList.contains("nav-open")));
    const scrim = document.getElementById("scrim");
    if (scrim) scrim.addEventListener("click", () => setNav(false));

    // "/" focuses search; Escape closes the drawer.
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") setNav(false);
      const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "");
      if (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey) {
        const q = document.getElementById("global-q");
        if (q) {
          e.preventDefault();
          q.focus();
        }
      }
    });

    // Change list selection: select all, and a count by the action menu.
    const boxes = () => document.querySelectorAll(".action-select");
    const counter = document.getElementById("selected-count");
    const count = () => {
      if (!counter) return;
      const n = [...boxes()].filter((c) => c.checked).length;
      counter.textContent = n ? `${n} selected` : "";
      document.querySelectorAll("#result_list tbody tr").forEach((tr) => {
        const c = tr.querySelector(".action-select");
        tr.classList.toggle("selected", !!(c && c.checked));
      });
    };
    const all = document.getElementById("toggle");
    if (all) {
      all.addEventListener("change", () => {
        boxes().forEach((c) => (c.checked = all.checked));
        count();
      });
    }
    boxes().forEach((c) => c.addEventListener("change", count));

    // Filters start folded on narrow screens, open beside the list on wide ones.
    const filters = document.getElementById("changelist-filter");
    if (filters && window.matchMedia("(max-width: 1023px)").matches) filters.open = false;

    // Permissions page: picking a role previews its permissions in the grid.
    document.querySelectorAll("input[name=role][data-perms]").forEach((r) => {
      r.addEventListener("change", () => {
        const want = new Set(r.dataset.perms.split(" "));
        document
          .querySelectorAll(".perm-grid input[name=perm]")
          .forEach((c) => (c.checked = want.has(c.value)));
      });
    });
    document.querySelectorAll(".perm-grid input[name=perm]").forEach((c) => {
      c.addEventListener("change", () => {
        const custom = document.querySelector('input[name=role][value=""]');
        if (custom) custom.checked = true;
      });
    });
  });
})();
