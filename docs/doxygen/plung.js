// Behaviour of the documentation site that Doxygen does not have: the switch
// between light and dark, the menu on narrow screens, scrollable tables, links
// to headings, and names for controls that Doxygen leaves without one.
// Loaded in the head, so that a stored theme applies before the first paint.
(function () {
  "use strict";

  const root = document.documentElement;
  const THEME_KEY = "plung-docs-theme";
  const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function storedTheme() {
    try {
      const theme = localStorage.getItem(THEME_KEY);
      return theme === "dark" || theme === "light" ? theme : null;
    } catch (error) {
      return null; // storage is blocked
    }
  }

  function systemTheme() {
    return darkQuery.matches ? "dark" : "light";
  }

  function applyTheme(theme) {
    if (theme) {
      root.dataset.theme = theme;
    } else {
      delete root.dataset.theme;
    }
  }

  applyTheme(storedTheme());

  function initThemeToggle() {
    const button = document.getElementById("theme-toggle");
    const other = () => ((root.dataset.theme || systemTheme()) === "dark" ? "light" : "dark");
    function label() {
      button.textContent = other() === "dark" ? "Dark" : "Light";
      button.title = "Switch to the " + other() + " theme";
      button.setAttribute("aria-label", button.title);
    }
    button.addEventListener("click", function () {
      // Choosing the theme of the system means to follow the system again.
      const theme = other() === systemTheme() ? null : other();
      applyTheme(theme);
      try {
        if (theme) {
          localStorage.setItem(THEME_KEY, theme);
        } else {
          localStorage.removeItem(THEME_KEY);
        }
      } catch (error) {
        // The choice then holds for this page only.
      }
      label();
    });
    darkQuery.addEventListener("change", label);
    label();
  }

  // Doxygen stores the widths of the side panels whenever the window changes,
  // also the ones that it shrinks to fit a narrow window. Store only widths
  // that the reader has dragged.
  function keepPanelWidths() {
    let dragging = false;
    for (const type of ["mousedown", "touchstart"]) {
      document.addEventListener(type, () => { dragging = true; }, true);
    }
    for (const type of ["mouseup", "touchend"]) {
      document.addEventListener(type, () => { dragging = false; }, true);
    }
    const write = Cookie.writeSetting;
    Cookie.writeSetting = function (name, ...rest) {
      if (dragging || (name !== "width" && name !== "pagenav")) {
        write.call(this, name, ...rest);
      }
    };
  }

  function initMenu() {
    const button = document.getElementById("menu-toggle");
    const tree = document.getElementById("side-nav");
    function show(open) {
      document.body.classList.toggle("menu-open", open);
      button.setAttribute("aria-expanded", String(open));
    }
    button.addEventListener("click", () => show(!document.body.classList.contains("menu-open")));
    tree.addEventListener("click", function (event) {
      if (event.target.closest(".label a:not(.nolink)")) {
        show(false);
      }
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && document.body.classList.contains("menu-open")) {
        show(false);
        button.focus();
      }
    });
  }

  // Mark the section in the navigation at the top, and show the path to the
  // page above its title. Doxygen writes no path for Markdown pages, so both
  // come from the tree, which marks the current page once it has loaded.
  function initLocation() {
    const name = (link) => link.pathname.slice(link.pathname.lastIndexOf("/") + 1) || "index.html";
    const page = name(location);
    const sections = [...document.querySelectorAll("#section-nav > ul > li > a")];
    const current = sections.find((link) => name(link) === page);
    const title = document.querySelector("#doc-content .headertitle");
    if (current) {
      current.setAttribute("aria-current", "page");
    }
    if (current || !title) {
      return;
    }

    const nav = document.createElement("nav");
    nav.id = "breadcrumb";
    nav.setAttribute("aria-label", "Breadcrumb");
    title.before(nav); // empty at first, so that the title does not move later

    const tree = document.getElementById("nav-tree-contents");
    const observer = new MutationObserver(function () {
      const selected = document.getElementById("selected");
      if (!selected) {
        return;
      }
      observer.disconnect();
      const path = [];
      for (let node = selected.closest("li"); node; node = node.parentElement.closest("li")) {
        const link = node.querySelector(":scope > .item .label a");
        if (name(link) !== page) {
          path.unshift(link);
        }
      }
      path.shift(); // the project itself
      const list = document.createElement("ol");
      for (const link of path) {
        const item = document.createElement("li");
        if (link.classList.contains("nolink")) {
          item.textContent = link.textContent;
        } else {
          const copy = document.createElement("a");
          copy.href = link.href;
          copy.textContent = link.textContent;
          item.append(copy);
        }
        list.append(item);
      }
      nav.append(list);
      const section = path.length && sections.find((link) => name(link) === name(path[0]));
      if (section) {
        section.setAttribute("aria-current", "true");
      }
    });
    observer.observe(tree, { childList: true, subtree: true, attributeFilter: ["id"] });
  }

  // Close the submenu with Escape without moving the focus or the pointer.
  function initSubmenu() {
    for (const item of document.querySelectorAll("#section-nav li:has(> ul)")) {
      const open = () => item.classList.remove("closed");
      item.addEventListener("mouseenter", open);
      item.addEventListener("focusout", open);
      document.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
          item.classList.add("closed");
        }
      });
    }
  }

  function wrapTables() {
    const tables = document.querySelectorAll("table.markdownTable, table.doxtable, table.fieldtable");
    for (const table of tables) {
      const box = document.createElement("div");
      box.className = "table-scroll";
      table.before(box);
      box.append(table);
    }
    function update() {
      for (const box of document.querySelectorAll(".table-scroll, .fragment")) {
        if (box.scrollWidth > box.clientWidth) {
          box.tabIndex = 0; // the keyboard can scroll it
        } else {
          box.removeAttribute("tabindex");
        }
      }
    }
    window.addEventListener("resize", update);
    update();
  }

  function nameControls() {
    const search = document.getElementById("MSearchField");
    if (search) {
      search.setAttribute("aria-label", "Search the documentation");
      document.getElementById("MSearchClose").setAttribute("aria-label", "Close the search results");
      const filter = document.getElementById("MSearchSelect");
      filter.setAttribute("role", "button");
      filter.setAttribute("aria-label", "Search filter");
    }
    for (const copy of document.querySelectorAll(".clipboard")) {
      copy.tabIndex = 0;
      copy.setAttribute("role", "button");
      copy.setAttribute("aria-label", copy.title);
      copy.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          copy.click();
        }
      });
    }
    // The tree is built while it is used, so name its arrows on use.
    function nameArrow(event) {
      const toggle = event.target.closest("a");
      const arrow = toggle && toggle.querySelector(":scope > .arrow > .arrowhead");
      if (arrow) {
        const label = toggle.parentElement.querySelector(".label").textContent;
        toggle.setAttribute("aria-label", "Contents of " + label);
        toggle.setAttribute("aria-expanded", String(arrow.classList.contains("opened")));
      }
    }
    const tree = document.getElementById("nav-tree");
    tree.addEventListener("focusin", nameArrow);
    tree.addEventListener("click", nameArrow);
  }

  function initSkipLink() {
    const content = document.getElementById("doc-content");
    content.tabIndex = -1;
    document.getElementById("skip-link").addEventListener("click", function (event) {
      event.preventDefault(); // Doxygen looks up every new hash in its tree
      content.focus();
    });
  }

  // After Doxygen has copied the headings to the page outline.
  function linkHeadings() {
    for (const heading of document.querySelectorAll(".contents :is(h1, h2, h3, h4, h5, h6).doxsection")) {
      const anchor = heading.querySelector("a.anchor[id]");
      if (anchor) {
        const link = document.createElement("a");
        link.className = "heading-link";
        link.href = "#" + anchor.id;
        link.textContent = "#";
        link.setAttribute("aria-label", "Link to this section");
        heading.append(link);
      }
    }
  }

  $(function () {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      $.fx.off = true;
    }
    keepPanelWidths();
    initThemeToggle();
    initMenu();
    initLocation();
    initSubmenu();
    wrapTables();
    nameControls();
    initSkipLink();
  });
  window.addEventListener("load", linkHeadings);
})();
