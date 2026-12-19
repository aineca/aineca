// SPDX-License-Identifier: GPL-3.0-or-later
// Light and dark themes. Without a stored choice the page follows the system
// setting (CSS prefers-color-scheme); the toggle stores an explicit choice.
(function () {
  "use strict";
  var KEY = "aineca-theme";
  var root = document.documentElement;
  var media = window.matchMedia("(prefers-color-scheme: dark)");

  function stored() {
    try {
      return window.localStorage.getItem(KEY);
    } catch (e) {
      return null;
    }
  }

  function store(theme) {
    try {
      window.localStorage.setItem(KEY, theme);
    } catch (e) {
      // Storage may be disabled; the choice then lasts for this page only.
    }
  }

  function apply(theme) {
    if (theme === "light" || theme === "dark") {
      root.setAttribute("data-theme", theme);
    } else {
      root.removeAttribute("data-theme");
    }
  }

  function current() {
    var chosen = root.getAttribute("data-theme");
    if (chosen === "light" || chosen === "dark") {
      return chosen;
    }
    return media.matches ? "dark" : "light";
  }

  // Apply a stored choice before the body renders, to avoid a flash.
  apply(stored());

  // The label names the action, so it shows the theme a click switches to.
  // It is a plain button: a changing label must not carry aria-pressed.
  // The button is looked up each time: going back in history, htmx puts a
  // new copy of the page body in place.
  function sync() {
    var button = document.getElementById("theme-toggle");
    if (!button) {
      return;
    }
    button.hidden = false;
    button.textContent = current() === "dark" ? button.dataset.labelLight : button.dataset.labelDark;
  }

  document.addEventListener("DOMContentLoaded", sync);
  document.addEventListener("htmx:historyRestore", sync);
  media.addEventListener("change", sync);
  document.addEventListener("click", function (event) {
    if (!event.target.closest || !event.target.closest("#theme-toggle")) {
      return;
    }
    var next = current() === "dark" ? "light" : "dark";
    apply(next);
    store(next);
    sync();
  });
})();
