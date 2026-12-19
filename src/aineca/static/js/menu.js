// SPDX-License-Identifier: GPL-3.0-or-later
// On narrow screens the main menu folds behind a "Menu" button. Without this
// script the menu stays shown; the class is set before the body renders, so
// the folded menu never flashes open. The button and the menu are looked up
// at each event: going back in history, htmx puts a new copy of the page body
// in place.
(function () {
  "use strict";
  document.documentElement.classList.add("menu-folds");

  function parts() {
    return {
      button: document.getElementById("menu-toggle"),
      nav: document.getElementById("site-nav"),
    };
  }

  function show(found, open) {
    found.button.setAttribute("aria-expanded", open ? "true" : "false");
    found.nav.classList.toggle("site-nav--open", open);
  }

  document.addEventListener("DOMContentLoaded", function () {
    var found = parts();
    if (!found.button || !found.nav) {
      document.documentElement.classList.remove("menu-folds");
    }
  });

  document.addEventListener("click", function (event) {
    var found = parts();
    if (!found.button || !found.nav || !event.target.closest) {
      return;
    }
    if (event.target.closest("#menu-toggle")) {
      show(found, found.button.getAttribute("aria-expanded") !== "true");
    }
  });

  // Escape, anywhere in the header, folds the menu again and gives the focus
  // back to its button.
  document.addEventListener("keydown", function (event) {
    var found = parts();
    if (event.key !== "Escape" || !found.button || !found.nav) {
      return;
    }
    if (found.button.getAttribute("aria-expanded") === "true" && found.button.closest("header").contains(event.target)) {
      show(found, false);
      found.button.focus();
    }
  });
})();
