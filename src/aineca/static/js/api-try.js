// SPDX-License-Identifier: GPL-3.0-or-later
// Sends the calls of the API reference with the token typed in the page.
// The token is never stored, and the session cookie is never sent.
"use strict";

const token = document.getElementById("api-token");
document.getElementById("api-try").hidden = false;

async function send(form) {
  const status = form.querySelector(".api-status");
  const output = form.querySelector("pre");
  let path = form.dataset.path;
  const query = new URLSearchParams();
  for (const input of form.querySelectorAll("input[data-place]")) {
    if (input.dataset.place === "path") {
      path = path.replace(`{${input.name}}`, encodeURIComponent(input.value));
    } else if (input.value) {
      query.set(input.name, input.value);
    }
  }
  const headers = { Accept: "application/json" };
  if (token.value.trim()) {
    headers.Authorization = `Bearer ${token.value.trim()}`;
  }
  const options = { method: form.dataset.method, headers, credentials: "omit", cache: "no-store" };
  if (form.dataset.method !== "GET") {
    // Every write says it sends JSON, even without a body.
    headers["Content-Type"] = "application/json";
  }
  const body = form.querySelector("textarea[data-place=body]");
  if (body) {
    options.body = body.value;
  }
  status.textContent = "…";
  output.hidden = true;
  try {
    const response = await fetch(query.size ? `${path}?${query}` : path, options);
    let text = await response.text();
    try {
      text = JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      // Not JSON: shown as it is.
    }
    status.textContent = `${response.status} ${response.statusText}`;
    output.firstElementChild.textContent = text;
    output.hidden = !text;
  } catch {
    status.textContent = form.dataset.failed;
  }
}

for (const form of document.querySelectorAll(".api-form")) {
  form.hidden = false;
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    send(form);
  });
}
