"use strict";

/* minimal api helper shared by the site pages */

async function apiFetch(path, options) {
  options = options || {};
  var headers = Object.assign({ "Content-Type": "application/json" }, options.headers);
  var res = await fetch(path, Object.assign({}, options, {
    headers: headers,
    credentials: "same-origin"
  }));
  var data = null;
  try { data = await res.json(); } catch (e) { /* empty or non-json body */ }
  return { ok: res.ok, status: res.status, data: data };
}

async function getCurrentUser() {
  var res = await apiFetch("/api/me");
  return res.ok && res.data && res.data.user ? res.data.user : null;
}

async function logout() {
  await apiFetch("/api/logout", { method: "POST" });
  window.location.href = "/";
}

function showError(el, message) {
  el.textContent = message || "something went wrong — please try again";
  el.hidden = false;
}

/* escape user-generated text before putting it into innerHTML */
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, function (ch) {
    switch (ch) {
      case "&": return "&amp;";
      case "<": return "&lt;";
      case ">": return "&gt;";
      case '"': return "&quot;";
      default: return "&#39;";
    }
  });
}

/* unix seconds -> "February 24, 2022" good luck using on 32bit systems */
function formatDate(unixSeconds) {
  return new Date(unixSeconds * 1000).toLocaleDateString(undefined, {
    year: "numeric",
    month: "long",
    day: "numeric"
  });
}
