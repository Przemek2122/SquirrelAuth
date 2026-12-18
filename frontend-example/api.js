// The auth API, on the same address as these pages (Apache passes /api on to the backend). For an API on another
// address, put its full URL here, list this page's origin in the backend's app.cors.allowed-origins and allow the
// API in connect-src of each page's Content-Security-Policy.
const API = "/api/auth";

// Where the emails of a local run can be read (the Mailpit of compose.yaml; it has no https there)
const MAILPIT = "http://localhost:8025";

// X-Requested-With: a failed login then answers 401 without asking the browser to show its own login window.
async function call(path, options = {}) {
  const headers = { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest", ...options.headers };
  let response;
  try {
    response = await fetch(API + path, { ...options, headers });
  } catch {
    // Server down, network error or a blocked request: fetch gives no status at all
    return { status: 0, body: { detail: "Could not reach the server." } };
  }
  // The proxy answers 502-504 when the backend is down or too slow
  if (response.status >= 502 && response.status <= 504) {
    return { status: response.status, body: { detail: "Could not reach the server." } };
  }
  const text = await response.text();
  let body;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  return { status: response.status, body };
}

// Runs a form's request with its submit button disabled, so a double click sends it only once.
async function once(form, work) {
  const button = form.querySelector("button[type=submit]");
  if (button.disabled) return;
  button.disabled = true;
  try { await work(); } finally { button.disabled = false; }
}

function show(element, ok, message) {
  element.textContent = message;
  element.className = ok ? "result ok" : "result error";
}

// Error text from a problem+json answer, or a fallback.
function problem(result, fallback) {
  return result.body?.detail || fallback;
}
