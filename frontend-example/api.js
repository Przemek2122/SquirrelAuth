// The auth API, on the same address as these pages (Apache passes /api on to the backend). For an API on another
// address, put its full URL here, list this page's origin in the backend's app.cors.allowed-origins and allow the
// API in connect-src of each page's Content-Security-Policy.
const API = "/api/auth";

// Where the emails of a local run can be read (the Mailpit of compose.yaml; it has no https there)
const MAILPIT = "http://localhost:8025";

// The backend refuses a request of a signed-in browser that changes something without this header: another website
// can make the browser send the request, but cannot read the cookie to fill the header in.
function csrfHeader() {
  const cookie = document.cookie.split("; ").find(part => part.startsWith("__Host-XSRF-TOKEN="));
  return cookie ? { "X-XSRF-TOKEN": decodeURIComponent(cookie.slice("__Host-XSRF-TOKEN=".length)) } : {};
}

async function call(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...csrfHeader(), ...options.headers };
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
  // Seconds to wait after a 429; null when the answer has none
  return { status: response.status, body, retryAfter: response.headers.get("Retry-After") };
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
