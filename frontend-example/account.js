// The Account page: shows who is signed in. The token is in a cookie the page cannot read, so it asks the API.
const state = document.getElementById("state");
const actions = document.getElementById("actions");

for (const button of actions.querySelectorAll("button")) {
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    button.disabled = true;
    const answer = await call(button.dataset.path, { method: "POST" });
    // 401: the session ended some other way, so the user is signed out all the same
    if (answer.status === 204 || answer.status === 401) {
      location.replace("index.html");
      return;
    }
    button.disabled = false;
    show(state, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
}

// One row per provider: connected with a way to disconnect, not connected with a way to connect, or not set up on the
// server (the API lists only the providers that are on, and connected ones), with no way to connect
const connections = document.getElementById("connections");
const connectionState = document.getElementById("connection-state");
const PROVIDERS = { google: "Google", microsoft: "Microsoft" };

function showConnections(list) {
  connections.replaceChildren();
  const offered = new Map(list.map(({ provider, connected }) => [provider, connected]));
  for (const provider of new Set([...Object.keys(PROVIDERS), ...offered.keys()])) {
    const connected = offered.get(provider);
    const name = document.createElement("dt");
    name.textContent = PROVIDERS[provider] ?? provider;
    const row = document.createElement("dd");
    const text = document.createElement("span");
    text.textContent = connected ? "Connected" : connected === false ? "Not connected" : "Not set up on this server";
    text.className = connected ? "connected" : "note";
    row.append(text);
    if (connected !== undefined) row.append(connected ? disconnectButton(provider) : connectLink(provider));
    connections.append(name, row);
  }
  connections.hidden = false;
  document.getElementById("connections-title").hidden = false;
}

// A link, not a request of this page: the browser itself must go to the provider and come back
function connectLink(provider) {
  const link = document.createElement("a");
  link.href = `${API}/oidc/${provider}?connect=true`;
  link.textContent = "Connect now";
  return link;
}

function disconnectButton(provider) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "caution";
  button.textContent = "Disconnect now";
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    button.disabled = true;
    const answer = await call(`/connections/${provider}/disconnect`, { method: "POST" });
    if (answer.status === 204) {
      show(connectionState, true, `${PROVIDERS[provider] ?? provider} disconnected.`);
      loadConnections();
      loadActivity();
      return;
    }
    button.disabled = false;
    show(connectionState, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
  return button;
}

async function loadConnections() {
  const answer = await call("/connections");
  if (answer.status === 200) showConnections(answer.body.connections);
}

// Recent activity: what happened to the account, newest first, so the owner notices what they did not do
const EVENTS = {
  signed_in: name => (name ? `Signed in with ${name}` : "Signed in with password and code"),
  password_changed: () => "Password changed",
  logout_all: () => "Signed out on all devices",
  provider_connected: name => `${name} account connected`,
  provider_joined: name => `${name} account joined by its first sign-in`,
  provider_disconnected: name => `${name} account disconnected`,
  copied_token: () => "A copied sign-in was used: that session was ended",
};

// A short name of the browser and system, e.g. "Chrome on Linux"; the whole header is in the cell's tooltip
const BROWSERS = [[/Edg\//, "Edge"], [/OPR\/|Opera/, "Opera"], [/Firefox\//, "Firefox"], [/Chrome\//, "Chrome"], [/Safari\//, "Safari"]];
const SYSTEMS = [[/Windows/, "Windows"], [/Android/, "Android"], [/iPhone|iPad/, "iOS"], [/Mac OS X/, "macOS"], [/CrOS/, "ChromeOS"], [/Linux/, "Linux"]];

function client(address, userAgent) {
  if (!userAgent) return address;
  const browser = BROWSERS.find(([pattern]) => pattern.test(userAgent))?.[1];
  const system = SYSTEMS.find(([pattern]) => pattern.test(userAgent))?.[1];
  const device = [browser, system].filter(Boolean).join(" on ") || "Another client";
  return `${address} · ${device}`;
}

const activity = document.getElementById("activity");
const activityBox = document.getElementById("activity-box");
const activityState = document.getElementById("activity-state");
const activityMore = document.getElementById("activity-more");
// The cursor of the next, older page, or null at the end; a reload starts a new run, and answers of the old one are dropped
let activityNext = null;
let activityRun = 0;
let activityLoading = false;

function activityRow({ event, provider, client: address, user_agent: userAgent, time }) {
  const row = document.createElement("tr");
  const name = PROVIDERS[provider] ?? provider;
  for (const text of [new Date(time).toLocaleString(), EVENTS[event]?.(name) ?? event, client(address, userAgent)]) {
    const cell = document.createElement("td");
    cell.textContent = text;
    row.append(cell);
  }
  if (userAgent) row.lastChild.title = userAgent;
  return row;
}

// Older events load when the end of the box comes into view
const moreObserver = new IntersectionObserver(entries => {
  if (entries.some(entry => entry.isIntersecting) && activityNext && !activityLoading) loadActivity(true);
}, { root: activityBox, rootMargin: "0px 0px 40px 0px" });

async function loadActivity(more = false) {
  const run = more ? activityRun : ++activityRun;
  activityLoading = true;
  const answer = await call(more ? `/activity?before=${encodeURIComponent(activityNext)}` : "/activity");
  if (run !== activityRun) return;
  activityLoading = false;
  document.getElementById("activity-title").hidden = false;
  if (answer.status !== 200) {
    if (more) {
      // The end stays in view, so the observer would not fire again: it is watched anew a little later
      activityMore.textContent = "Could not load older activity. Trying again soon…";
      moreObserver.unobserve(activityMore);
      setTimeout(() => { if (run === activityRun) moreObserver.observe(activityMore); }, 10000);
      return;
    }
    activityBox.hidden = true;
    show(activityState, false, problem(answer, "Could not load recent activity."));
    return;
  }
  const rows = answer.body.events.map(activityRow);
  if (more) activity.tBodies[0].append(...rows);
  else activity.tBodies[0].replaceChildren(...rows);
  activityNext = answer.body.next;
  const shown = activity.tBodies[0].rows.length;
  activityBox.hidden = shown === 0;
  // A short list needs no box of the full height
  activityBox.classList.toggle("short", !activityNext && shown <= 4);
  document.getElementById("activity-note").hidden = false;
  activityState.textContent = shown === 0 ? "Nothing in the last 90 days." : "";
  activityState.className = "note";
  activityMore.textContent = activityNext ? "Loading…" : "No older activity.";
  // Watched again, so an end still in view after this page loads the next one too
  moreObserver.unobserve(activityMore);
  if (activityNext) moreObserver.observe(activityMore);
}

// The API sends the browser back here with ?oidc=failed when an account could not be connected
if (new URLSearchParams(location.search).get("oidc") === "failed") {
  show(connectionState, false, "Could not connect that account. It may be connected to another user already.");
}

call("/me").then(answer => {
  showNav(answer);
  state.removeAttribute("aria-busy");
  if (answer.status === 200) {
    document.getElementById("email").textContent = answer.body.email;
    document.getElementById("id").textContent = answer.body.id;
    document.getElementById("account").hidden = false;
    actions.hidden = false;
    loadConnections();
    loadActivity();
    show(state, true, "Signed in.");
  } else if (answer.status === 401) {
    show(state, false, "Not signed in. Use the Log in page.");
  } else {
    show(state, false, problem(answer, `Something went wrong (${answer.status}).`));
  }
});
