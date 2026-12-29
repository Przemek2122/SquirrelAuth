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
    show(state, true, "Signed in.");
  } else if (answer.status === 401) {
    show(state, false, "Not signed in. Use the Log in page.");
  } else {
    show(state, false, problem(answer, `Something went wrong (${answer.status}).`));
  }
});
