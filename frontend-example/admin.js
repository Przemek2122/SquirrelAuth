// The Admin page: the services whose users sign in here, for the owner. The API refuses everyone else (403).
"use strict";

const state = document.getElementById("state");
const servicesState = document.getElementById("services-state");
const servicesTable = document.getElementById("services");
const addForm = document.getElementById("add");
const REFRESH = { 0: "no refresh", 3600: "1 hour", 86400: "1 day", 604800: "7 days", 2592000: "30 days", 7776000: "90 days" };
const ACTIVITY = { never: "Never", first_sign_in: "First sign-in", every_sign_in: "Every sign-in" };

function lifetime(seconds) {
  return seconds % 3600 === 0 ? `${seconds / 3600} h` : `${seconds / 60} min`;
}

function serviceRow(service) {
  const row = document.createElement("tr");
  const refresh = REFRESH[service.refresh_token_lifetime] ?? lifetime(service.refresh_token_lifetime);
  const texts = [service.name, service.client_id, service.redirect_uris.join("\n"),
    `access ${lifetime(service.access_token_lifetime)}, ${refresh}`,
    ACTIVITY[service.activity] ?? service.activity, service.share_name ? "Name and public id" : "Public id only"];
  for (const text of texts) {
    const cell = document.createElement("td");
    cell.textContent = text;
    row.append(cell);
  }
  row.cells[1].className = "id";
  row.cells[2].className = "addresses";
  const actions = document.createElement("td");
  actions.append(deleteButton(service));
  row.append(actions);
  return row;
}

function deleteButton(service) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "soft-danger";
  button.textContent = "Delete";
  button.addEventListener("click", async () => {
    if (button.disabled) return;
    if (!confirm(`Delete ${service.name}? Its users can no longer sign in to it.`)) return;
    button.disabled = true;
    const answer = await call(`/admin/services/${encodeURIComponent(service.client_id)}/delete`, { method: "POST" });
    if (answer.status === 204 || answer.status === 404) {
      show(servicesState, true, `${service.name} deleted.`);
      loadServices();
      return;
    }
    button.disabled = false;
    show(servicesState, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
  return button;
}

async function loadServices() {
  const answer = await call("/admin/services");
  if (answer.status !== 200) {
    show(servicesState, false, problem(answer, `Could not load the services (${answer.status}).`));
    return;
  }
  servicesTable.tBodies[0].replaceChildren(...answer.body.services.map(serviceRow));
  servicesTable.hidden = answer.body.services.length === 0;
  if (answer.body.services.length === 0) {
    servicesState.textContent = "No services yet.";
    servicesState.className = "note";
  } else if (servicesState.textContent === "No services yet.") {
    servicesState.textContent = "";
  }
}

addForm.addEventListener("submit", event => {
  event.preventDefault();
  once(addForm, async () => {
    const fields = new FormData(addForm);
    const status = addForm.querySelector("[role=status]");
    const answer = await call("/admin/services", {
      method: "POST",
      body: JSON.stringify({
        name: fields.get("name"),
        redirect_uris: fields.get("redirect_uris").split("\n").map(line => line.trim()).filter(Boolean),
        access_token_lifetime: Number(fields.get("access_minutes")) * 60,
        refresh_token_lifetime: Number(fields.get("refresh_token_lifetime")),
        activity: fields.get("activity"),
        share_name: fields.get("share_name") === "on",
      }),
    });
    if (answer.status !== 201) {
      show(status, false, problem(answer, `Something went wrong (${answer.status}).`));
      return;
    }
    addForm.reset();
    show(status, true, `${answer.body.service.name} added.`);
    showSecret(answer.body.service, answer.body.client_secret);
    loadServices();
  });
});

// The secret is in the answer to the add only: it stays on the page until the next add or a reload
function showSecret(service, secret) {
  document.getElementById("secret-service").textContent = `${service.name} (client id ${service.client_id})`;
  document.getElementById("secret").textContent = secret;
  document.getElementById("secret-box").hidden = false;
}

document.getElementById("copy-secret").addEventListener("click", async event => {
  const button = event.currentTarget;
  try {
    await navigator.clipboard.writeText(document.getElementById("secret").textContent);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Select and copy it by hand";
  }
  setTimeout(() => { button.textContent = "Copy"; }, 2000);
});

call("/me").then(answer => {
  showNav(answer);
  state.removeAttribute("aria-busy");
  if (answer.status === 200 && answer.body.role === "owner") {
    document.getElementById("admin").hidden = false;
    state.textContent = "";
    loadServices();
  } else if (answer.status === 200) {
    show(state, false, "Only the owner of this server can use this page.");
  } else if (answer.status === 401) {
    show(state, false, "Not signed in. Use the Log in page.");
  } else {
    show(state, false, problem(answer, `Something went wrong (${answer.status}).`));
  }
});
