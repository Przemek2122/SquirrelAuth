// The Register, Log in and Reset password pages: form "start" asks for the code, then form "finish" takes its place and uses the code.
// Each form names its request in data-path and the status of a good answer in data-ok; fields are named like the API's.
// After a good answer the last form shows its data-done text, or opens the page named in data-next.
const start = document.getElementById("start");
const finish = document.getElementById("finish");
const back = document.getElementById("back");
// In a new tab: this page keeps its step only while it stays open
Object.assign(document.getElementById("mailpit"), { href: MAILPIT, target: "_blank", rel: "noopener" });

function send(form, onOk) {
  form.addEventListener("submit", event => {
    event.preventDefault();
    once(form, async () => {
      // No leaving the step while its request runs: the answer would land in a hidden form
      back.disabled = true;
      try {
        const fields = Object.fromEntries(new FormData(form));
        // On every form of these pages: an optional field left empty is not sent, as the API takes an empty one as a
        // wrong value, not as none
        for (const input of form.querySelectorAll("input:not([required]):not([type=hidden])")) {
          if (input.value === "") delete fields[input.name];
        }
        const answer = await call(form.dataset.path, { method: "POST", body: JSON.stringify(fields) });
        if (answer.status === Number(form.dataset.ok)) await onOk(fields);
        else show(form.querySelector("[role=status]"), false, problem(answer, `Something went wrong (${answer.status}).`));
      } finally {
        back.disabled = false;
      }
    });
  });
}

// The email of the started step, kept so the link in the mail can open the code form in a new tab.
// Named by the request, not the address: one page can have two addresses (/ and /index.html)
const STARTED = `started:${start.dataset.path}`;
// As long as a code is valid
const STARTED_FOR = 10 * 60 * 1000;

function startedEmail() {
  try {
    const { email, at } = JSON.parse(localStorage.getItem(STARTED));
    if (Date.now() - at < STARTED_FOR) return email;
  } catch {
    // Nothing kept, or not in this format
  }
  localStorage.removeItem(STARTED);
  return null;
}

function showStep(shown, hidden) {
  hidden.reset();
  show(hidden.querySelector("[role=status]"), true, "");
  hidden.hidden = true;
  shown.hidden = false;
  shown.querySelector("input:not([type=hidden])").focus();
}

// The same next step for every email: the API doesn't say whether the email has an account
function showFinish(email) {
  showStep(finish, start);
  finish.email.value = email;
  document.getElementById("sent-to").textContent = email;
}

send(start, fields => {
  localStorage.setItem(STARTED, JSON.stringify({ email: fields.email, at: Date.now() }));
  showFinish(fields.email);
});

send(finish, () => {
  localStorage.removeItem(STARTED);
  if (finish.dataset.next) {
    // Replaced, so Back does not return to a step with a used code
    location.replace(finish.dataset.next);
    // Never done: the buttons stay off until the browser has left the page
    return new Promise(() => {});
  }
  const email = finish.email.value;
  finish.reset();
  finish.email.value = email;
  show(finish.querySelector("[role=status]"), true, finish.dataset.done);
});

back.addEventListener("click", () => {
  const email = finish.email.value;
  localStorage.removeItem(STARTED);
  showStep(start, finish);
  start.email.value = email;
});

// The link in the mail: ...#code=ABC123. Only fills the field; the user still sends the form
const linked = new URLSearchParams(location.hash.slice(1)).get("code");
if (linked) {
  // Taken out of the address, so the code is not left in the history or copied with the link
  history.replaceState(null, "", location.href.split("#")[0]);
  const email = startedEmail();
  // Another browser than the one that started has neither the email nor the step's cookie: it starts again
  if (email) {
    showFinish(email);
    finish.code.value = linked;
  }
}

// The API sends the browser here with ?oidc=failed when a sign-in with Google or Microsoft was refused, and adds
// reason=not_connected when the provider account is not connected to an account here
const oidcFailed = document.getElementById("oidc-failed");
const answer = new URLSearchParams(location.search);
if (oidcFailed && answer.get("oidc") === "failed") {
  if (answer.get("reason") === "not_connected") {
    const name = new Map([["google", "Google"], ["microsoft", "Microsoft"]]).get(answer.get("provider"));
    const account = Object.assign(document.createElement("a"), { href: "account.html", textContent: "Account" });
    oidcFailed.replaceChildren(`This ${name ?? "provider"} account is not connected to an account here yet. `
      + "Log in with your password or another way, then connect it on the ", account, " page.");
  }
  oidcFailed.hidden = false;
}

// A rough strength of a new password: long ones count most, mixed kinds of characters help a shorter one.
// Only a hint for the user; the server accepts any password of the allowed length.
function strength(password) {
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z\d]/].filter(kind => kind.test(password)).length;
  if (password.length >= 16 || (password.length >= 12 && kinds >= 3)) return "Strong";
  if (password.length >= 12 || (password.length >= 8 && kinds >= 3)) return "Medium";
  return "Weak";
}

for (const input of document.querySelectorAll('input[name="password"][autocomplete="new-password"]')) {
  // After the label, not in it: text in a label becomes part of the field's name for screen readers
  const hint = document.createElement("span");
  hint.id = `${input.form.id}-strength`;
  hint.setAttribute("aria-live", "polite");
  hint.hidden = true;
  input.closest("label").after(hint);
  input.setAttribute("aria-describedby", hint.id);
  input.addEventListener("input", () => {
    const level = strength(input.value);
    hint.hidden = !input.value;
    // Only on a change, so a screen reader does not repeat the same level after every key
    if (hint.textContent !== `Strength: ${level}`) hint.textContent = `Strength: ${level}`;
    hint.className = `strength strength-${level.toLowerCase()}`;
  });
  // A form reset empties the field without an input event
  input.form.addEventListener("reset", () => { hint.hidden = true; });
}
