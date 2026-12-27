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
