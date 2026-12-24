// The Register and Log in pages: form "start" asks for the code, then form "finish" takes its place and uses the code.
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

function showStep(shown, hidden) {
  hidden.reset();
  show(hidden.querySelector("[role=status]"), true, "");
  hidden.hidden = true;
  shown.hidden = false;
  shown.querySelector("input:not([type=hidden])").focus();
}

// The same next step for every email: the API doesn't say whether the email has an account
send(start, fields => {
  showStep(finish, start);
  finish.email.value = fields.email;
  document.getElementById("sent-to").textContent = fields.email;
});

send(finish, () => {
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
  showStep(start, finish);
  start.email.value = email;
});
