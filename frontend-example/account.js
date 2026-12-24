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

call("/me").then(answer => {
  state.removeAttribute("aria-busy");
  if (answer.status === 200) {
    document.getElementById("email").textContent = answer.body.email;
    document.getElementById("id").textContent = answer.body.id;
    document.getElementById("account").hidden = false;
    actions.hidden = false;
    show(state, true, "Signed in.");
  } else if (answer.status === 401) {
    show(state, false, "Not signed in. Use the Log in page.");
  } else {
    show(state, false, problem(answer, `Something went wrong (${answer.status}).`));
  }
});
