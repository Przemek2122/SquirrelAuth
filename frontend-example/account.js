// The Account page: shows who is signed in. The token is in a cookie the page cannot read, so it asks the API.
const state = document.getElementById("state");

call("/me").then(answer => {
  state.removeAttribute("aria-busy");
  if (answer.status === 200) {
    document.getElementById("email").textContent = answer.body.email;
    document.getElementById("id").textContent = answer.body.id;
    document.getElementById("account").hidden = false;
    show(state, true, "Signed in.");
  } else if (answer.status === 401) {
    show(state, false, "Not signed in. Use the Log in page.");
  } else {
    show(state, false, problem(answer, `Something went wrong (${answer.status}).`));
  }
});
