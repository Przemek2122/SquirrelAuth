// The token comes after # in the emailed link, so it never reaches a server. It is read once and removed from the
// address, so it doesn't stay in the browser history. Nothing is sent until the person submits the form: mail
// scanners that open the link change nothing.
const token = new URLSearchParams(location.hash.slice(1)).get("token");
history.replaceState(null, "", location.pathname);
const form = document.getElementById("form");
const result = document.getElementById("result");
if (token) form.hidden = false;
else show(result, false, "This page needs the link from the sign-up email.");

form.addEventListener("submit", event => {
  event.preventDefault();
  once(form, async () => {
    const answer = await call("/set-password", { method: "POST", body: JSON.stringify({ token, password: form.password.value }) });
    if (answer.status === 201) {
      form.hidden = true;
      show(result, true, "Your account is ready. You can log in now. ");
      result.append(link("me.html", "Log in"));
    } else if (answer.status === 409) {
      form.hidden = true;
      show(result, false, "This email already has an account. Log in with its password. ");
      result.append(link("me.html", "Log in"));
    } else if (answer.status === 400 && isAllowedPassword(form.password.value)) {
      // The password passes the backend's rule, so the 400 is about the link: retrying can't help
      form.hidden = true;
      show(result, false, "This link is invalid, already used or expired. ");
      result.append(link("index.html", "Sign up again"));
    } else if (answer.status === 429) show(result, false, "Too many attempts from here. Try again later.");
    else show(result, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
});

// Same rule as the backend's password policy: 8 to 256 characters, not only whitespace
function isAllowedPassword(password) {
  return password.trim() !== "" && password.length >= 8 && password.length <= 256;
}

function link(href, text) {
  const element = document.createElement("a");
  element.href = href;
  element.textContent = text;
  return element;
}
