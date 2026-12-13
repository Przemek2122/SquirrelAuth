document.getElementById("form").addEventListener("submit", event => {
  event.preventDefault();
  once(event.target, async () => {
    const form = event.target;
    // btoa needs Latin-1, so the UTF-8 bytes of the credentials are encoded first
    const bytes = new TextEncoder().encode(`${form.email.value}:${form.password.value}`);
    const basic = btoa(String.fromCharCode(...bytes));
    const result = document.getElementById("result");
    const answer = await call("/me", { headers: { Authorization: `Basic ${basic}` } });
    if (answer.status === 200) show(result, true, `Logged in as ${answer.body.email}.`);
    else if (answer.status === 401) show(result, false, "Wrong email or password.");
    else if (answer.status === 429) show(result, false, "Too many failed logins from here. Try again later.");
    else show(result, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
});
