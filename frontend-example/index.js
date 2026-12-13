document.getElementById("form").addEventListener("submit", event => {
  event.preventDefault();
  once(event.target, async () => {
    const result = document.getElementById("result");
    const answer = await call("/register", { method: "POST", body: JSON.stringify({ email: event.target.email.value }) });
    if (answer.status === 202) show(result, true, "If the address can be used, an email is on its way. Check Mailpit.");
    else if (answer.status === 429) show(result, false, "Too many sign-ups from here. Try again later.");
    else show(result, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
});
