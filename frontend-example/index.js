document.getElementById("mailpit").href = MAILPIT;

document.getElementById("form").addEventListener("submit", event => {
  event.preventDefault();
  once(event.target, async () => {
    const result = document.getElementById("result");
    const answer = await call("/email/start", { method: "POST", body: JSON.stringify({ email: event.target.email.value }) });
    if (answer.status === 202) show(result, true, "An email is on its way. Open the link in it to log in. Check Mailpit.");
    else show(result, false, problem(answer, `Something went wrong (${answer.status}).`));
  });
});
