// The menu shows Register and Log in to a visitor, Account to a signed-in user, all three when the API could not say
// (an error, a rate limit). The token cookie is HttpOnly, so only GET /me can tell. A page that asks it anyway marks
// this script with data-me and calls showNav with its own answer, so the request is not sent twice. AI generated.
"use strict";

function showNav(answer) {
  const signedIn = answer.status === 200;
  const known = signedIn || answer.status === 401;
  for (const link of document.querySelectorAll("nav [data-signed-in]")) link.hidden = known && !signedIn;
  for (const link of document.querySelectorAll("nav [data-signed-out]")) link.hidden = known && signedIn;
  document.querySelector("nav .brand").href = signedIn ? "account.html" : "index.html";
}

if (!("me" in document.currentScript.dataset)) call("/me").then(showNav);
