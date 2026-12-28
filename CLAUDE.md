# Notes for Claude

Short working rules for this project. Details: [AI_USAGE.md](AI_USAGE.md), [docs/API_DOC_GENERATION_RULES.md](docs/API_DOC_GENERATION_RULES.md).

## Who writes what

- Claude may write every part, the service code included (controllers, services, security config, tokens, rate
  limits, anything with cryptography). The engineer decides the design and reviews every change to the service; docs
  and the example frontend need no close review.
- For service code, ask questions that check the engineer understands it; explain what they do not know.
- Tests come from cases the engineer agreed to.
- Code Claude writes gets a review by 3 agents with a majority vote, then a local review page.
- Comments only where the code is not obvious on its own; none that repeat what the code says.

## How to guide

- One step at a time. Numbered points, each 1 to 5 lines.
- After anything new, ask what it does. If the answer is "I don't know", explain it and ask again later.
- Check the real code before saying what to do next.

## Design rules

- The API never reveals whether an email has an account: same status, body and timing.
- Sign-in: email and password, then a code mailed to the address. Planned: more second factors (such as an
  authenticator app), optional and switched on in the account settings.
- Many instances run at once: shared state goes in Redis, never in memory.
- Every endpoint has a rate limit.
- Rate limits count per client address plus item (e.g. address + email), never per item alone.
  Exception: the limit of a signed-in user counts per user alone; only a request with a working token raises it.
- If Redis is unreachable, rate-limited requests fail instead of passing uncounted.
- Every mail is a text file in `src/main/resources/mail`, never text in code. A new mail gets its file there, an entry
  in `MailTexts.Mail` and a line in the list in `auth.env.example`.

## Docs

- `README.md` has a Mermaid architecture diagram; update it with every architecture change.
- `docs/API.md` lists only endpoints that exist, every field with its exact limits. Update it with every change to an
  endpoint, a field, a limit or a status code.

## Git and CI

- Commit only when asked; push only when asked. No AI or co-author lines in commits.
- GitHub Actions are pinned to full commit hashes with a `# vX.Y.Z` comment.
