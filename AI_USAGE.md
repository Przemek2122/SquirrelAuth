# Use of AI in this project

This is a learning project. The engineer writes the service code; AI is used only where it does not replace learning.
Every AI-produced part is listed below.

## What is written by whom

| Part | Written by | Notes |
|---|---|---|
| Domain code (`src/main/java`): controllers, services, security config, tokens, rate limiting, OAuth | Engineer | Handwritten |
| Anything using cryptography (password hashing, random tokens, signatures) | Engineer | Library calls only, no custom crypto |
| First tests of each kind (JUnit, MockMvc, Testcontainers) | Engineer | Handwritten |
| Further test code | AI, from the engineer's list of cases | Every assertion reviewed |
| Gradle setup, Docker Compose files, `.env.example`, GitHub Actions CI | AI | Reviewed and understood |
| Example frontend (`frontend-example/`) | AI | Not part of the service |
| Diagrams in `README.md` | AI | Marked where they appear |
| API documentation (`docs/API.md`) | AI draft | Checked against the real endpoints |
| Security scans and code review | AI | Fixes written by the engineer |

## History

The initial version of the project, including its setup, was made by AI:

| Commit | Content |
|---|---|
| `55be9fd` | Empty Spring Boot project |
| `8fc2cca` | Initial service version |
| `12978f1` | Sign-up by email link, JSON API, Argon2id, Redis rate limits |
| `91216cb` | CI: tests on every push, image publishing |
| `8a09c4e` | Server setup with PostgreSQL and Redis |

The setup from these commits (Gradle, Docker Compose, CI, Testcontainers, Flyway) stays on `main`. The domain code
was removed and is being rewritten by hand; the AI-generated version is kept on the
[`ai-reference`](https://github.com/Przemek2122/SquirrelAuth/tree/ai-reference) branch, for comparison only.

## Rules

**AI may generate:**

- The example frontend, under three conditions:
  - no tokens in `localStorage`, `sessionStorage` or anywhere JavaScript can read;
  - every validation is repeated in the backend;
  - the CSRF token is sent once sessions use cookies.
- Build, Docker, CI and static analysis configuration, as long as the engineer can explain every step.
- Diagrams, marked "AI generated" and updated whenever the architecture changes.
- Documentation drafts, checked against the code before each commit.
- Small helpers with no security logic (IP parsing, formatting), as long as the engineer understands every line.
- Security scans and code reviews. AI finds the issues; the engineer writes the fixes.

**Handwritten only:**

- Controllers, services and `SecurityConfig`.
- Sessions, tokens, OAuth and the rate limiter.
- Anything touching cryptography. Only library calls are used (`Argon2PasswordEncoder`, `SecureRandom`, Ed25519),
  but the engineer chooses the algorithms and parameters.

**Tests:**

1. The engineer decides the list of test cases: in an auth service the tests are the specification.
2. The first 3–5 tests of each kind are written by hand.
3. After that, AI may write test code from that list. Every assertion is reviewed, because generated tests can lock in
   existing bugs.

## Marking

- Files that are entirely AI-generated are listed in the table above.
- Diagrams and drafts carry an "AI generated" note where they appear.
