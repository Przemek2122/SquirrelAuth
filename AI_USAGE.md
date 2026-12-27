# Use of AI in this project

This is a learning project. The engineer owns every part of it and may use AI for any of them. How closely the
result is checked depends on the part:

- **Core service** (the code under `src`, its settings, and the build, Docker and CI setup): nothing goes in before
  the engineer has reviewed it and can explain it. AI speeds the work up; it does not replace understanding it.
- **Docs and the example frontend**: may be entirely AI generated, without close supervision. They are not part of
  the service.

How the core service is checked:

- AI-written code is reviewed by three independent AI reviewers first, and only what a majority agrees on is applied.
- The engineer then reads every change line by line on a local review page, asks about anything unclear and approves
  it or sends it back.
- Behaviour is fixed by tests, and the full build runs before every commit.
- The engineer decides what is built, the design rules and the security choices (algorithms, parameters, limits).

## What is written by whom

| Part | Written by (with AI support) | Notes |
|---|---|---|
| Domain code (`src/main/java`): controllers, services, security config, tokens, rate limiting | Engineer, with AI | Designed and decided by the engineer; every change reviewed line by line |
| Anything using cryptography (password hashing, random tokens) | Engineer, with AI | Library calls only, no custom crypto; the engineer chooses algorithms and parameters |
| Tests (JUnit, MockMvc, Testcontainers) | Engineer, with AI | The engineer agrees to the cases; every assertion reviewed |
| Gradle setup, Docker Compose files, `.env.example`, GitHub Actions CI | AI | Reviewed and understood |
| Example frontend (`frontend-example/`) | AI | Not part of the service; not reviewed closely |
| Diagrams in `README.md` | AI | Marked where they appear |
| API documentation (`docs/API.md`) | AI | Generated from the code; not reviewed closely |
| Security scans and code review | AI | Findings checked by the engineer before a fix goes in |
