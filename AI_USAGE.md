# Use of AI in this project

This is a learning project. The engineer owns every part of it and may use AI for any of them.

### How closely each part is checked

- **Core service:** the code may be AI generated, but it is strictly supervised by the engineer maintaining it.
- **Docs and the example frontend**: may be entirely AI generated, without close supervision. They are not part of
  the service.

### How the core service is checked

- AI-written code is reviewed by three independent AI reviewers first, and only what a majority agrees on is applied.
- The engineer then reads every change line by line on a local review page, asks about anything unclear and approves
  it or sends it back.
- Behaviour is fixed by tests, and the full build runs before every commit.
- The engineer decides what is built, the design rules and the security choices (algorithms, parameters, limits).
