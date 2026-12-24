# Rules for generating API.md

Rules for writing or updating [API.md](API.md), for AI and people.

## Scope

- List only endpoints that exist in the code. No planned ones.
- Update `API.md` with every change to an endpoint, a field, a limit or a status code.
- Keep the "AI generated" note at the top.

## Constraints

Every request field, path variable and query parameter is listed with its exact constraints, in a table under the
request example:

| Field | Type | Required | Constraints |
|---|---|---|---|
| `email` | string | Yes | Valid email address, at most 255 characters |
| `code` | string | Yes | Exactly 6 digits, `000000`–`999999` |

The table above shows the format; the values always come from the code.

| Kind of value | What to give |
|---|---|
| Text | Minimum and maximum length, allowed characters or format |
| Number | Minimum and maximum, whether the limits are included, unit |
| Digits in text | Number of digits, range, whether leading zeros are kept |
| Fixed set of values | Every allowed value |
| List | Minimum and maximum number of items, and the constraints of one item |
| Date or time | Format and time zone |
| Optional field | Default value, and whether `null` is accepted |

Also give:

- how the server changes a value before using it (e.g. the email is trimmed and lowercased);
- rules between fields (e.g. two fields must be equal);
- limits that are not fields: how long a code or token is valid, how many times it can be used, rate limits.

Response fields get the same table, without the "Required" column; say when a field can be missing or `null`.

## Where constraints come from

- Read them from the code: validation annotations, policy classes, checks in services, database columns. Never guess.
- If several places limit the same value, give the limits that apply together, and tell the project owner that they
  differ.
- If a value has no limit in the code, write "No limit" and tell the project owner.
- Describe what the code checks, not what it was meant to check.

## Status codes

List every status the endpoint can return and what causes it. If different causes give the same answer on purpose
(so it doesn't reveal whether an account exists), say that the answer is the same.
