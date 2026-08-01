# pwscore-cli

Small stdin-only scorer for shell profiles and setup scripts. It looks at length, character classes, and repetition without writing the password anywhere.

## Behavior

- Reads one line from standard input and trims only the trailing CR/LF.
- Scores length up to 48 points, character variety up to 48 points, and uniqueness up to 4 points.
- Reports classes as lower, upper, digit, and symbol.
- Keeps spaces and other symbols as part of the password.
- Exits 1 when `--min-score` is set and the result falls below it.
- Emits text by default; `--json` returns the same report as one object.

## Usage

```sh
printf 'correct horse battery staple\n' | python -m pwscore --stdin
```

```text
score: 74/100 (good)
- fewer than three character classes
```

JSON form:

```sh
printf 'Abcdef1!\n' | python -m pwscore --stdin --json
```

## Edge cases

- Empty stdin scores 0 and is labelled weak.
- A single trailing newline or CRLF pair is removed once.
- Common words such as `password` and `qwerty` are flagged but not stored.
- Repeated characters reduce the uniqueness component.

## Caveats

- This is a local heuristic, not a breach check or a password manager.
- The score does not replace policy checks for length or account lockout.

## Tests

```sh
python -m unittest discover -s tests -v
```
