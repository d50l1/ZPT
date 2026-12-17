from __future__ import annotations

from dataclasses import dataclass

class CommandLineError(ValueError):
    """Raised when an interactive command line cannot be parsed."""

@dataclass(frozen=True)
class CommandLine:
    raw: str
    command: str
    args: tuple[str, ...]
    raw_args: str

def parse_command_line(line: str) -> CommandLine:
    """
    Parse a shell command while preserving Windows backslashes.

    Unlike ``shlex.split(posix=True)``, a path such as ``C:\\Temp\\a.txt``
    is not treated as an escaped sequence. Quotes group whitespace and are
    removed from the resulting argument. A backslash only escapes a matching
    quote while inside a quoted string; otherwise it remains literal.
    """
    raw = str(line or "")
    tokens: list[str] = []
    token: list[str] = []
    quote: str | None = None
    token_started = False
    index = 0

    while index < len(raw):
        character = raw[index]

        if quote is not None:
            if character == quote:
                quote = None
                token_started = True
                index += 1
                continue

            if (
                character == "\\"
                and index + 1 < len(raw)
                and raw[index + 1] == quote
            ):
                token.append(quote)
                token_started = True
                index += 2
                continue

            token.append(character)
            token_started = True
            index += 1
            continue

        if character in ("'", '"'):
            quote = character
            token_started = True
            index += 1
            continue

        if character.isspace():
            if token_started:
                tokens.append("".join(token))
                token = []
                token_started = False
            index += 1
            continue

        token.append(character)
        token_started = True
        index += 1

    if quote is not None:
        raise CommandLineError(f"Unclosed {quote} quote")

    if token_started:
        tokens.append("".join(token))

    if not tokens:
        return CommandLine(raw=raw, command="", args=(), raw_args="")

    command = tokens[0].lower()
    stripped = raw.lstrip()
    command_end = len(tokens[0])
    # Find raw arguments without reinterpreting their slashes/quotes.
    raw_args = stripped[command_end:].lstrip() if len(stripped) >= command_end else ""

    return CommandLine(
        raw=raw,
        command=command,
        args=tuple(tokens[1:]),
        raw_args=raw_args,
    )
