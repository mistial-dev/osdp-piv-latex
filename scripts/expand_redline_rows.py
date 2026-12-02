"""Expose table cells to latexdiff so changed wire fields are not hidden."""

import re
import sys
from pathlib import Path


def braced(text, pos):
    while text[pos].isspace():
        pos += 1
    if text[pos] != "{":
        raise ValueError("Expected braced argument")
    start, depth = pos + 1, 1
    pos += 1
    while depth:
        if text[pos] == "\\":
            pos += 2
            continue
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
        pos += 1
    return start, pos


def clean_column_specs(text):
    """Keep diff markup in table cells, where LaTeX permits it."""
    # latexdiff splits a renamed table's opening command before its column spec.
    # Rejoin the arguments and keep the old and new titles visible.
    renamed_table = re.compile(
        r"\\DIFdelbegin %DIFDELCMD < \\begin\{SimpleTable\}\{([^{}]+)\}\{(\d+)\}\n"
        r"%DIFDELCMD <[^\n]*\n"
        r"\\DIFdelend \\DIFaddbegin \\begin\{SimpleTable\}\{([^{}]+)\}\{\2\}"
        r"\s*\\DIFaddend\s*"
    )

    def merge_titles(match):
        old_title, count, new_title = match.groups()
        title = rf"\protect\DIFdel{{{old_title}}} \protect\DIFadd{{{new_title}}}"
        return rf"\begin{{SimpleTable}}{{{title}}}{{{count}}}" + "\n  "

    text = renamed_table.sub(merge_titles, text)
    edits = []
    for match in re.finditer(r"\\begin\{SimpleTable\}", text):
        pos = match.end()
        for _ in range(3):
            start, pos = braced(text, pos)
        spec = text[start:pos - 1]
        while (marker := re.search(r"\\DIF(add|del)\{", spec)):
            body, end = braced(spec, marker.end() - 1)
            replacement = spec[body:end - 1] if marker[1] == "add" else ""
            spec = spec[:marker.start()] + replacement + spec[end:]
        spec = re.sub(r"\\DIF(?:add|del)(?:begin|end)\s*", "", spec)
        edits.append((start, pos - 1, spec))
    for start, end, spec in reversed(edits):
        text = text[:start] + spec + text[end:]
    return text


def restore_deleted_value_rows(text):
    """Keep both cells of a deleted value-description row in their columns."""
    return re.sub(
        r"(\\DIFdelbegin \\DIFdel\{[^{}\n]+\})%DIFDELCMD < & %%%\n"
        r"(\\DIFdel\{[^{}\n]+\})%DIFDELCMD < (\\\\\\hline)\n"
        r"%DIFDELCMD < %%%\n\\DIFdelend",
        r"\1\\DIFdelend & \\DIFdelbegin \2\\DIFdelend \3",
        text,
    )


def expand(text):
    pattern = re.compile(r"\\(PacketRow|ValueDescriptionRow)\b")
    output = []
    cursor = 0
    for match in pattern.finditer(text):
        if match.start() < cursor:
            continue
        output.append(text[cursor:match.start()])
        pos = match.end()
        cells = []
        for _ in range(4 if match[1] == "PacketRow" else 2):
            while text[pos].isspace():
                pos += 1
            if text[pos] != "{":
                raise ValueError("Expected braced table cell")
            start = pos + 1
            depth = 1
            pos += 1
            while depth:
                if text[pos] == "\\":
                    pos += 2
                    continue
                if text[pos] == "{":
                    depth += 1
                elif text[pos] == "}":
                    depth -= 1
                pos += 1
            cells.append(text[start:pos - 1])
        output.append(" & ".join(cells) + r" \\\hline")
        cursor = pos
    output.append(text[cursor:])
    return "".join(output)


if __name__ == "__main__":
    clean = sys.argv[1:2] == ["--clean-column-specs"]
    for name in sys.argv[2:] if clean else sys.argv[1:]:
        path = Path(name)
        text = path.read_text()
        path.write_text(restore_deleted_value_rows(clean_column_specs(text)) if clean else expand(text))
