from __future__ import annotations

import curses
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from textwrap import wrap

from encid import __version__
from encid.encid import EngineOptions, build_result

SPINNERS = ("|", "/", "-", "\\")


@dataclass
class TuiOptions:
    engine: EngineOptions
    show_all: bool = False
    explain: bool = False
    json_output: bool = False


def _clip(text: object, width: int) -> str:
    value = str(text).replace("\r", "\\r").replace("\n", "\\n")
    if width <= 0:
        return ""
    if len(value) <= width:
        return value
    if width <= 1:
        return "…"
    return value[: width - 1] + "…"


def _box(title: str, body: list[str], width: int) -> list[str]:
    width = max(42, width)
    label = f"─[ {title} ]"
    top = "┌" + label + "─" * max(0, width - len(label) - 2) + "┐"
    bottom = "└" + "─" * (width - 2) + "┘"
    rows = [top]
    inner = width - 4
    for line in body or [""]:
        rows.append("│ " + _clip(line, inner).ljust(inner) + " │")
    rows.append(bottom)
    return rows


def _bar(value: float, width: int, fill: str = "█", empty: str = "░") -> str:
    value = max(0.0, min(1.0, value))
    width = max(1, width)
    filled = round(value * width)
    return fill * filled + empty * (width - filled)


def _layer_pattern(index: int, total: int, width: int) -> str:
    if total <= 0:
        return _bar(1.0, width, ">", ".")
    return _bar(index / total, width, ">", ".")


def _pct(value: float) -> str:
    return f"{value * 100:.0f}%"


def _result_lines(result: dict, width: int = 88, *, show_all: bool = False, explain: bool = False) -> list[str]:
    width = max(56, width)
    chain = result["best_chain"]
    layers = chain["layers"]
    content_width = width - 4

    lines: list[str] = []
    lines.extend(_box("ENCID // TACTICAL DECODE CONSOLE", [
        "MULTILAYER DECODER · HASH / ENCRYPTION IDENTIFIER · TRACE ENGINE",
    ], width))
    lines.append("")

    lines.extend(_box("RESULT", [
        f"TYPE         {str(result['type']).upper()}",
        f"CONFIDENCE   {str(chain['confidence_label']).upper()}  {chain['confidence']:.3f}",
        f"ENTROPY      {result['input_entropy']}",
        f"PRINTABLE    {_pct(result['input_printable_ratio'])}",
        f"LAYERS       {len(layers)}",
    ], width))
    lines.append("")

    if result.get("detections"):
        rows = []
        for detection in result["detections"][:8]:
            rows.append(
                f"{detection['type'].upper():<12} {detection['name']:<42} "
                f"{detection['confidence_label'].upper():<6} {detection['confidence']:.3f}"
            )
            if explain:
                rows.extend("  " + part for part in wrap(detection["reason"], content_width - 2)[:2])
        lines.extend(_box("IDENTIFIERS", rows, width))
        lines.append("")

    if layers:
        rows = []
        for layer in layers:
            rows.append(
                f"{layer['index']:02d}  {layer['action'].upper():<16} "
                f"{layer['confidence_label'].upper():<6} {layer['risk'].upper():<8} "
                f"{_clip(layer['output_preview'], max(10, content_width - 40))}"
            )
            if explain and layer.get("reason"):
                rows.extend("    " + part for part in wrap(layer["reason"], content_width - 4)[:2])
        lines.extend(_box("CHAIN", rows, width))
        lines.append("")

        graph_width = max(18, min(48, content_width - 8))
        graph = [
            f"L{layer['index']:<2} {_layer_pattern(layer['index'], len(layers), graph_width)}"
            for layer in layers
        ]
        lines.extend(_box("DECODE FIELD", graph, width))
        lines.append("")

    metrics = [
        f"entropy      [{_bar(min(float(result['input_entropy']) / 8.0, 1.0), 16, '#', '-')}]",
        f"plaintext    [{_bar(float(result['input_printable_ratio']), 16, '#', '-')}]",
        f"risk         [{_bar(_risk_score(layers), 16, '#', '-')}]",
        f"certainty    [{_bar(float(chain['confidence']), 16, '#', '-')}]",
    ]
    lines.extend(_box("SIGNAL", metrics, width))
    lines.append("")

    if result.get("warnings"):
        warning_rows: list[str] = []
        for warning in result["warnings"]:
            warning_rows.extend(wrap(warning, content_width))
        lines.extend(_box("WARNINGS", warning_rows, width))
        lines.append("")

    final_rows: list[str] = []
    for part in wrap(chain["final_text"], content_width) or [""]:
        final_rows.append(part)
    lines.extend(_box("FINAL", final_rows, width))

    if result.get("jwt"):
        lines.append("")
        jwt = json.dumps(result["jwt"], indent=2, ensure_ascii=False)
        lines.extend(_box("JWT", jwt.splitlines()[:18], width))

    if show_all and result.get("other_candidates"):
        lines.append("")
        rows = []
        for index, candidate in enumerate(result["other_candidates"][:6], 1):
            actions = " -> ".join(layer["action"] for layer in candidate["layers"])
            rows.append(f"{index:02d} {candidate['confidence_label'].upper():<6} {candidate['score']:<8} {actions}")
            rows.append(f"   {_clip(candidate['final_text'], content_width - 3)}")
        lines.extend(_box("ALTERNATES", rows, width))

    return lines


def _risk_score(layers: list[dict]) -> float:
    if not layers:
        return 0.0
    weights = {"safe": 0.15, "cautious": 0.45, "risky": 0.85}
    return sum(weights.get(layer["risk"], 0.45) for layer in layers) / len(layers)


def _help_lines(width: int) -> list[str]:
    return _box("HELP", [
        "Paste a value and press Enter to analyze it.",
        "/help      show commands",
        "/bye       exit",
        "/clear     clear the console",
        "/risky     enable broad/brute-force decoders",
        "/safe      disable risky decoders",
        "/all       toggle alternate candidate chains",
        "/explain   toggle reasons and evidence",
        "/json      toggle JSON result rendering",
        "/depth N   set max recursive decode depth",
    ], width)


def run_tui(options: TuiOptions, initial_value: str | None = None) -> int:
    try:
        return curses.wrapper(_run_curses, options, initial_value)
    except curses.error:
        print("encid: terminal is too small for TUI; resize or use --no-tui", file=sys.stderr)
        return 2


def _run_curses(stdscr: curses.window, options: TuiOptions, initial_value: str | None) -> int:
    curses.curs_set(1)
    curses.use_default_colors()
    if curses.has_colors():
        curses.start_color()
        curses.init_pair(1, curses.COLOR_CYAN, -1)
        curses.init_pair(2, curses.COLOR_GREEN, -1)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.init_pair(4, curses.COLOR_RED, -1)

    state = {
        "lines": _welcome_lines(max(72, stdscr.getmaxyx()[1] - 2)),
        "scroll": 0,
        "pending": initial_value,
    }

    while True:
        if state["pending"] is not None:
            value = state["pending"]
            state["pending"] = None
            if value.strip():
                state["lines"].extend(_process_value(stdscr, options, value, state["lines"]))
                state["scroll"] = 0
            continue

        command = _read_command(stdscr, options, state)
        if command is None:
            return 0
        command = command.strip()
        if not command:
            continue
        if command in {"/bye", "/quit", "/exit", ":q", ":quit"}:
            return 0
        if command == "/help":
            state["lines"].extend(["", *_help_lines(max(72, stdscr.getmaxyx()[1] - 2))])
            state["scroll"] = 0
            continue
        if command == "/clear":
            state["lines"] = _welcome_lines(max(72, stdscr.getmaxyx()[1] - 2))
            state["scroll"] = 0
            continue
        if command == "/risky":
            options.engine = EngineOptions(options.engine.max_depth, options.engine.beam_size, True, options.engine.min_confidence)
            state["lines"].append("log: risky decoders enabled")
            continue
        if command == "/safe":
            options.engine = EngineOptions(options.engine.max_depth, options.engine.beam_size, False, options.engine.min_confidence)
            state["lines"].append("log: risky decoders disabled")
            continue
        if command == "/all":
            options.show_all = not options.show_all
            state["lines"].append(f"log: alternate chains {'enabled' if options.show_all else 'disabled'}")
            continue
        if command == "/explain":
            options.explain = not options.explain
            state["lines"].append(f"log: explanations {'enabled' if options.explain else 'disabled'}")
            continue
        if command == "/json":
            options.json_output = not options.json_output
            state["lines"].append(f"log: json rendering {'enabled' if options.json_output else 'disabled'}")
            continue
        if command.startswith("/depth "):
            try:
                depth = max(0, int(command.split(None, 1)[1]))
            except ValueError:
                state["lines"].append("error: /depth expects an integer")
                continue
            options.engine = EngineOptions(depth, options.engine.beam_size, options.engine.include_risky, options.engine.min_confidence)
            state["lines"].append(f"log: max depth set to {depth}")
            continue

        state["pending"] = command


def _welcome_lines(width: int) -> list[str]:
    return [
        *_box("⬢ ENCID // TACTICAL DECODE CONSOLE", [
            f"version {__version__}",
            "paste encoded data, hash material, ciphertext, or /help",
        ], width),
        "",
        "log: console ready",
    ]


def _process_value(stdscr: curses.window, options: TuiOptions, value: str, existing_lines: list[str]) -> list[str]:
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(build_result, value.encode(), options.engine)
        frame = 0
        while not future.done():
            _render(stdscr, existing_lines, "", processing=f"processing {SPINNERS[frame % len(SPINNERS)]}")
            frame += 1
            time.sleep(0.08)
        result = future.result()

    width = max(72, stdscr.getmaxyx()[1] - 2)
    if options.json_output:
        rendered = json.dumps(result, indent=2, ensure_ascii=False).splitlines()
    else:
        rendered = _result_lines(result, width, show_all=options.show_all, explain=options.explain)
    return ["", f"input: {_clip(value, width - 8)}", *rendered]


def _read_command(stdscr: curses.window, options: TuiOptions, state: dict) -> str | None:
    text = ""
    while True:
        _render(stdscr, state["lines"], text, scroll=state["scroll"])
        key = stdscr.get_wch()
        if isinstance(key, str):
            if key in {"\n", "\r"}:
                return text
            if key == "\x03":
                return None
            if key in {"\x7f", "\b"}:
                text = text[:-1]
                continue
            if key == "\x15":
                text = ""
                continue
            if key.isprintable():
                text += key
                continue
        elif key == curses.KEY_BACKSPACE:
            text = text[:-1]
        elif key == curses.KEY_RESIZE:
            continue
        elif key == curses.KEY_PPAGE:
            state["scroll"] = min(state["scroll"] + 8, max(0, len(state["lines"]) - 1))
        elif key == curses.KEY_NPAGE:
            state["scroll"] = max(0, state["scroll"] - 8)


def _render(stdscr: curses.window, lines: list[str], input_text: str, processing: str | None = None, scroll: int = 0) -> None:
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    input_height = 3 if processing is None else 0
    visible_height = max(1, height - input_height)
    start = max(0, len(lines) - visible_height - max(0, scroll))
    visible = lines[start:]

    for row, line in enumerate(visible[:visible_height]):
        attr = curses.A_NORMAL
        if "ENCID" in line or "RESULT" in line or "FINAL" in line:
            attr = curses.color_pair(1) if curses.has_colors() else curses.A_BOLD
        elif "HIGH" in line or "SAFE" in line:
            attr = curses.color_pair(2) if curses.has_colors() else curses.A_NORMAL
        elif "WARN" in line or "CAUTIOUS" in line:
            attr = curses.color_pair(3) if curses.has_colors() else curses.A_NORMAL
        try:
            stdscr.addnstr(row, 0, line, width - 1, attr)
        except curses.error:
            pass

    if processing is not None:
        message = f"┌─[ {processing.upper()} ]" + "─" * max(0, width - len(processing) - 8) + "┐"
        try:
            stdscr.addnstr(height - 1, 0, message, width - 1, curses.color_pair(3) if curses.has_colors() else curses.A_BOLD)
        except curses.error:
            pass
        stdscr.refresh()
        return

    prompt = "❯ "
    top = "┌" + "─" * (width - 2) + "┐"
    bottom = "└" + "─" * (width - 2) + "┘"
    field = "│ " + _clip(prompt + input_text, width - 4).ljust(width - 4) + " │"
    base = height - 3
    try:
        stdscr.addnstr(base, 0, top, width - 1)
        stdscr.addnstr(base + 1, 0, field, width - 1)
        stdscr.addnstr(base + 2, 0, bottom, width - 1)
        cursor_x = min(width - 3, 2 + len(prompt) + len(input_text))
        stdscr.move(base + 1, cursor_x)
    except curses.error:
        pass
    stdscr.refresh()
