from __future__ import annotations

import unittest

from encid.encid import EngineOptions, build_result
from encid.tui import _help_lines, _result_lines


class TuiRenderTests(unittest.TestCase):
    def test_result_render_contains_summary_trace_and_final(self) -> None:
        result = build_result(b"cGljb0NURnt0ZXN0X2ZsYWd9", EngineOptions())
        rendered = "\n".join(_result_lines(result, 88))

        self.assertIn("ENCID // TACTICAL DECODE CONSOLE", rendered)
        self.assertIn("RESULT", rendered)
        self.assertIn("CHAIN", rendered)
        self.assertIn("BASE64/BASE64URL", rendered)
        self.assertIn("picoCTF{test_flag}", rendered)

    def test_help_render_contains_commands(self) -> None:
        rendered = "\n".join(_help_lines(80))

        self.assertIn("/help", rendered)
        self.assertIn("/bye", rendered)
        self.assertIn("/risky", rendered)


if __name__ == "__main__":
    unittest.main()
