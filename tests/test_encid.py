from __future__ import annotations

import unittest
import base64
import codecs
import urllib.parse

from encid.encid import EngineOptions, build_result


class EncidTests(unittest.TestCase):
    def analyze(self, value: str, *, risky: bool = False) -> dict:
        return build_result(value.encode(), EngineOptions(include_risky=risky))

    def test_base64_flag(self) -> None:
        result = self.analyze("cGljb0NURnt0ZXN0X2ZsYWd9")
        self.assertEqual(result["type"], "encoded")
        self.assertEqual(result["best_chain"]["final_text"], "picoCTF{test_flag}")

    def test_hash_shaped_hex_is_not_overdecoded(self) -> None:
        result = self.analyze("5d41402abc4b2a76b9719d911017c592")
        self.assertEqual(result["type"], "hash")
        self.assertEqual(result["best_chain"]["layers"], [])

    def test_hex_flag_decodes_despite_hash_overlap(self) -> None:
        result = self.analyze("7069636f4354467b6865785f746573747d")
        self.assertEqual(result["type"], "encoded")
        self.assertEqual(result["best_chain"]["final_text"], "picoCTF{hex_test}")

    def test_url_then_rot13(self) -> None:
        result = self.analyze("uggcf%3A%2F%2Frknzcyr.pbz")
        self.assertEqual(result["best_chain"]["final_text"], "https://example.com")
        self.assertEqual([layer["action"] for layer in result["best_chain"]["layers"]], ["url-percent", "rot13"])

    def test_base45_not_stolen_by_url_decode(self) -> None:
        result = self.analyze("%69 VD92EX0")
        self.assertEqual(result["best_chain"]["final_text"], "Hello!!")
        self.assertEqual(result["best_chain"]["layers"][0]["action"], "base45")

    def test_plain_text_stays_plain(self) -> None:
        result = self.analyze("hello")
        self.assertEqual(result["type"], "plain/unknown")
        self.assertEqual(result["best_chain"]["layers"], [])

    def test_cyberchef_style_pipeline_continues_to_final_text(self) -> None:
        plain = "falg{admin12121}"
        base64_text = base64.b64encode(plain.encode()).decode()
        rot13_text = codecs.decode(base64_text, "rot_13")
        hex_text = " ".join(f"{byte:02x}" for byte in rot13_text.encode())
        binary_text = " ".join(f"{ord(char):08b}" for char in hex_text)
        encoded = urllib.parse.quote(binary_text, safe="")

        result = self.analyze(encoded)

        self.assertEqual(result["best_chain"]["final_text"], plain)
        self.assertEqual(
            [layer["action"] for layer in result["best_chain"]["layers"]],
            ["url-percent", "binary-8bit", "hex/base16", "rot13", "base64/base64url"],
        )

    def test_base32_rot13_charcode_pipeline_continues_to_final_text(self) -> None:
        plain = "falg{admin12121}"
        hex_text = " ".join(f"{byte:02x}" for byte in plain.encode())
        charcode_hex = " ".join(f"{ord(char):x}" for char in hex_text)
        binary_text = " ".join(f"{ord(char):08b}" for char in charcode_hex)
        base32_text = base64.b32encode(binary_text.encode()).decode()
        encoded = codecs.decode(base32_text, "rot_13")

        result = self.analyze(encoded)

        self.assertEqual(result["best_chain"]["final_text"], plain)
        self.assertEqual(
            [layer["action"] for layer in result["best_chain"]["layers"]],
            ["rot13", "base32", "binary-8bit", "hex/base16", "hex/base16"],
        )

    def test_pasted_latin1_byte_text_then_bit_rotate(self) -> None:
        plain = "softwarica{simple_substitution_cipher_is_easy_to_break}"
        rotated = bytes(((byte << 1) & 0xFF) | (byte >> 7) for byte in plain.encode())
        encoded = rotated.decode("latin-1")

        result = self.analyze(encoded)

        self.assertEqual(result["best_chain"]["final_text"], plain)
        self.assertEqual(
            [layer["action"] for layer in result["best_chain"]["layers"]],
            ["latin1-codepoint-bytes", "bit-rotate-right/1"],
        )


if __name__ == "__main__":
    unittest.main()
