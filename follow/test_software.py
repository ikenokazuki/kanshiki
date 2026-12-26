import unittest
from pathlib import Path


class Software(unittest.TestCase):
    def test_every_line_has_the_right_form(self):
        lines = [line for line in (Path(__file__).parent / "software.txt").read_text().splitlines() if line and not line.startswith("#")]
        self.assertEqual(lines, sorted(lines, key=str.casefold), "not in alphabetical order")
        entries = [line.split(" | ") for line in lines]
        for entry in entries:
            self.assertEqual(len(entry), 3, entry)
            self.assertRegex(entry[2], r"^https://[\w.-]+\.\w+/\S*$")
        self.assertEqual(len(entries), len({address.casefold() for _, _, address in entries}), "the same address twice")


if __name__ == "__main__":
    unittest.main()
