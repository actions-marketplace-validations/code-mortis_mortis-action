"""Check action.yml against runner rules that the mocked suite cannot reach."""

import re
import unittest
from pathlib import Path

import yaml

STATUS_FUNCTION = re.compile(r"\b(?:always|cancelled|failure|success)\(\)")


class ActionManifestTests(unittest.TestCase):
    def test_status_functions_only_in_step_conditions(self):
        # The runner rejects the whole action when a status function is outside `if`.
        manifest = yaml.safe_load((Path(__file__).parents[1] / "action.yml").read_text())
        misplaced = []

        def walk(node, path):
            if isinstance(node, dict):
                for key, value in node.items():
                    walk(value, (*path, str(key)))
            elif isinstance(node, list):
                for index, value in enumerate(node):
                    walk(value, (*path, str(index)))
            elif isinstance(node, str) and STATUS_FUNCTION.search(node) and path[-1] != "if":
                misplaced.append(".".join(path))

        walk(manifest, ())
        self.assertEqual(misplaced, [])


if __name__ == "__main__":
    unittest.main()
