"""handle() answers every request line; it never raises."""
import unittest

import root_helper


class HandleNeverRaisesTest(unittest.TestCase):
    def test_op_that_is_not_a_name(self):
        for line in ('{"op": []}', '{"op": {}}', '{"op": [], "args": {}}', '{"op": 1}', '{"op": null}', '[]', '"op"'):
            for mode in ({}, {"actions": True}, {"decoy": True}):
                self.assertFalse(root_helper.handle(line, **mode)["ok"], (line, mode))

    def test_deeply_nested_json(self):
        depth = root_helper.MAX_REQUEST // 2 - 1
        for line in ("[" * depth, "[" * depth + "]" * depth):
            self.assertLessEqual(len(line), root_helper.MAX_REQUEST)
            self.assertFalse(root_helper.handle(line)["ok"])
