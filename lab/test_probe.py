import os
import unittest
from unittest.mock import patch
import probe


class Evidence(unittest.TestCase):
    def setUp(self):
        self.base, self.head, self.tree, self.merge, self.other = [c * 40 for c in "abcde"]
        self.snapshot = dict(base=self.base, main=self.base, head=self.head, pin=self.head,
                             tested_tree=self.tree, enrolled=True, qualified=True, mode="hosted",
                             stop=False, pending=None, stopped=None)
        self.event = dict(parents=[self.base, self.head], tree=self.tree, sha=self.merge)

    def test_only_the_merge_object_is_returned(self):
        self.assertEqual(probe.candidate(self.snapshot, self.event), self.merge)

    def test_holds(self):
        for change in (dict(mode="off"), dict(mode="local"), dict(stop=True), dict(stopped="halt"),
                       dict(pending="publication"), dict(pending="squash"), dict(enrolled=False),
                       dict(qualified=False), dict(main=self.other), dict(head=self.other),
                       dict(pin=self.other), dict(tested_tree=self.other)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.candidate({**self.snapshot, **change}, self.event)

    def test_wrong_merge(self):
        for change in (dict(parents=[self.head, self.base]), dict(parents=[self.other, self.head]),
                       dict(parents=[self.base, self.other]), dict(sha=self.head), dict(sha=""),
                       dict(tree=self.other), dict(parents=[self.base])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                probe.candidate(self.snapshot, {**self.event, **change})

    @patch.dict(os.environ, GITHUB_REPOSITORY_ID="1515188427", GITHUB_REF="refs/heads/main",
                GITHUB_SHA="a"*40)
    def test_live_snapshot(self):
        state = dict(version=1, pending=None, stopped=None)
        tip = [self.base, self.head, self.tree]
        for stop, mode, pending, result in [(True, "hosted", None, "STOP or inactive mode"),
                                             (False, "off", None, "STOP or inactive mode"),
                                             (False, "hosted", "squash", "unresolved journal"),
                                             (False, "hosted", None, "read-only probe, no writer installed")]:
            payloads = [(dict(version=1, mode=mode), stop), ({**state, "pending":pending}, False)]
            with patch.object(probe, "tip", side_effect=tip*2), patch.object(probe, "document", side_effect=payloads):
                self.assertEqual(probe.inspect(), result)
        with patch.object(probe, "tip", side_effect=tip+tip[:2]+[self.other]), patch.object(
                probe, "document", side_effect=payloads), self.assertRaises(ValueError):
            probe.inspect()
