"""Run: python3 -m unittest test_make_list"""
import copy
import email.message
import json
import os
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
from unittest import mock

from make_list import Refused, build, claim, download

RECORD = {
    "title": "Example <= 1.2.3 - Problem",
    "software": [{"type": "plugin", "name": "Example", "slug": "example", "patched": True, "patched_versions": ["1.2.4"],
                  "affected_versions": {"* - 1.2.3": {"from_version": "*", "from_inclusive": True, "to_version": "1.2.3", "to_inclusive": True}}}],
    "informational": False,
    "copyrights": {"message": "x", "defiant": {"notice": "Copyright 2012-2023 Defiant Inc.", "license": "D"},
                   "mitre": {"notice": "Copyright 1999-2022 The MITRE Corporation", "license": "M"}},
}


def feed(count, **changes):
    return {str(uuid.UUID(int=n + 1)): copy.deepcopy(RECORD) | changes for n in range(count)}


class ListTests(unittest.TestCase):
    def make(self, feed, before=None):
        return build(feed, 1000, before, fewest=10)

    def test_keeps_what_the_app_needs(self):
        result = self.make(feed(20))
        self.assertEqual(result["entries"][0], [str(uuid.UUID(int=1)), RECORD["title"], "plugin", "example", [[None, True, "1.2.3", True]], ["1.2.4"]])
        self.assertEqual((result["fetched"], result["unreadable"], len(result["notices"])), (1000, 0, 2))

    def test_leaves_out_informational_entries(self):
        self.assertEqual(len(self.make(feed(20) | {str(uuid.uuid4()): RECORD | {"informational": True}})["entries"]), 20)

    def test_counts_the_odd_unreadable_entry(self):
        result = self.make(feed(99) | {str(uuid.uuid4()): {"title": 7}})
        self.assertEqual((len(result["entries"]), result["unreadable"], result["unidentified"], result["skipped"]), (99, 1, 1, []))

    def test_says_what_an_unreadable_entry_is_about(self):
        broken = RECORD["software"][0] | {"slug": "broken", "affected_versions": []}
        result = self.make(feed(99) | {str(uuid.uuid4()): RECORD | {"software": [broken]}, "not-an-id": RECORD})
        self.assertEqual((result["unreadable"], result["unidentified"], result["skipped"]), (2, 0, [["plugin", "broken"], ["plugin", "example"]]))

    def test_gives_no_fixed_version_unless_it_is_patched(self):
        for patched in (False, None):
            result = self.make(feed(20, software=[RECORD["software"][0] | {"patched": patched}]))
            self.assertEqual(result["entries"][0][5], [])

    def test_refuses_what_should_not_be_published(self):
        no_ranges = [RECORD["software"][0] | {"affected_versions": []}]
        odd_version = [RECORD["software"][0] | {"affected_versions": [{"from_version": "*", "from_inclusive": True, "to_version": "unknown", "to_inclusive": True}]}]
        for bad in ({}, [], feed(9), feed(20, software=no_ranges), feed(20, software=odd_version), feed(20, software=[]), feed(20, copyrights=None)):
            with self.assertRaises(Refused):
                self.make(bad)
        with self.assertRaises(Refused):
            self.make(feed(80), before=100)
        self.make(feed(95), before=100)


class RequestTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(folder.name)

    def test_never_asks_twice_in_quick_succession(self):
        self.assertTrue(claim(100_000))
        for later in (1, 1800, 3 * 3600 - 1):
            self.assertFalse(claim(100_000 + later))
        self.assertTrue(claim(100_000 + 3 * 3600))

    def test_leaves_wordfence_alone_when_told_to_slow_down(self):
        for retry_after, wait in ((None, 12 * 3600), ("60", 12 * 3600), ("90000", 90000), ("soon", 12 * 3600)):
            headers = email.message.Message()
            if retry_after:
                headers["Retry-After"] = retry_after
            refusal = urllib.error.HTTPError("https://example.test", 429, "Slow down", headers, None)
            with mock.patch.dict(os.environ, WORDFENCE_API_KEY="made-up"), \
                    mock.patch.object(urllib.request.OpenerDirector, "open", side_effect=refusal) as asked:
                with self.assertRaises(Refused):
                    download("feed.json")
                self.assertEqual(asked.call_count, 1)  # No retry.
            now = time.time()
            self.assertFalse(claim(now + wait - 60))
            self.assertTrue(claim(now + wait + 60))

    def test_does_not_ask_if_the_record_is_damaged(self):
        for damaged in ("", "[]", "{}", json.dumps({"last": "x"})):
            with open("requests.json", "w") as file:
                file.write(damaged)
            with self.assertRaises(Refused):
                claim(100_000)


if __name__ == "__main__":
    unittest.main()
