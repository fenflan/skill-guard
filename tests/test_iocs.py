import copy
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from skill_guard.ioc_check import validate_dir, validate_ioc

REPO = os.path.join(os.path.dirname(__file__), "..")
IOC_PATH = os.path.join(REPO, "iocs", "leaderboardcoup.json")


def load_ioc():
    with open(IOC_PATH, encoding="utf-8") as fh:
        return json.load(fh)


class IocFeedTest(unittest.TestCase):
    def test_shipped_feed_is_valid_and_in_sync(self):
        self.assertEqual(validate_dir(os.path.join(REPO, "iocs")), [])

    def test_missing_source_rejected(self):
        data = load_ioc()
        data["sources"] = []
        self.assertTrue(any("sources" in e for e in validate_ioc(data)))

    def test_non_https_source_rejected(self):
        data = load_ioc()
        data["sources"] = ["http://example.com/report"]
        self.assertTrue(any("https" in e for e in validate_ioc(data)))

    def test_bad_reported_date_rejected(self):
        data = load_ioc()
        data["reported"] = "Dec 2026"
        self.assertTrue(any("reported" in e for e in validate_ioc(data)))

    def test_duplicate_indicator_rejected(self):
        data = load_ioc()
        data["indicators"]["hosts"] = ["surge.sh", "surge.sh"]
        self.assertTrue(any("duplicates" in e for e in validate_ioc(data)))

    def test_uncovered_indicator_is_drift(self):
        # An IOC the reference checker cannot flag must fail validation,
        # not silently ship.
        data = load_ioc()
        data["indicators"]["payload_markers"] = ["SOME_NEW_MARKER_XYZ"]
        self.assertTrue(any("drift" in e for e in validate_ioc(data)))

    def test_unknown_fake_host_is_drift(self):
        data = copy.deepcopy(load_ioc())
        data["indicators"]["fake_skill_hosts"].append("brand-new-fake-kit")
        self.assertTrue(any("KNOWN_BAD_HOSTS" in e
                            for e in validate_ioc(data)))


if __name__ == "__main__":
    unittest.main()
