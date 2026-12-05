from html.parser import HTMLParser
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
ADMIN_PAGE = ROOT / "web" / "admin.html"

EXPECTED_STAT_IDS = {
    "total-events",
    "clients-total",
    "codes-sent",
    "smtp-accepted",
    "smtp-failures",
    "sender-uncertain",
    "verified-total",
    "failed-total",
    "email-sent",
    "email-delivered",
    "email-bounced",
    "email-received",
    "email-delayed",
    "email-complained",
    "email-opened",
    "email-clicked",
    "email-failed",
    "email-suppressed",
}


class AdminStatsMarkupParser(HTMLParser):
    """Track admin statistics cards and their direct parent containers."""

    def __init__(self):
        super().__init__()
        self.div_stack = []
        self.inside_stats = False
        self.found_stats = False
        self.closed_stats = False
        self.direct_panel_count = 0
        self.nested_panels = []
        self.ids = {}

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        element_id = values.get("id")
        if element_id:
            self.ids[element_id] = self.ids.get(element_id, 0) + 1

        if tag != "div":
            return

        classes = set((values.get("class") or "").split())
        if element_id == "totals" and "admin-stats" in classes:
            self.inside_stats = True
            self.found_stats = True

        if self.inside_stats and "panel" in classes:
            parent = self.div_stack[-1] if self.div_stack else {}
            if parent.get("id") == "totals":
                self.direct_panel_count += 1
            else:
                self.nested_panels.append(element_id or "(card without id)")

        self.div_stack.append({"id": element_id, "classes": classes})

    def handle_endtag(self, tag):
        if tag != "div" or not self.div_stack:
            return

        closed = self.div_stack.pop()
        if closed.get("id") == "totals":
            self.inside_stats = False
            self.closed_stats = True


class AdminDashboardLayoutTests(unittest.TestCase):
    def test_statistics_cards_are_siblings_not_nested(self):
        html = ADMIN_PAGE.read_text(encoding="utf-8")
        parser = AdminStatsMarkupParser()
        parser.feed(html)
        parser.close()

        self.assertTrue(parser.found_stats, "Admin statistics container is missing.")
        self.assertTrue(parser.closed_stats, "Admin statistics container is not closed.")
        self.assertEqual(
            parser.nested_panels,
            [],
            "A statistics card must not be nested inside another dashboard card.",
        )
        self.assertEqual(
            parser.direct_panel_count,
            len(EXPECTED_STAT_IDS),
            "Every statistic card must be a direct child of the statistics container.",
        )
        for element_id in EXPECTED_STAT_IDS:
            self.assertEqual(
                parser.ids.get(element_id),
                1,
                f"Expected exactly one dashboard statistic with id={element_id!r}.",
            )


if __name__ == "__main__":
    unittest.main()
