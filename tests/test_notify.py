import json
import os
import unittest
from unittest.mock import patch

from netdevops_config_auditor import notify


def report(count=1):
    return {
        "mode": "audit",
        "run_id": "test-run",
        "counts": {"error": 0, "drift": count, "compliant": 0, "backed_up": 0},
        "devices": [
            dict(
                name=f"edge-{num}",
                status="drift",
                added=1,
                removed=2,
                host="never-send.invalid",
                diff="SENSITIVE",
            )
            for num in range(count)
        ],
    }


class TestAlerts(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch.dict(
                os.environ,
                NCA_WEBHOOK_URL="https://alerts.invalid/notify",
                NCA_TELEGRAM_TOKEN="123:fixture",
                NCA_TELEGRAM_CHAT_ID="-100",
            )
        )
        self.opener = self.enterContext(patch.object(notify, "build_opener")).return_value
        self.response = self.opener.open.return_value.__enter__.return_value
        self.response.status = 200
        self.response.read.return_value = b'{"ok":true}'

    def test_independent_json_posts_and_summary_limit(self):
        sent = notify.send(report(25), ["telegram", "webhook", "telegram"])
        self.assertEqual(sent, {"telegram": "sent", "webhook": "sent"})
        bot, hook = self.opener.open.call_args_list
        self.assertEqual(
            bot.args[0].full_url, "https://api.telegram.org/bot123:fixture/sendMessage"
        )
        self.assertEqual(hook.args[0].full_url, "https://alerts.invalid/notify")
        for call in (bot, hook):
            request = call.args[0]
            self.assertEqual(call.kwargs["timeout"], 10)
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.get_header("Content-type"), "application/json")
            self.assertNotIn(b"never-send", request.data)
            self.assertNotIn(b"SENSITIVE", request.data)
        payload = json.loads(hook.args[0].data)
        self.assertEqual(len(payload["findings"]), 20)
        self.assertIn("5 more", payload["text"])
        self.assertEqual(json.loads(bot.args[0].data), {"chat_id": "-100", "text": payload["text"]})

    def test_telegram_failure_does_not_cancel_webhook(self):
        self.response.read.return_value = b'{"ok":false}'
        self.assertEqual(
            notify.send(report(), ["telegram", "webhook"]),
            {"telegram": "failed", "webhook": "sent"},
        )

    def test_non_success_and_malformed_responses(self):
        for status, data in ((200, b"invalid"), (302, b'{"ok":true}'), (500, b'{"ok":true}')):
            self.response.status = status
            self.response.read.return_value = data
            self.assertEqual(notify.send(report(), ["telegram"]), {"telegram": "failed"})

    def test_unsafe_webhook_url_rejected_before_request(self):
        for url in (
            "http://alerts.invalid",
            "https://user:pass@alerts.invalid",
            "https:///nohost",
            "https://alerts.invalid/ url",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError):
                notify._post(url, {})
        self.opener.open.assert_not_called()

    def test_redirects_declined(self):
        self.assertIsNone(
            notify.NoRedirects().redirect_request(None, None, 302, "", {}, "https://other.invalid")
        )
