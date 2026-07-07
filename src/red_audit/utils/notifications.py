"""
src/red_audit/utils/notifications.py - OOB Webhook C2 Alerting
Optimized for: Non-blocking execution on ARMv8 | Bounded Concurrency
"""

__version__ = "1.0.0"

import concurrent.futures
from typing import Any

import requests

from red_audit.reporting.finding import Finding
from red_audit.utils.logger import log


class Notifications:
    """
    Worker Class: C2 Notifications (Spoke)
    Stateless configuration injected by Orchestrator. Bounded threads protect Pi 5 resources.
    """

    def __init__(self, webhook_url: str | None, timeout: int = 5, max_workers: int = 4) -> None:
        self.webhook_url = webhook_url
        self.timeout = timeout
        self.max_workers = max_workers
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers)

    def _dispatch_webhook(self, url: str, payload: dict[str, Any], timeout: int) -> bool:
        """
        Internal helper to perform the actual network request.
        """

        try:
            response = requests.post(url, json=payload, timeout=timeout)
            response.raise_for_status()
            log.debug("Successfully dispatched C2 webhook alert.")
            return True
        except requests.exceptions.RequestException as e:
            log.debug(f"Failed to dispatch C2 webhook alert: {e}")
            return False

    def send_alert(self, finding: Finding) -> bool:
        """
        Dispatches a JSON payload to a C2 webhook (Slack/Discord) for Critical hits.
        Returns a boolean indicating if the dispatch was successfully queued.
        """

        if not self.webhook_url:
            return False

        payload = {
            "text": (
                f"🚨 **Red Audit Critical Finding** 🚨\n\n"
                f"*Target:* {finding.affected_object}\n"
                f"*Issue:* {finding.title}\n"
                f"*Details:* {finding.description}"
            )
        }

        self._executor.submit(
            self._dispatch_webhook, self.webhook_url, payload, self.timeout
        )

        return True

    def shutdown(self, wait: bool = True) -> None:
        """
        Safely halts the thread pool.
        Defaults to wait=True to ensure pending HTTP requests leave the interface before exit.
        """

        if self._executor:
            self._executor.shutdown(wait=wait)
            log.debug("Notification thread pool successfully halted.")

def create_notifications_worker(
    webhook_url: str | None = None,
    timeout: int = 5,
    max_workers: int = 4
) -> Notifications:
    """
    Factory function for creating Notifications worker.
    """

    return Notifications(webhook_url=webhook_url, timeout=timeout, max_workers=max_workers)

# --- ORCHESTRATOR-LEVEL HELPER FUNCTIONS ---

def send_c2_alert(finding: Finding, webhook_url: str | None = None) -> bool:
    """
    Orchestrator-level alert dispatch.
    NOTE: Instantiating a worker for a single alert carries heavy thread overhead.
    """

    worker = create_notifications_worker(webhook_url=webhook_url)
    try:
        return worker.send_alert(finding)
    finally:
        worker.shutdown(wait=True)

def send_c2_alerts(findings: list[Finding], webhook_url: str | None = None) -> int:
    """
    Batch alert dispatch with progress tracking.
    """
    worker = create_notifications_worker(webhook_url=webhook_url)
    success_count = 0

    try:
        for finding in findings:
            if worker.send_alert(finding):
                success_count += 1
    finally:
        worker.shutdown(wait=True)

    return success_count
