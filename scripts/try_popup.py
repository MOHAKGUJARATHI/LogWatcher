"""Send a single desktop pop-up and a bundled pop-up of 5 alerts for manual verification."""

from datetime import datetime, timezone

from logwatch.alerts.bundler import Bundler
from logwatch.alerts.desktop import DesktopNotifier
from logwatch.config import Settings
from logwatch.pipeline.detector import Detection


def main() -> None:
    """Send 1 single pop-up followed by 1 bundled pop-up of 5 detections."""
    now = datetime.now(timezone.utc)
    notifier = DesktopNotifier()
    bundler = Bundler(notifier=notifier, settings=Settings())

    # 1. Single pop-up
    bundler.submit(
        Detection(
            kind="new",
            template_id=1,
            template="DB timeout after <NUM>ms for user <NUM>",
            level="ERROR",
            severity="medium",
            ts=now,
            detail={},
        )
    )
    bundler.flush()

    # 2. Bundle of 5 pop-ups
    sample_detections = [
        Detection("spike", 2, "Payment gateway timeout", "CRITICAL", "critical", now, {"window_count": 32, "observed_factor": 6.4}),
        Detection("new", 3, "Worker out of memory", "CRITICAL", "critical", now, {}),
        Detection("spike", 4, "Upstream HTTP <NUM>", "ERROR", "medium", now, {"window_count": 25, "observed_factor": 5.0}),
        Detection("new", 5, "Redis connection reset", "ERROR", "medium", now, {}),
        Detection("new", 6, "Cache eviction spike", "ERROR", "medium", now, {}),
    ]
    for det in sample_detections:
        bundler.submit(det)
    bundler.flush()
    notifier.close(timeout=5.0)
    print(f"Sent 1 single pop-up and 1 bundle of 5 (dropped={notifier.dropped}).")


if __name__ == "__main__":
    main()
