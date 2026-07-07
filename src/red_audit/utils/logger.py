"""
src/red_audit/utils/logger.py - Centralized Terminal & Persistent Logging
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import logging
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

from rich.logging import RichHandler


class RedAuditLogger:
    """
    A centralized, thread-safe logger for the Red Audit framework.
    Handles Rich console output and direct file logging.
    """

    def __init__(self, name: str = "red_audit") -> None:
        self.name = name
        self.log = logging.getLogger(self.name)

    def setup(self, output_dir: Path | str | None = None, debug: bool = False, module_name: str = "core", max_bytes: int = 10485760, backup_count: int = 5) -> logging.Logger:
        """
        Configures the logger instance with necessary handlers and formatting.
        """

        if self.log.hasHandlers():
            self.log.handlers.clear()

        self.log.setLevel(logging.DEBUG if debug else logging.INFO)

        # --- 1. Rich Console Output ---
        console_handler = RichHandler(
            rich_tracebacks=True,
            markup=False,
            show_time=False
        )
        console_handler.setLevel(logging.DEBUG)
        console_format = logging.Formatter(
            "%(asctime)s %(message)s", datefmt="%H:%M:%S"
        )
        console_handler.setFormatter(console_format)
        self.log.addHandler(console_handler)

        # --- 2. Direct File Logging ---
        try:
            base_path = Path("/home/pi/RedTeam/output/logs") if not output_dir else Path(output_dir) / "logs"

            log_dir = base_path.resolve() / module_name

            if not log_dir.exists():
                log_dir.mkdir(parents=True, exist_ok=True)

            date_str = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            log_filename = log_dir / f"{module_name}_{date_str}.log"

            file_handler = RotatingFileHandler(
                str(log_filename),
                mode="a",
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8"
            )
            file_handler.setLevel(logging.DEBUG)
            file_format = logging.Formatter(
                "[%(asctime)s] [%(levelname)-6s] [TH:%(threadName)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S"
            )
            file_handler.setFormatter(file_format)

            self.log.addHandler(file_handler)
            self.log.info("Logger initialized.")
            self.log.debug(f"Logger initialized. File output routed to: {log_filename}")

        except OSError as e:
            self.log.warning(f"Disk I/O Error: Cannot write logs ({e}). Operating in console-only mode.")

        return self.log

    def flush(self) -> None:
        """
        Manually flushes all active file streams to disk.
        """

        for handler in self.log.handlers:
            if hasattr(handler, 'flush'):
                try:
                    handler.flush()
                except Exception as e:
                    print(f"CRITICAL: Failed to flush log handler: {e}")

        self.log.debug("All file streams successfully flushed to disk.")

# ==========================================
# Module-Level Exports for Easy Importing
# ==========================================

# Instantiate a single global instance of our class
_audit_logger_instance = RedAuditLogger("red_audit")

# Map the class methods and properties to the module-level names your scripts expect
log = _audit_logger_instance.log
setup_logger = _audit_logger_instance.setup
flush_logs = _audit_logger_instance.flush
