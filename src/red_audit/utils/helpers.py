"""
src/red_audit/utils/helpers.py - IP Parsing & Stealth Execution Handlers
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import ipaddress
import logging
import random
import time
from collections.abc import Generator, Iterable
from pathlib import Path

log = logging.getLogger("red_audit")

def parse_targets(target: str, output_dir: Path, strict_private: bool = True, skip_public: bool = True) -> Generator[str, None, None]:
    """
    Parses target strings (IP, CIDR, or File) into a stream of individual host IPs.
    """

    if not str(target) or not str(target).strip():
        raise ValueError("Target cannot be empty")

    target_path = Path(target).resolve()

    if ".." in str(target):
        raise ValueError("Invalid target path: path traversal detected")

    fallback_path = (output_dir / Path(target).name).resolve()

    # 1. Determine the valid file path
    valid_file = None
    if target_path.is_file():
        valid_file = target_path
    elif fallback_path.is_file():
        valid_file = fallback_path

    # If it's a file, process it and return early to prevent fall-through
    if valid_file:
        try:
            with valid_file.open("r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    clean_line = line.strip()
                    if clean_line and not clean_line.startswith("#"):
                        try:
                            ip = ipaddress.ip_address(clean_line)

                            if ip.is_private or not strict_private:
                                yield str(ip)
                            elif skip_public:
                                log.warning(f"Skipping public IP from file: {ip}")

                        except ValueError as e:
                            log.error(f"Invalid IP in file: {clean_line} - {e}")
            log.debug(f"Stream initialized for targets in {valid_file}")
        except Exception as e:
            log.error(f"Failed to read target file {valid_file}: {e}")
        return

    # 2. Check if the target is a CIDR notation or single IP
    try:
        if "/" in target:
            network = ipaddress.ip_network(target, strict=False)
            for ip in network.hosts():
                if ip.is_private or not strict_private:
                    yield str(ip)
        else:
            ip = ipaddress.ip_address(target)
            if ip.is_private or not strict_private:
                yield str(ip)
            else:
                if skip_public:
                    log.warning(
                        f"Target {ip} is public. Skipping per constraints."
                    )
    except ValueError as e:
        log.error(f"Invalid target format '{target}': {e}")
        return

def stealth_chunker(targets: Iterable[str], chunk_size: int = 10, batch_delay: float | None = 1.5) -> Generator[list[str], None, None]:
    """
    Yields chunks of target IPs with OPSEC delay between batches to evade IDS thresholding.
    """

    current_batch = []
    iteration_count = 0

    for target in targets:
        iteration_count += 1

        if isinstance(target, (str, int)):
            current_batch.append(str(target))
        else:
            log.warning(
                f"[!] Non-string target at item {iteration_count}: "
                f"type={type(target).__name__}"
            )
            continue

        if len(current_batch) == chunk_size:
            yield list(current_batch)
            current_batch.clear()

            if batch_delay is not None and batch_delay > 0:
                jitter_factor = random.uniform(0.75, 1.25)
                actual_sleep_time = batch_delay * jitter_factor

                log.info(
                    f"[*] OPSEC Delay: Sleeping {actual_sleep_time:.3f}s "
                    f"(Jitter={jitter_factor:.2%})"
                )
                time.sleep(actual_sleep_time)

    if current_batch:
        yield list(current_batch)
