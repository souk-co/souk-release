"""Bounded provider reads; deployment and verification decisions stay with callers."""

import json
import os
import re
import subprocess
import sys
import time


def provider_compose_hash(state: dict) -> str:
    """The provider's commitment; never a digest of an expanded API document."""
    value = state.get("compose_hash")
    if not isinstance(value, str) or not re.fullmatch(r"(?:0x)?[0-9a-f]{64}", value):
        raise ValueError("Provider compose commitment is invalid")
    return value.removeprefix("0x")


ATTEMPTS = 10


def read_cvm_state(cvm_id: str, profile: str, timeout: int) -> dict:
    if type(timeout) is not int or timeout <= 0:
        raise ValueError("CVM provider read timeout must be a positive integer")
    deadline = time.monotonic() + timeout
    attempts, reason = 0, "timeout"
    # Phala's API can answer exit 1 for a minute at a time; retry with backoff until the deadline.
    for attempt in range(1, ATTEMPTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        attempts = attempt
        try:
            result = subprocess.run(
                [
                    os.environ.get("PHALA_BIN", "phala"),
                    "cvms",
                    "get",
                    cvm_id,
                    "--profile",
                    profile,
                    "--json",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=remaining,
            )
            if result.returncode:
                reason = f"exit {result.returncode}"
            else:
                try:
                    state = json.loads(result.stdout)
                except (ValueError, RecursionError):
                    reason = "invalid JSON"
                else:
                    if not isinstance(state, dict):
                        raise TypeError("CVM provider state must be a JSON object")
                    return state
        except subprocess.TimeoutExpired:
            reason = "timeout"
        except (OSError, UnicodeError, OverflowError):
            reason = "read error"
        if attempt < ATTEMPTS:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(2 ** (attempt - 1), 15, remaining))
    raise RuntimeError(
        f"CVM provider read failed after {attempts} attempt(s): {reason}"
    ) from None


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: phala_state.py <cvm-id> <profile> <timeout-seconds>")
    try:
        timeout = int(sys.argv[3])
    except ValueError:
        sys.exit("CVM provider read timeout must be a positive integer")
    try:
        print(json.dumps(read_cvm_state(sys.argv[1], sys.argv[2], timeout)))
    except (RuntimeError, TypeError, ValueError) as error:
        sys.exit(str(error))
