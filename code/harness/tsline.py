"""Stamp tool stdout with the monitor's epoch clock; run with python -u in a pipe."""

import sys
import time


def main():
    for line in sys.stdin:
        print(f"{time.time():.6f} {line.rstrip()}", flush=True)


if __name__ == "__main__":
    main()
