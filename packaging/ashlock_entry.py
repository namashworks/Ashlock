"""PyInstaller entry point: bundles the Ashlock CLI into one executable."""
import sys

from ashlock.cli import main

if __name__ == "__main__":
    sys.exit(main())
