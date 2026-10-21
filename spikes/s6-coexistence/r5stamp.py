#!/usr/bin/env python3
"""Round 5: copy stdin to stdout line by line, each line prefixed with the
epoch, keeping only lines matching the optional regular expression."""
import re
import sys
import time

pat = re.compile(sys.argv[1]) if len(sys.argv) > 1 else None
for line in sys.stdin:
    if pat is None or pat.search(line):
        sys.stdout.write("%.6f %s" % (time.time(), line))
        sys.stdout.flush()
