#!/usr/bin/env python3
"""c14: "Suche nach Schwachstellen" across the cluster, with real blocks: 20 different paths with 404 in
1 minute. TEST ONLY.

A client asks for pages that do not exist (GET /missing/<client>/page-<n>, the lab application answers 404). No
scanner path is asked for: those count fivefold and are not measured. Groups: 20 clients spread over the gateways
with two requests a second, 10 with twenty a second, 20 clients to one gateway each, 3 that stop at 19 paths.

    c14.py          the full measurement
    c14.py quick    two clients per group, other addresses: a check of the scenario itself
"""
import sys

from lib import Results
from scn import measure

PLAN = {"spread": ("spread", 20, 0.5), "pace-0.05-s": ("spread", 10, 0.05), "one": ("one", 20, 0.5), "under": ("spread", 3, 0.5)}
BASE = 4000

if len(sys.argv) > 1 and sys.argv[1] == "quick":
    measure(Results("c14-quick"), "14", "path_probing", BASE + 500, {g: (m, 2, i) for g, (m, n, i) in PLAN.items()})
else:
    measure(Results("c14"), "14", "path_probing", BASE, PLAN)
