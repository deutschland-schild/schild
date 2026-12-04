#!/usr/bin/env python3
"""c12: "Passwort-Raten" across the cluster, with real blocks: 5 failed sign-ins in 1 minute. TEST ONLY.

A client sends failed sign-ins (POST /login, the lab application answers 401) with the same user name. Groups:
20 clients spread over the gateways with one request every 3 s, 10 with one every second, 10 with five a second,
20 clients that send everything to one gateway (the baseline), and 3 clients that stop one under the threshold.
The slow rule of the scenario (30 in 1 hour) is not measured.

    c12.py          the full measurement
    c12.py quick    two clients per group, other addresses: a check of the scenario itself
"""
import sys

from lib import Results
from scn import measure

PLAN = {"spread": ("spread", 20, 3.0), "pace-1-s": ("spread", 10, 1.0), "pace-0.2-s": ("spread", 10, 0.2), "one": ("one", 20, 3.0), "under": ("spread", 3, 3.0)}
BASE = 2000

if len(sys.argv) > 1 and sys.argv[1] == "quick":
    measure(Results("c12-quick"), "12", "login_bruteforce", BASE + 500, {g: (m, 2, i) for g, (m, n, i) in PLAN.items()})
else:
    measure(Results("c12"), "12", "login_bruteforce", BASE, PLAN)
