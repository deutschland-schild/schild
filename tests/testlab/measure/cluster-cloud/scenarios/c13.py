#!/usr/bin/env python3
"""c13: "Ausprobieren von Zugangsdaten" across the cluster, with real blocks: 10 different user names in
10 minutes. TEST ONLY.

A client sends failed sign-ins (POST /login, the lab application answers 401), each with another user name, one
every 20 s. Slower than "Passwort-Raten" counts (5 in 1 minute), so the block is the one of this scenario. The
clients run at the same time, 2 s apart: 20 spread over the gateways, 20 to one gateway each, 10 that stop at 9
names.

    c13.py          the full measurement
    c13.py quick    two clients per group, other addresses: a check of the scenario itself
"""
import sys

from lib import Results
from scn import measure

PLAN = {"spread": ("spread", 20, 20.0), "one": ("one", 20, 20.0), "under": ("spread", 10, 20.0)}
BASE = 6000

if len(sys.argv) > 1 and sys.argv[1] == "quick":
    measure(Results("c13-quick"), "13", "credential_stuffing", BASE + 500, {g: (m, 2, i) for g, (m, n, i) in PLAN.items()}, par=64, stagger=2.0)
else:
    measure(Results("c13"), "13", "credential_stuffing", BASE, PLAN, par=64, stagger=2.0)
