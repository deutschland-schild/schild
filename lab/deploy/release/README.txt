Schild Lab (schild-lab)
=======================

Internal Fleet Server v1 and Lab core with an embedded web dashboard.
Manages multiple Schild Gateways privately (gateway groups, expiring
fleet:blocks propagation, live SSE event stream, internal rules) while
keeping the private Fleet Zone (fleet.db) strictly isolated from the
IP-free Lab Zone (store.db, queue/).

Docs:    https://deutschland-schild.de/doku/lab/00-quickstart
Source:  https://github.com/deutschland-schild/schild
Issues:  https://github.com/deutschland-schild/schild/issues
Security reports: see SECURITY.md in the repository (not a public issue)

Files
-----

schild-lab          static binary for Linux, release build, dashboard embedded
schild-lab.service  systemd unit, runs schild-lab as the user "schild-lab"
lab.yaml            minimal internal Fleet Server v1 starter config (loopback)
LICENSE             MIT license of schild-lab

Install with systemd
--------------------

  sudo install -m 0755 schild-lab /usr/local/bin/schild-lab
  sudo install -m 0644 schild-lab.service /etc/systemd/system/schild-lab.service
  sudo useradd --system --home-dir /var/lib/schild-lab --create-home --shell /usr/sbin/nologin schild-lab
  sudo install -d -m 0750 -o root -g schild-lab /etc/schild-lab
  sudo install -d -m 0700 -o schild-lab -g schild-lab /etc/schild-lab/keys
  sudo install -m 0640 -o root -g schild-lab lab.yaml /etc/schild-lab/lab.yaml

Generate a real signing key (release builds refuse test keys and keyids
starting with "test"):

  sudo -u schild-lab /usr/local/bin/schild-lab keygen \
    -out /etc/schild-lab/keys/lab.key \
    -lab lab-internal -operator op-internal -keyid lab-internal/main

Validate config and preflight, then start:

  sudo -u schild-lab /usr/local/bin/schild-lab check-config -config /etc/schild-lab/lab.yaml
  sudo -u schild-lab /usr/local/bin/schild-lab preflight -config /etc/schild-lab/lab.yaml
  sudo systemctl daemon-reload && sudo systemctl enable --now schild-lab

Dashboard
---------

The dashboard listens on 127.0.0.1:8789 only. Reach it through an SSH tunnel:

  ssh -N -L 8789:127.0.0.1:8789 you@your-server

Read the one-time setup code from the first-run log and set the admin password:

  sudo journalctl -u schild-lab | grep setup_code

Alternatively, add or reset a dashboard user while schild-lab is stopped:

  printf '%s\n' '<your-password>' | sudo -u schild-lab /usr/local/bin/schild-lab user add -name admin

Verify the download
-------------------

  cosign verify-blob --bundle checksums.txt.sigstore.json \
    --certificate-identity-regexp '^https://github.com/deutschland-schild/schild/.github/workflows/release-lab.yml@refs/tags/lab-v' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
  sha256sum -c --ignore-missing checksums.txt
  gh attestation verify schild-lab_*_linux_*.tar.gz --repo deutschland-schild/schild
