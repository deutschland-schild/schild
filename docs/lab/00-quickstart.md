---
short: Lab-Quickstart (Fleet v1)
description: "Schild Lab im internen Fleet-Modus installieren: Docker Compose oder Linux-Binary mit systemd, echten Schlüssel erzeugen, Dashboard per SSH-Tunnel öffnen und eigene Schild Gateways über fleet:blocks anbinden."
---

# Schild Lab installieren (interner Fleet-Modus)

**Status:** Alpha · Stand 31.12.2026 · technische Quelle: [lab/README.md](../../lab/README.md)

**Kurz:**

- Mit dem Schild Lab im internen Fleet-Modus verwaltest du mehrere eigene Schild Gateways an einer Stelle: Websites beobachten, befristete IP-Sperren in Gruppen verteilen und eigene Regeln pflegen.
- Fremde Peer-Labs, öffentliche Relays oder eine externe PKI brauchst du dafür nicht. Alles bleibt in deinem eigenen Netz.
- Die private Fleet-Datenbank (`fleet.db`) liegt getrennt von der IP-freien Lab-Zone (`store.db`, `queue/`). Fällt das Schild Lab aus, laufen alle Gateways ohne Unterbrechung weiter.
- Release-Builds akzeptieren keine Testschlüssel (`test*`). Vor dem ersten Start erzeugst du mit `schild-lab keygen` einen eigenen Ed25519-Schlüssel.
- Das Dashboard hört nur auf `127.0.0.1:8789`. Du erreichst es über einen SSH-Tunnel.

## Voraussetzungen

- Ein Linux-Server auf amd64 oder arm64 mit Docker oder systemd (zum Beispiel `lab.example.org`).
- Mindestens ein laufendes Schild Gateway (Alpha `0.1.0-alpha.19` oder neuer), dessen Agent-API über ein privates Netz (VPN, WireGuard) oder einen SSH-Tunnel erreichbar ist.
- Ein Ordner außerhalb eines Git-Repositories für Konfiguration und Schlüssel (etwa `/opt/schild-lab` oder `/etc/schild-lab`).

## Mit Docker Compose starten

Die Vorlagen liegen im Repository unter `lab/deploy/quickstart/`: `compose.yaml` und `lab.yaml`. Der Container läuft mit schreibgeschütztem Root-Dateisystem, ohne Linux-Capabilities und als unprivilegierter Nutzer (`65532`).

1. Lege einen Ordner an und kopiere `compose.yaml` sowie `lab.yaml` hinein. Passe in `lab.yaml` bei Bedarf `identity.operator` und `identity.lab` auf eigene Kleinbuchstaben-IDs an.
2. Erzeuge einen echten Ed25519-Signaturschlüssel. Release-Builds brechen ab, wenn ein Testschlüssel oder eine Key-ID mit dem Präfix `test` konfiguriert ist:

```bash
mkdir -p keys
docker run --rm --user 0 -v "$PWD/keys:/out" \
  ghcr.io/deutschland-schild/schild-lab:0.1.0-alpha.1 \
  keygen -out /out/lab.key -lab lab-internal -operator op-internal \
  -keyid lab-internal/main -config-path /etc/schild-lab/keys/lab.key
sudo chown 65532:65532 keys/lab.key && chmod 0600 keys/lab.key
```

3. Starte den Container und lies den einmaligen Setup-Code aus dem Log:

```bash
docker compose up -d
docker compose logs schild-lab | grep setup_code
```

4. Öffne das Dashboard über einen SSH-Tunnel auf `http://127.0.0.1:8789` und vergib mit dem Setup-Code dein Admin-Passwort:

```bash
ssh -N -L 8789:127.0.0.1:8789 you@lab.example.org
```

Die Ports für Ingest (`7443`), Feed (`7444`) und Metriken (`9102`) bleiben im internen Fleet-Modus auf Loopback und werden nicht nach außen veröffentlicht.

## Als Linux-Binary mit systemd

Zu jedem `lab-v*`-Release gibt es Archive (`schild-lab_<version>_linux_amd64.tar.gz` und `arm64.tar.gz`) mit dem statischen Binary `schild-lab`, der gehärteten Unit `schild-lab.service`, einer Loopback-Vorlage `lab.yaml` und der Lizenz.

1. Entpacke das Archiv und installiere Binary, Unit, Systemnutzer und Vorlage:

```bash
sudo install -m 0755 schild-lab /usr/local/bin/schild-lab
sudo install -m 0644 schild-lab.service /etc/systemd/system/schild-lab.service
sudo useradd --system --home-dir /var/lib/schild-lab --create-home --shell /usr/sbin/nologin schild-lab
sudo install -d -m 0750 -o root -g schild-lab /etc/schild-lab
sudo install -d -m 0700 -o schild-lab -g schild-lab /etc/schild-lab/keys
sudo install -m 0640 -o root -g schild-lab lab.yaml /etc/schild-lab/lab.yaml
```

2. Erzeuge den Signaturschlüssel als Nutzer `schild-lab` und prüfe Konfiguration sowie Preflight:

```bash
sudo -u schild-lab /usr/local/bin/schild-lab keygen \
  -out /etc/schild-lab/keys/lab.key \
  -lab lab-internal -operator op-internal -keyid lab-internal/main
sudo -u schild-lab /usr/local/bin/schild-lab check-config -config /etc/schild-lab/lab.yaml
sudo -u schild-lab /usr/local/bin/schild-lab preflight -config /etc/schild-lab/lab.yaml
```

3. Starte den Dienst und lies den Setup-Code für das Dashboard aus dem Journal:

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now schild-lab
sudo journalctl -u schild-lab | grep setup_code
```

Die Unit `schild-lab.service` startet ohne Linux-Capabilities (`CapabilityBoundingSet=`), schützt das System mit `ProtectSystem=strict` und erlaubt Schreibzugriffe nur unter `/var/lib/schild-lab`.

## Eigene Gateways anbinden

Jedes Schild Gateway bekommt einen eigenen Token mit dem Scope `fleet:blocks`. Diesen Token erzeugst du direkt auf dem jeweiligen Gateway:

```bash
sudo schild token add --scope fleet:blocks --expires 30d --label lab-internal
```

Danach meldest du dich im Lab-Dashboard an, legst unter **Flotte → Gateways** eine Gruppe an (etwa `prod-eu`) und trägst Endpoint (zum Beispiel `http://198.51.100.10:8789` über dein privates Netz) sowie den Token ein. Ein kompromittierter Token lässt sich jederzeit lokal auf dem Gateway mit `schild token revoke` entziehen. Lokale Allowlists auf dem Gateway haben immer Vorrang.

## Daten, Trennung und Rückbau

- **Zwei Zonen:** Unter `/var/lib/schild-lab` trennt `schild-lab` die private Fleet-Datenbank `fleet.db` (Gateways, Gruppen, Ereignisse aus deiner Flotte) strikt von der IP-freien Lab-Zone (`store.db`, `queue/`).
- **Ausfall:** Steht das Schild Lab still, arbeiten alle angebundenen Gateways unverändert weiter. Der Live-Traffic wartet nie auf das Lab.
- **Rückbau:** Stoppe den Container (`docker compose down`) oder den Dienst (`sudo systemctl disable --now schild-lab`) und widerrufe bei Bedarf die `fleet:blocks`-Tokens auf deinen Gateways.
