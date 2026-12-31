---
short: Installieren
description: "Schild Gateway installieren: als Caddy-Distribution, als Modul im eigenen Caddy (xcaddy) oder hinter nginx, Apache oder einem Load Balancer, mit Docker, als Paket für Debian und Ubuntu, als Binary mit systemd oder mit Docker Compose. Dazu die ersten Schritte bis zum Dashboard und der Weg wieder heraus."
---

# Schild Gateway installieren

**Status:** Alpha · Stand 30.12.2026 · technische Quelle: [gateway/README.md](../../gateway/README.md)

**Kurz:**

- Schild ist eine Caddy-Distribution: Caddy mit eingebautem WAF-Modul. Nutzt du Caddy, wechselst du darauf: gleiches Caddyfile, gleiche Zertifikate, gleiche Ports. Das ist der Standardweg. Hinter nginx, Apache oder einem Load Balancer läuft Schild als Proxy auf Port 8080.
- Fünf Wege: Docker, Paket für Debian und Ubuntu, Binary mit systemd, Docker Compose oder als Modul im eigenen Caddy (`xcaddy`). Aktuell ist die Alpha `0.1.0-alpha.19`.
- Nach der Installation sperrt das Core Rule Set bekannte Angriffe. Die Limits für Login, Passwort vergessen und `xmlrpc.php` begrenzen sofort. Vier der fünf Szenarien sperren nach 14 Tagen Lernzeit. Die übrigen Limits und die Regeln aus dem CrowdSec Hub zählen erst nur mit. Als Caddy-Distribution trägt Schild sofort deinen ganzen Traffic.
- Das Dashboard hört nur auf dem Server selbst. Du erreichst es über einen SSH-Tunnel.
- Der Weg zurück dauert eine Minute. An deiner Anwendung und an Caddys Zertifikaten ändert Schild nichts.

## Voraussetzungen

- Linux auf amd64 oder arm64, mit Docker oder mit systemd. Schild ist ein statisches Binary und bringt alles mit, was es braucht.
- Entweder ein Caddy mit Caddyfile, von dem du auf Schild wechselst, oder eine Anwendung, die auf dem Server per HTTP erreichbar ist, zum Beispiel auf `http://127.0.0.1:3000`. Diese Adresse heißt bei Schild „Upstream“.
- Ein Verzeichnis für Daten (Standard `/var/lib/schild`). Wie viel Platz Schild höchstens braucht, rechnet `schild preflight` vor. Ist zu wenig da, startet Schild nicht.

## Schild bekommen

Quellcode und Releases liegen auf GitHub: [github.com/deutschland-schild/schild](https://github.com/deutschland-schild/schild). Jeder Release hat eine feste Versionsnummer, ein `latest` gibt es nicht. Du entscheidest, wann du aktualisierst.

| Weg | Für wen | Was du bekommst |
| --- | --- | --- |
| **Docker** | Server mit Docker, der Standardweg; auch für Kamal | das Image `ghcr.io/deutschland-schild/schild:0.1.0-alpha.19` für amd64 und arm64 und ein Caddyfile als Start-Konfiguration |
| **Paket (apt)** | Debian 12 und 13, Ubuntu 22.04 und 24.04, ohne Docker | das Paket `schild` aus dem Repository `pkg.deutschland-schild.de`: dasselbe Binary, die systemd-Units und die Geodaten. Updates kommen über apt |
| **Binary mit systemd** | andere Linux-Server ohne Docker | ein Archiv mit dem Binary `schild`, den systemd-Units `schild.service` und `schild-firewall.service`, den Geodaten für die Länderanzeige (`geo/`), einer kurzen `README.txt` und den Lizenztexten (`LICENSE`, `NOTICE`, `THIRD_PARTY_LICENSES`) |
| **Docker Compose** | Entwicklungsrechner und Setups, die schon mit Compose laufen | zwei Dateien aus `gateway/deploy/quickstart/`: `compose.yaml` und `Caddyfile`. Die Fassung für den Wechsel von Caddy liegt in `gateway/deploy/quickstart/caddy/` |
| **Eigenes Caddy-Binary (`xcaddy`)** | eigene Caddy-Builds mit weiteren Plugins (etwa anderen DNS-Providern) oder gezielte Auswahl einzelner Schild-Module | fertige Profile `caddyplugin/standard` (alle Module) und `caddyplugin/waf` (nur WAF) sowie einzelne Module unter `gateway/feature/<name>/caddymodule` |

Das Image ist mit cosign signiert und bringt eine Stückliste (SBOM) mit. Für die Archive und Pakete hängen die Prüfsummen am Release (`checksums.txt`, SHA-256), mit cosign signiert (`checksums.txt.sigstore.json`). Das apt-Repository ist signiert, apt prüft das bei jedem Abruf. Zu Image, Archiven und Paketen gibt es einen signierten Herkunftsnachweis, den `gh attestation verify` prüft. Wie du Signatur und Nachweis prüfst, steht in den Hinweisen zum [Release](https://github.com/deutschland-schild/schild/releases).

Pakete für dnf gibt es noch nicht.

## Installieren

Es gibt zwei Fälle. Such dir den aus, der zu deinem Server passt:

| | Du nutzt Caddy | Du nutzt nginx, Apache oder einen Load Balancer |
| --- | --- | --- |
| Rolle von Schild | dein Webserver (Caddy mit eingebautem WAF-Modul) | ein Proxy hinter deinem Webserver |
| Ports | 80 und 443, wie in deinem Caddyfile | 8080 |
| Zertifikate | Schild nutzt eine Kopie von Caddys Zertifikaten und erneuert sie selbst | verwaltet weiter dein Webserver |
| Ab wann Schild Traffic sieht | ab dem Wechsel, den gesamten Traffic | sobald dein Webserver an Port 8080 weitergibt |
| Wenn Schild nicht läuft | Websites nicht erreichbar, bis Schild oder dein bisheriger Caddy wieder läuft | dein Webserver antwortet mit 502; mit unserer nginx-Vorlage leitet er direkt an die Anwendung weiter |

In beiden Fällen sperrt Schild ab dem Start bekannte Angriffe über das Core Rule Set, und das Dashboard hört auf `127.0.0.1:8788`.

## Du nutzt Caddy: Schild als Caddy-Distribution

Caddy bleibt dein Webserver. Schild ist eine Caddy-Distribution, also Caddy mit eingebautem WAF-Modul. Es lädt dein Caddyfile, hört auf denselben Ports und stellt Zertifikate aus wie Caddy. Du trägst zwei Dinge in dein Caddyfile ein, kopierst Caddys Zertifikate und wechselst dann den Dienst. Vorher prüft `schild ingress validate`, während Caddy noch läuft: ob dein Caddyfile lädt und jede Website mit Backend die Zeile für Schild hat, ob Schild in sein Datenverzeichnis schreiben kann, ob es die Kopie der Zertifikate lesen und schreiben kann und ob es in die Logdateien schreiben darf, die dein Caddyfile nennt. Deine Anwendung und die Ports prüft der Befehl nicht.

In den Befehlen unten heißt dein Caddy-Container `caddy` und sein Volume `caddy_data`. Das sind Beispielnamen. `docker ps` und `docker volume ls` zeigen, wie beides bei dir heißt.

### Die Zeilen im Caddyfile

Einmal, oben in der Datei, das Snippet:

```
(schild) {
	schild
}
```

Und in jeder Website, die an ein Backend weiterreicht (`reverse_proxy`, `php_fastcgi`), die Zeile `import schild`:

```
example.org {
	import schild
	reverse_proxy 127.0.0.1:3000
}
```

Schild schreibt dein Caddyfile nie selbst um. `schild init` und `schild ingress validate` nennen dir jede Website, in der die Zeile noch fehlt, und Schild startet nicht, solange eine Website mit Backend ohne sie bleibt. Websites, die nur Dateien ausliefern oder umleiten, brauchen die Zeile nicht.

Soll eine Website mit Backend bewusst ohne Schild laufen, schreibst du statt `import schild` die Zeile `schild off` in ihren Block. Schild prüft ihre Anfragen dann nicht. Wie das geht und wie du einer Website einen festen Namen gibst, steht unter [Websites im Caddyfile](02-betrieb.md#websites-im-caddyfile).

Dein laufender Caddy übernimmt die Änderung erst bei einem Reload oder Neustart. Lade ihn bis zum Wechsel nicht neu, denn Caddy kennt die Direktive `schild` nicht und würde die Datei ablehnen. Trag die Zeilen deshalb erst ein, wenn du direkt danach wechselst.

### Mit Docker

Das ist der Standardweg. Geh in den Ordner, in dem dein Caddyfile liegt, und lade die Start-Konfiguration von Schild. Sie heißt hier `schild.Caddyfile`, enthält die Einstellungen von Schild und bindet dein Caddyfile ein:

```bash
curl -fsSLo schild.Caddyfile https://raw.githubusercontent.com/deutschland-schild/schild/v0.1.0-alpha.19/gateway/deploy/quickstart/caddy/Caddyfile
```

Ändern musst du daran nur etwas, wenn dein Caddyfile mit globalen Optionen beginnt, einem Block `{ … }` ohne Namen davor. Caddy erlaubt davon nur einen. Setz dann den Block `schild { … }` aus `schild.Caddyfile` in deinen und lösch die globalen Optionen in `schild.Caddyfile`.

Lass Schild dein Caddyfile prüfen. Mit `--adapt-only` sieht der Befehl nur das Caddyfile an. Die Ausgabe zählt deine Websites auf und nennt die Zeilen, die noch fehlen. Trag sie ein und wiederhole den Befehl, bis die Ausgabe `result: PASS (Caddyfile)` meldet:

```bash
docker run --rm \
  -v "$PWD/schild.Caddyfile:/etc/schild/Caddyfile:ro" \
  -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" \
  ghcr.io/deutschland-schild/schild:0.1.0-alpha.19 ingress validate --adapt-only
```

Kopiere Caddys Zertifikate in ein eigenes Volume für Schild. `caddy_data` ist das Volume, das dein Caddy unter `/data` einbindet. Caddys Volume wird nur gelesen. Der zweite Befehl ist die ganze Prüfung, im selben Container, in dem Schild gleich läuft: Caddyfile, Datenverzeichnis, Kopie der Zertifikate und Dateirechte. Er muss mit `result: PASS` enden. Bei `result: REFUSE` nennt die Zeile darüber den Grund und den Befehl, der ihn behebt:

```bash
docker run --rm -v caddy_data:/from:ro -v schild-data:/to caddy:2 sh -c \
  'mkdir -p /to/caddy && cp -a /from/caddy/. /to/caddy/ && chmod 700 /to/caddy && chown -R 65532:65532 /to'
docker run --rm --read-only --cap-drop ALL \
  -v "$PWD/schild.Caddyfile:/etc/schild/Caddyfile:ro" \
  -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v schild-data:/var/lib/schild \
  ghcr.io/deutschland-schild/schild:0.1.0-alpha.19 ingress validate
```

Halte Caddy an und starte Schild auf denselben Ports:

```bash
docker stop caddy
docker run -d --name schild --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --add-host host.docker.internal:host-gateway \
  -p 80:80 -p 443:443 -p 127.0.0.1:8788:8788 -p 127.0.0.1:8789:8789 \
  -e SCHILD_DASHBOARD_ANY_INTERFACE=1 \
  -v "$PWD/schild.Caddyfile:/etc/schild/Caddyfile:ro" \
  -v "$PWD/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v schild-data:/var/lib/schild \
  ghcr.io/deutschland-schild/schild:0.1.0-alpha.19
docker exec schild schild dashboard setup-code
```

Die letzte Zeile zeigt den Einmal-Code für die erste Anmeldung im Dashboard. Er steht auch im Log, im Feld `setup_code`.

Worauf du achten solltest:

- Nennt dein Caddyfile andere Container beim Namen (`reverse_proxy app:3000`), muss Schild im selben Docker-Netz hängen wie vorher dein Caddy. Ergänze dafür `--network <name>`. Eine Anwendung direkt auf dem Server erreicht der Container unter `host.docker.internal`.
- Bindet dein Caddy weitere Ordner ein, etwa für statische Dateien, gib sie Schild genauso mit (`-v`).
- Der Container läuft ohne Root-Rechte (Benutzer 65532), mit schreibgeschütztem Dateisystem und ohne Sonderrechte. Die Ports 80 und 443 darf er trotzdem öffnen, weil Docker das in seinen eigenen Netzen jedem Benutzer erlaubt. Mit `--network host` gilt das nicht.
- Das `127.0.0.1` vor Port 8788 muss bleiben. Ohne es wäre das Dashboard aus dem Internet erreichbar. `SCHILD_DASHBOARD_ANY_INTERFACE=1` erlaubt dem Container, das Dashboard innen auf `0.0.0.0:8788` ohne TLS zu öffnen — nutze den Schalter nur, solange Port 8788 wie hier ausschließlich auf `127.0.0.1` des Hosts veröffentlicht ist (nie mit `--network host`).
- Port 443 ist nur für TCP veröffentlicht. Schild kündigt HTTP/3 in seinen Antworten weiter an (Header `alt-svc`), der UDP-Port dafür ist aber zu. Browser bleiben deshalb bei HTTP/2.

### Als Paket unter Debian und Ubuntu

Für einen Caddy aus dem Paket deiner Distribution, der als Dienst `caddy` läuft, auf Debian 12 und 13 oder Ubuntu 22.04 und 24.04. Schild hat ein eigenes apt-Repository unter `pkg.deutschland-schild.de`. Solange Schild in der Alpha ist, heißt der Kanal `alpha`. Der Kanal `stable` ist bis zur ersten stabilen Version leer.

Das Installationsskript richtet das Repository ein und installiert das Paket:

```bash
curl -fsSL https://pkg.deutschland-schild.de/install.sh | sudo sh -s -- alpha
```

Es führt genau drei Schritte aus. Wenn du kein Skript als `root` ausführen willst, kannst du sie direkt von Hand laufen lassen:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkg.deutschland-schild.de/key.asc | sudo tee /etc/apt/keyrings/schild.asc > /dev/null
sudo tee /etc/apt/sources.list.d/schild.sources > /dev/null <<EOF
Types: deb
URIs: https://pkg.deutschland-schild.de/apt
Suites: alpha
Components: main
Signed-By: /etc/apt/keyrings/schild.asc
EOF
sudo apt update && sudo apt install schild
```

Der Schlüssel gilt nur für dieses Repository. `gpg --show-keys /etc/apt/keyrings/schild.asc` zeigt seinen Fingerabdruck: `94F1 5614 C344 7110 9681 F548 1F0C 8FE2 5667 5B9E`.

Das Paket legt das Binary nach `/usr/bin/schild`, bringt beide systemd-Units und die Geodaten mit und legt den Benutzer `schild` an. Es startet nichts und ändert nichts an deinem Caddy. Ab hier sind es dieselben Schritte wie [beim Binary](#als-binary-mit-systemd), nur heißt der Befehl überall `schild` statt `/usr/local/bin/schild`:

```bash
sudo schild init --caddyfile /etc/caddy/Caddyfile
sudo nano /etc/caddy/Caddyfile
sudo mkdir -p /var/lib/schild/caddy
sudo cp -a /var/lib/caddy/.local/share/caddy/. /var/lib/schild/caddy/
sudo chown -R schild:schild /var/lib/schild/caddy
sudo -u schild schild ingress validate
```

Meldet die Prüfung `result: PASS`, wechselst du und lässt dir den Einmal-Code anzeigen:

```bash
sudo systemctl disable --now caddy && sudo systemctl enable --now schild
sudo schild dashboard setup-code
```

Was die einzelnen Schritte tun und worauf du achten solltest, steht im nächsten Abschnitt. Das Paket `caddy` bleibt installiert, es ist dein Weg zurück. Wie du Schild über apt aktualisierst, steht unter [Aktualisieren](02-betrieb.md#aktualisieren).

### Als Binary mit systemd

Für einen Caddy aus dem Paket deiner Distribution (apt, dnf), der als Dienst `caddy` läuft. Lade das Archiv und vergleiche die Prüfsumme:

```bash
VERSION=0.1.0-alpha.19
ARCH=amd64   # oder arm64
curl -fsSLO https://github.com/deutschland-schild/schild/releases/download/v$VERSION/schild_${VERSION}_linux_$ARCH.tar.gz
curl -fsSLO https://github.com/deutschland-schild/schild/releases/download/v$VERSION/checksums.txt
sha256sum -c --ignore-missing checksums.txt
```

Die letzte Zeile muss `OK` melden. Dann entpackst du das Archiv und legst Binary, Unit, Geodaten und Benutzer an:

```bash
tar -xzf schild_${VERSION}_linux_$ARCH.tar.gz
sudo install -m 0755 schild /usr/local/bin/schild
sudo install -m 0644 schild.service /etc/systemd/system/schild.service
sudo install -d /usr/share/schild/geo
sudo install -m 0644 geo/* /usr/share/schild/geo/
sudo useradd --system --home-dir /var/lib/schild --create-home --shell /usr/sbin/nologin schild
sudo systemctl daemon-reload
```

Die Geodaten braucht Schild für die Länderanzeige. Ohne sie läuft Schild auch, zeigt keine Länder und meldet im Dashboard, dass die Geodaten fehlen.

`schild init --caddyfile` liest dein Caddyfile und schreibt `/etc/schild/Caddyfile`. Darin stehen die Einstellungen von Schild, und es bindet dein Caddyfile ein. Der Befehl nennt dir die Zeilen, die in deinem Caddyfile noch fehlen, und die nächsten Schritte. Hat dein Caddyfile schon globale Optionen, sagt er dir, dass der Block `schild { … }` dorthin gehört. Trag die Zeilen ein:

```bash
sudo /usr/local/bin/schild init --caddyfile /etc/caddy/Caddyfile
sudo nano /etc/caddy/Caddyfile
```

Kopiere Caddys Zertifikate in Schilds Datenverzeichnis und starte die Prüfung als Benutzer `schild`. Caddy läuft dabei weiter. `schild init` nennt den Ordner, in dem es Caddys Zertifikate gefunden hat; beim Paket-Caddy ist es dieser:

```bash
sudo mkdir -p /var/lib/schild/caddy
sudo cp -a /var/lib/caddy/.local/share/caddy/. /var/lib/schild/caddy/
sudo chown -R schild:schild /var/lib/schild/caddy
sudo -u schild /usr/local/bin/schild ingress validate
```

Die Prüfung listet deine Websites auf, zeigt, wie viele Zertifikate Schild übernimmt, und endet mit `result: PASS`. Bei `result: REFUSE` solltest du noch nicht wechseln: Die Zeile darüber nennt Ursache, Auswirkung und den passenden Korrekturbefehl, zum Beispiel das `chown` für die Zertifikatskopie. Kann Schild sie nicht lesen, startet es nicht oder deine Websites antworten nicht; fehlen Schreibrechte, startet es zwar, kann Zertifikate später aber nicht erneuern. Bei `PASS with warnings` lies zuerst die Warnungen. Danach wechselst du den Dienst und lässt dir den Einmal-Code anzeigen:

```bash
sudo systemctl disable --now caddy && sudo systemctl enable --now schild
sudo /usr/local/bin/schild dashboard setup-code
```

Beim Wechsel gibt es einen kurzen Augenblick, in dem Port 443 nicht antwortet.

Worauf du achten solltest:

- Der Dienst läuft als Benutzer `schild`, nicht als `root`. Ports 80 und 443 darf er über genau ein Sonderrecht öffnen (`CAP_NET_BIND_SERVICE`), schreiben darf er nur nach `/var/lib/schild`.
- Schreibt dein Caddyfile Logdateien, etwa nach `/var/log/caddy`, gehören diese noch dem Benutzer `caddy`. Die Prüfung weist darauf hin und nennt den Befehl: `sudo chown -R schild /var/log/caddy`. Für den Weg zurück gibst du den Ordner wieder an `caddy`.
- Liegen die Logs woanders, etwa in `/var/log/my-sites`, reicht `chown` allein nicht: Die systemd-Unit erlaubt Schild nur Schreibzugriff auf `/var/lib/schild` und `/var/log/caddy`. Die Prüfung fragt systemd nach der Unit und lehnt ab, bis der Ordner dort steht. Mit `sudo systemctl edit schild` ergänzt du dafür `[Service]` und `ReadWritePaths=/var/log/my-sites` (beide Zeilen gibt die Prüfung passend zu deinem Pfad aus). Kann die Prüfung systemd als Benutzer `schild` nicht abfragen, warnt sie stattdessen und meldet `PASS with warnings`. Mit `sudo /usr/local/bin/schild ingress validate` siehst du dann, ob der Eintrag greift.
- **HTTP/3 (UDP 443):** Wie Caddy öffnet Schild Port 443 auch für UDP. HTTP/3 ignoriert derzeit aber das `read_body`-Timeout gegen langsame Request-Bodies (im Docker-Setup bleibt UDP 443 deshalb zu). Wenn du HTTP/3 wie im Container abschalten willst, ergänze in den globalen Optionen deines Caddyfiles `servers { protocols h1 h2 }`.
- Bindet dein Caddyfile PHP-FPM über einen Unix-Socket ein, muss der Benutzer `schild` ihn öffnen dürfen. Unter Debian und Ubuntu reicht meist `sudo usermod -aG www-data schild`.
- `schild init --caddyfile` kennt `--caddy-storage` für einen anderen Ordner mit Caddys Zertifikaten, `--node-name` für den Namen des Gateways im Dashboard und `--force`, um eine vorhandene Datei zu überschreiben.
- Findet `sudo` den Befehl `schild` nicht, fehlt `/usr/local/bin` in seinem Suchpfad. Dann schreibst du wie oben `/usr/local/bin/schild` aus.

### Mit Docker Compose

Für Setups, in denen dein Caddy als Container läuft. Die Compose-Datei beschreibt denselben Container wie der Weg mit Docker. Die Zertifikate kopiert sie selbst, und zwar erst im letzten Schritt, direkt vor dem Wechsel. Leg für Schild einen eigenen Ordner an:

```bash
mkdir schild && cd schild
curl -fsSLO https://raw.githubusercontent.com/deutschland-schild/schild/v0.1.0-alpha.19/gateway/deploy/quickstart/caddy/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/deutschland-schild/schild/v0.1.0-alpha.19/gateway/deploy/quickstart/caddy/Caddyfile
```

Das geladene `Caddyfile` enthält die Einstellungen von Schild und bindet deines ein. Beginnt deines mit globalen Optionen, einem Block `{ … }` ohne Namen davor, setzt du den Block `schild { … }` dort hinein und löschst die globalen Optionen im geladenen `Caddyfile`.

Trag in einer Datei `.env` ein, wo dein eigenes Caddyfile liegt und wie das Volume heißt, das dein Caddy unter `/data` einbindet (`docker volume ls` zeigt es):

```bash
cat > .env <<'EOF'
CADDYFILE=/pfad/zu/deinem/Caddyfile
CADDY_DATA_VOLUME=caddy_data
EOF
```

Lass Schild dein Caddyfile prüfen, trag die fehlenden Zeilen ein und wiederhole den Befehl, bis die Ausgabe `result: PASS (Caddyfile)` meldet. Mit `--no-deps` und `--adapt-only` sieht der Befehl nur das Caddyfile an und kopiert noch nichts:

```bash
docker compose run --rm --no-deps schild ingress validate --adapt-only
```

Der nächste Befehl kopiert Caddys Zertifikate in Schilds Volume und prüft alles zusammen: Caddyfile, Kopie und Dateirechte. Endet er mit `result: PASS`, hältst du deinen Caddy-Container an und startest Schild:

```bash
docker compose run --rm schild ingress validate
docker stop caddy
docker compose up -d
docker compose exec schild schild dashboard setup-code
```

Die Kopie entsteht einmal, beim ersten dieser Befehle, und wird danach nicht mehr überschrieben. Lass deshalb zwischen Prüfung und Wechsel keine Tage vergehen: Ein Zertifikat, das Caddy in der Zwischenzeit erneuert, käme bei Schild nicht mehr an. Schild würde es dann selbst erneuern.

Nennt dein Caddyfile andere Container beim Namen, trägst du deren Netz in `compose.yaml` ein. Die Stelle ist dort vorbereitet und auskommentiert.

### Als Modul im eigenen Caddy (`xcaddy`)

Wenn dein Caddy bereits eigene Plugins mitbringt (zum Beispiel einen anderen DNS-Provider als Hetzner) oder du nur ausgewählte Teile von Schild einbauen willst, baust du Schild mit [xcaddy](https://github.com/caddyserver/xcaddy) direkt in dein eigenes `caddy`-Binary ein. Anders als das fertige Binary `schild` registriert `gateway/caddyplugin` absichtlich keinen Hetzner-DNS-Provider (`dns.providers.hetzner`), damit du beliebige `--with github.com/caddy-dns/...`-Plugins ohne Konflikt dazubauen kannst.

**Fertige Profile bauen:**

```bash
go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest

# Alle Module (identisch zum fertigen Binary schild):
xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard

# Minimales WAF-Profil (Core + schild.limits + schild.storage + schild.waf):
xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/waf
```

- `caddyplugin/standard` enthält den Kern und alle Schild-Module.
- `caddyplugin/waf` enthält nur den Kern, `schild.limits`, `schild.storage` und `schild.waf` (OWASP CRS, CrowdSec Hub und eigene Regeln) ohne Dashboard, Cluster oder weitere optionale Module. Du kannst weitere Module per `--with` ergänzen.

**Einzelne Module selbst zusammenstellen:**

Der Kern (`gateway/caddyplugin`) allein startet nicht: Er verlangt immer `feature/hot_path/caddymodule` (`schild.limits`, der Anfragepfad) und `feature/storage/caddymodule` (`schild.storage` für `schild.db`). Nur mit diesen beiden Modulen reicht Caddy Anfragen durch, prüft sie aber noch nicht. Weitere Module nimmst du aus `gateway/feature/<name>/caddymodule` dazu (`caddy list-modules` zeigt, was im fertigen Binary steckt):

```bash
schild=github.com/deutschland-schild/schild/gateway
xcaddy build \
  --with $schild/caddyplugin \
  --with $schild/feature/storage/caddymodule \
  --with $schild/feature/hot_path/caddymodule \
  --with $schild/feature/waf/caddymodule
```

| Modulpfad (`gateway/feature/…/caddymodule`) | Modul-ID | Aufgabe |
| --- | --- | --- |
| `hot_path`, `storage` | `schild.limits`, `schild.storage` | **Pflicht:** Anfragepfad mit harten Grenzen (`http.handlers.schild`) und SQLite-Speicher (`schild.db`) |
| `waf` | `schild.waf` | WAF-Prüfung (OWASP CRS, CrowdSec Hub, eigene Regeln) |
| `behaviour`, `blocked_addresses`, `released_clients`, `jobs` | `schild.behaviour`, `schild.blocked_addresses`, … | Verhaltens-Szenarien, Rate-Limits, Wellen-Erkennung und Sperren |
| `allowlist`, `accesslock`, `humancheck` | `schild.allowlist`, `schild.accesslock`, `schild.humancheck` | Eigene IPs, Zugangsschutz / Wartungsmodus, Browser-Prüfung & Under Attack |
| `crawlers`, `bots`, `geo` | `schild.crawlers`, `schild.bots`, `schild.geo` | KI-Crawler-Steuerung, Bot-Katalog und Länderzuordnung (GeoIP) |
| `dashboard`, `settings_introspection` | `schild.dashboard`, `schild.settings_introspection` | Lokales Dashboard und Ansicht „Was gilt wo“ |
| `monitoring`, `events`, `metrics`, `audit_log` | `schild.monitoring`, `schild.events`, `schild.metrics`, `schild.audit_log` | Traffic-Zahlen, Ereignisse, `/metrics` (Prometheus) und Änderungsprotokoll |
| `agent_api`, `integration_api`, `export` | `schild.agent_api`, `schild.integration_api`, `schild.export` | Agent-API, Integration-API und Event-/Request-Export (OTLP/HTTP, NATS) |
| `cluster`, `certificates`, `server_check`, `dynamic_routes` | `schild.cluster`, `schild.certificates`, `schild.server_check`, `schild.dynamic_routes` | Cluster-Betrieb (braucht `--adapter schild`), Zertifikatsprüfungen, Server-Check, dynamische Routen |

Ein Build ohne ein Modul führt dessen Prüfungen nicht aus und warnt davor nicht (ohne `schild.accesslock` greift zum Beispiel eine gespeicherte Zugangssperre nicht). Einstellungen im Caddyfile für ein nicht eingebautes Modul lehnt Schild beim Start ab und nennt das Modul.

**Caddyfile und Betrieb:**

Die Schild-Einstellungen gehören in den globalen Block `schild { … }`, und jeder Site-Block mit Backend bekommt die Direktive `schild` (optional mit eigenem `name` und eigenen `waf`-Modi pro Website):

```caddyfile
{
	email you@example.org
	admin unix//var/lib/schild/caddy-admin.sock|0600
	schild {
		node_name web-1
		data_dir /var/lib/schild
	}
}

shop.example.org {
	schild {
		name shop
		waf {
			crs detect
		}
	}
	reverse_proxy 127.0.0.1:3000
}
```

- **Eigenes Caddyfile vs. `--adapter schild`:** Startest du normal mit `caddy run --config /etc/caddy/Caddyfile`, zählen alle Sites ohne `name` gemeinsam als `default`, benannte Sites bekommen eigene Zahlen, Regeln und Sperren. Startest du mit `caddy run --config /etc/caddy/Caddyfile --adapter schild`, prüft Schild wie bei `schild run` zusätzlich, dass jedes Backend hinter `schild` liegt, erkennt Websites automatisch, legt Zertifikate ins Datenverzeichnis und setzt den Admin-Socket selbst. Das Datenverzeichnis muss vor dem ersten Start mit `--adapter schild` existieren. Für `schild.cluster` ist `--adapter schild` Pflicht.
- **Hinter einem Proxy:** Setz in `servers` neben `trusted_proxies` auch `trusted_proxies_strict`, sonst übernimmt Caddy die erste vom Client gesendete Adresse aus dem Header.
- **Host-Befehle und Reload:** Jedes eingebaute Modul bringt seine Befehle auch ins eigene `caddy`-Binary mit (`caddy allow`, `caddy lock`, `caddy token`, `caddy rules`, `caddy dashboard`, …). Sie sprechen die laufende Instanz über Caddys Admin-API an. Die Admin-API nimmt solche Aufrufe nur über einen Unix-Socket an (`admin unix//pfad/caddy-admin.sock|0600`), nie über den TCP-Standardport `localhost:2019`. Ein `caddy reload` übernimmt geänderte Einstellungen inklusive WAF-Moduswechsel zwischen `detect` und `block` ohne Neustart; ein Wechsel der aktiven Module oder neustartpflichtiger Einstellungen wird abgelehnt.

Ausführliche Details, Tests und ein Beispiel für eigene Go-Module stehen in [gateway/caddyplugin/README.md](../../gateway/caddyplugin/README.md).

### Was sich mit dem Wechsel ändert

Ab dem Wechsel ist Schild dein Webserver. Es nimmt jede Anfrage an, mit deinem Caddyfile und deinen Zertifikaten, und reicht sie an deine Anwendung weiter. Das Core Rule Set, deine eigenen Regeln sowie die drei Schutz-Limits für Login, Passwort-Reset und XML-RPC sperren von Anfang an. Die vier Standard-Szenarien lernen 14 Tage mit, bevor sie sperren; die übrigen Limits und die Regeln aus dem CrowdSec Hub schreiben erst nur mit, was sie gesperrt hätten. Abgelehnt werden außerdem Anfragen, die sich gar nicht prüfen lassen, etwa ein viel zu großer Body. Das sind die [harten Grenzen](01-funktionen.md#harte-grenzen).

Anders als hinter einem Webserver gibt es hier niemanden, der einspringt: Läuft Schild nicht, sind deine Websites nicht erreichbar, bis Schild oder Caddy wieder läuft. Halte den Weg zurück deshalb bereit.

Zertifikate, die bald ablaufen, erneuert jetzt Schild, in seinem eigenen Speicher. Caddys Speicher bleibt auf dem Stand vom Wechsel.

### Zurück zu Caddy

1. Setz im Caddyfile im Snippet `(schild)` ein `#` vor die Zeile `schild`. Caddy kennt sie nicht und startet sonst nicht. Die Zeilen `import schild` können bleiben, das Snippet ist dann leer. Stehen noch andere `schild`-Zeilen in der Datei, etwa `schild off` oder der Block `schild { … }` in den globalen Optionen, kommt auch vor sie ein `#`.
2. Hast du für Schild einen Log-Ordner umgestellt, gib ihn wieder Caddy: `sudo chown -R caddy /var/log/caddy`.
3. Wechsle zurück zu deinem bisherigen Caddy: `sudo systemctl disable --now schild && sudo systemctl enable --now caddy`, `docker rm -f schild && docker start caddy` oder `docker compose down && docker start caddy`.
4. Sieh nach, ob Caddy läuft: `systemctl is-active caddy` oder `docker ps --filter name=caddy`. `docker start` meldet auch dann keinen Fehler, wenn Caddy sich gleich wieder beendet, weil das `#` fehlt. `docker logs caddy` zeigt in dem Fall den Grund.

Caddy startet mit seinen eigenen Zertifikaten, die Schild nie angefasst hat. Ist eines davon in der Zwischenzeit abgelaufen, holt Caddy sich beim Start ein neues.

## Du nutzt nginx, Apache oder einen Load Balancer: Schild dahinter

Schild läuft als Proxy auf Port 8080 und reicht an deine Anwendung weiter. Solange dein Webserver nicht auf Port 8080 zeigt, sieht Schild keine einzige Anfrage, und für deine Besucher:innen ändert sich nichts.

### Dahinter mit Docker

Lade die Start-Konfiguration:

```bash
curl -fsSLO https://raw.githubusercontent.com/deutschland-schild/schild/v0.1.0-alpha.19/gateway/deploy/quickstart/Caddyfile
```

Trag im `Caddyfile` ganz unten bei `reverse_proxy` die Adresse deiner Anwendung ein. Läuft sie direkt auf dem Server, erreicht der Container sie unter `host.docker.internal:<port>`. Läuft sie in einem Container im selben Docker-Netz, nimmst du deren Namen, zum Beispiel `app:3000`.

```bash
docker run -d --name schild --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --add-host host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8788:8788 -p 127.0.0.1:8789:8789 \
  -e SCHILD_DASHBOARD_ANY_INTERFACE=1 \
  -v "$PWD/Caddyfile:/etc/schild/Caddyfile:ro" \
  -v schild-data:/var/lib/schild \
  ghcr.io/deutschland-schild/schild:0.1.0-alpha.19
docker exec schild schild dashboard setup-code
```

Die letzte Zeile zeigt den Einmal-Code für die erste Anmeldung im Dashboard. Er steht auch im Log, im Feld `setup_code`. Der Container läuft ohne Root-Rechte, mit schreibgeschütztem Dateisystem und ohne Sonderrechte. Schreiben kann er nur in sein Daten-Volume.

Das `127.0.0.1` vor den drei Ports muss bleiben. Ohne es wären das Dashboard und die Agent-API aus dem Internet erreichbar, und an Port 8080 könnte jeder an deinem Webserver vorbei eine falsche Absenderadresse behaupten. Dein Webserver auf dem Server erreicht Schild unter `127.0.0.1:8080`.

### Dahinter als Paket unter Debian und Ubuntu

Installiere das Paket wie [oben](#als-paket-unter-debian-und-ubuntu). Dann schreibt `schild init` die Start-Konfiguration. Statt `3000` schreibst du den Port, auf dem deine Anwendung lauscht:

```bash
sudo schild init --upstream http://127.0.0.1:3000
sudo systemctl enable --now schild
sudo schild dashboard setup-code
```

### Dahinter als Binary mit systemd

Archiv laden, prüfen und entpacken wie [oben](#als-binary-mit-systemd). Dann schreibt `schild init` eine Start-Konfiguration: Schild vor einer Anwendung. Statt `3000` schreibst du den Port, auf dem deine Anwendung lauscht. Danach startest du den Dienst und lässt dir den Einmal-Code anzeigen:

```bash
sudo /usr/local/bin/schild init --upstream http://127.0.0.1:3000
sudo systemctl enable --now schild
sudo /usr/local/bin/schild dashboard setup-code
```

`schild init` kennt außerdem `--config` für einen anderen Ort der Datei, `--node-name` für den Namen des Gateways im Dashboard und `--force`, um eine vorhandene Datei zu überschreiben. `--upstream` und `--caddyfile` schließen sich aus. Der Dienst läuft als Benutzer `schild` und darf nur nach `/var/lib/schild` schreiben. Schild lauscht auf `127.0.0.1:8080`, nur dein Webserver auf demselben Server erreicht es.

### Dahinter mit Docker Compose

Es ist derselbe Container mit denselben Einstellungen, beschrieben in einer `compose.yaml`:

```bash
mkdir schild && cd schild
curl -fsSLO https://raw.githubusercontent.com/deutschland-schild/schild/v0.1.0-alpha.19/gateway/deploy/quickstart/compose.yaml
curl -fsSLO https://raw.githubusercontent.com/deutschland-schild/schild/v0.1.0-alpha.19/gateway/deploy/quickstart/Caddyfile
```

Trag wie beim Weg mit Docker im `Caddyfile` die Adresse deiner Anwendung ein, dann:

```bash
docker compose up -d
docker compose exec schild schild dashboard setup-code
```

### Traffic über Schild leiten

Lass deinen Webserver an Port 8080 weitergeben statt direkt an die Anwendung. Ab dann sieht Schild Anfragen und sperrt bekannte Angriffe. Alles andere reicht es an deine Anwendung durch.

Mit **nginx** ersetzt du in der Website das bisherige `proxy_pass`:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Mit **Apache** (Module `proxy` und `proxy_http`):

```apache
ProxyPreserveHost On
ProxyPass        / http://127.0.0.1:8080/
ProxyPassReverse / http://127.0.0.1:8080/
```

Apache setzt `X-Forwarded-For` selbst. Danach `sudo nginx -t && sudo systemctl reload nginx` oder `sudo apachectl configtest && sudo systemctl reload apache2`.

Fällt Schild aus, antwortet dein Webserver mit diesen Zeilen mit 502. Soll nginx dann direkt an die Anwendung weiterreichen, nimm die Vorlage [nginx-front.conf](../../gateway/deploy/nginx-front.conf); sie erklärt auch, warum das nur bei einem Absturz geschieht und nie bei einer Zeitüberschreitung.

Läuft Schild in Docker, oder steht ein Load Balancer oder Cloudflare vor deinem Webserver, lies [Echte Adresse der Besucher:innen](02-betrieb.md#echte-adresse-der-besucherinnen). Sonst sieht Schild alle als eine Adresse. Betreibst du mehrere Gateways hinter einem Load Balancer als Cluster, steht unter [Was der Loadbalancer braucht](03-cluster.md#was-der-loadbalancer-braucht), wie du ihn einstellst.

Schild prüft nur, was über Schild kommt. Deine Anwendung darf deshalb von außen nicht direkt erreichbar sein, auch nicht über IPv6: Lass sie auf `127.0.0.1` lauschen, oder sperr ihren Port in der Firewall für IPv4 und IPv6. Das gilt genauso, wenn Schild als dein Caddy läuft. Der [Server-Check](01-funktionen.md#server-check) meldet, wenn die Firewall nur IPv4 filtert.

## Erste Schritte

1. **Dashboard öffnen.** Es hört nur auf dem Server selbst. Von deinem Rechner baust du einen SSH-Tunnel auf: `ssh -N -L 8788:127.0.0.1:8788 du@dein-server`. Dann öffnest du `http://127.0.0.1:8788` im Browser.
2. **Passwort setzen.** Beim ersten Aufruf fragt das Dashboard nach dem Einmal-Code. Ein Standardpasswort gibt es nicht. Solange noch kein Passwort gesetzt ist, zeigt `schild dashboard setup-code` den Code noch einmal an (mit systemd mit `sudo`, mit Docker über `docker exec schild …` oder `docker compose exec schild …`). Er steht auch im Log im Feld `setup_code`. Hast du später das Passwort vergessen, setzt `schild dashboard reset-password` den Zugang zurück und gibt einen neuen Code aus.
3. **Eigene Adresse freischalten:** in einer SSH-Sitzung auf dem Server mit `sudo schild allow "${SSH_CONNECTION%% *}"`. Die Variable enthält die Adresse, von der deine SSH-Verbindung kommt. Bist du direkt als root angemeldet, reicht `schild allow --mine`. Hinter `sudo` findet `--mine` die Adresse nicht, weil `sudo` die Variable nicht weitergibt. Mit Docker: `docker exec schild schild allow <deine-adresse>`, denn im Container kennt Schild deine SSH-Verbindung nicht.
4. **Nachsehen, ob Traffic ankommt.** Als Caddy-Distribution zeigt das Dashboard sofort Anfragen. Hinter nginx, Apache oder einem Load Balancer erst, wenn dein Webserver [an Port 8080 weitergibt](#traffic-über-schild-leiten).
5. **Ereignisse prüfen.** Unter „Ereignisse“ siehst du, was gestoppt und was nur erkannt wurde, unter „Sperren“, welche Adressen gerade gesperrt sind. Fehlalarme löst du mit einer [Ausnahme](01-funktionen.md#ausnahmen). Bei einer empfindlichen Anwendung stellst du das Core Rule Set vorher für ein paar Tage auf „erkennen“, unter „Regeln“.
6. **Server-Check einrichten.** Ein Befehl auf dem Server, dann zeigt das Dashboard unter „Server“ ausstehende Updates, offene Ports, Firewall, SSH, Zertifikate und Logs: [Server-Check einrichten](02-betrieb.md#server-check-einrichten).
7. **Mehr sperren.** Den CrowdSec Hub und die Limits, die ab Werk nur mitzählen, stellst du einzeln um, siehe [Was sperrt](02-betrieb.md#was-sperrt). Die Szenarien stehen ab Werk auf der Empfehlung: Vier sperren, „Aggressives Abrufen“ erkennt nur. Sie sperren erst nach 14 Tagen Lernzeit ab dem ersten Start.
8. **Deinen KI-Agenten anbinden.** Über die Agent-API liest der Coding-Agent deiner Website mit, testet Anfragen gegen die Regeln und legt Ausnahmen an. Sie ist ab Werk an und antwortet erst, wenn du auf dem Server ein Token angelegt hast: [Agent-API einrichten](02-betrieb.md#agent-api-einrichten).

### Was Schild mit deinem Traffic macht

Schild reicht jede Anfrage an deine Anwendung durch, die keine Regel auf „sperren“ trifft. Was nur erkennt, zählt mit, was es gesperrt hätte. Ab Werk sind das die Limits für Suche, Kontaktformulare und schreibende API-Aufrufe, die Regeln aus dem CrowdSec Hub und das Szenario „Aggressives Abrufen“. Abgelehnt werden außerdem Anfragen, die sich gar nicht prüfen lassen, etwa ein viel zu großer Body. Das sind die [harten Grenzen](01-funktionen.md#harte-grenzen).

Auch im Modus „Erkennen“ steht Schild nicht neben dem Traffic, sondern jede Anfrage läuft durch Schild hindurch. Wenn du es als Caddy-Distribution betreibst, hängt die Erreichbarkeit deiner Websites von Schild ab.

## Wieder raus

- **Schild als Caddy-Distribution:** ein `#` ins Caddyfile, dann zurück zu deinem bisherigen Caddy wechseln. Die Schritte stehen unter [Zurück zu Caddy](#zurück-zu-caddy).
- **Schild hinter deinem Webserver:** Zeig mit deinem Webserver wieder direkt auf deine Anwendung und stoppe Schild: `docker rm -f schild`, `sudo systemctl disable --now schild` oder `docker compose down`.

Das Paket entfernst du danach mit `sudo apt remove schild`. `/etc/schild` und `/var/lib/schild` bleiben dabei liegen, `sudo apt purge schild` löscht auch sie.

Mehr unter [In einer Minute wieder raus](02-betrieb.md#in-einer-minute-wieder-raus).

## Wie es weitergeht

- [Betrieb](02-betrieb.md): die zwei Arten des Einbaus, was sperrt, Regeln, aktualisieren, Daten und Befehle.
- [Funktionen](01-funktionen.md): was das Gateway prüft und wie es selbst abgesichert ist.
