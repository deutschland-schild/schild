---
short: Betrieb
description: "Einbauen als Caddy-Distribution oder hinter nginx, beobachten und einschalten, aktualisieren, die Agent-API, Schalter und Regeln einstellen, den Server-Check einrichten, was bei einem Ausfall passiert, der Weg zurück in einer Minute, welche Daten wo bleiben, Befehle und bekannte Grenzen."
---

# Schild Gateway betreiben

**Status:** Alpha · Stand 24.12.2026 · technische Quelle: [gateway/README.md](../../gateway/README.md)

**Kurz:**

- Wie du Schild installierst, steht unter [Installieren](00-installieren.md). Diese Seite beginnt danach.
- Schild ist eine Caddy-Distribution: Caddy mit eingebautem WAF-Modul. Entweder wechselst du von deinem Caddy darauf, dann ist Schild selbst der Webserver, mit deinem Caddyfile und deinen Zertifikaten. Oder es läuft hinter deinem Webserver (nginx, Apache) oder Load Balancer.
- Jede Regelquelle, jedes Szenario und jedes Limit hat seinen eigenen Schalter. Ab Werk sperren das Core Rule Set, deine eigenen Regeln, die drei Schutz-Limits für Login, Passwort-Reset und XML-RPC sowie vier der fünf Szenarien (nach 14 Tagen Lernzeit). Alles andere zählt nur mit.
- Hinter einem Webserver läuft deine Website bei einem Ausfall von Schild weiter, wenn dein Webserver bei einer abgelehnten Verbindung direkt an die Anwendung weiterreicht – unsere Vorlagen (nginx, Caddy) machen das; ohne sie antwortet er mit 502. Nutzt du Schild als Caddy-Distribution, ist sie nicht erreichbar, bis Schild oder dein bisheriger Caddy wieder läuft. Der Weg zurück dauert in beiden Fällen eine Minute.
- Aus deinem Traffic verlässt nichts den Server. Das Gateway schickt nichts an Labs oder Relays.

## Zwei Arten, Schild einzubauen

| | Als Caddy-Distribution | Hinter deinem Webserver |
| --- | --- | --- |
| Aufbau | Internet → Schild mit deinem Caddyfile → Anwendung | Internet → nginx, Apache oder Load Balancer (TLS) → Schild → Anwendung |
| Zertifikate | macht Schild wie Caddy (ACME). Es startet mit einer Kopie von Caddys Zertifikaten, es wird nichts neu ausgestellt | macht dein Webserver |
| Ab wann Schild Traffic sieht | ab dem Wechsel, den ganzen | sobald dein Webserver an Schild weitergibt |
| Wenn Schild ausfällt | Websites nicht erreichbar, bis Schild oder Caddy wieder läuft | mit unserer [nginx-Vorlage](../../gateway/deploy/nginx-front.conf) schickt nginx direkt an die Anwendung, sonst antwortet dein Webserver mit 502 |
| Gut für | Server und Container-Setups mit Caddy, der Standardweg | bestehende Server mit nginx, Apache oder einem Load Balancer |

**Als Caddy-Distribution** lädt Schild ein eigenes Caddyfile mit seinen Einstellungen, das deines einbindet, und hört auf denselben Ports. Oben in deine Datei kommt einmal das Snippet `(schild)`, in jede Website mit Backend die Zeile `import schild`. `schild init --caddyfile` und `schild ingress validate` nennen dir die Websites, in denen sie fehlt, und Schild startet erst, wenn jede Website mit Backend sie hat. Soll eine Website mit Absicht ohne Schild laufen, steht in ihrem Block `schild off` ([Websites im Caddyfile](#websites-im-caddyfile)). Dein Caddyfile schreibt Schild nie selbst um. Die Zertifikate kopierst du vor dem Wechsel aus Caddys Speicher nach `/var/lib/schild/caddy`. Caddys eigener Speicher bleibt unverändert, damit der Weg zurück jederzeit geht. Die Schritte stehen unter [Du nutzt Caddy: Schild als Caddy-Distribution](00-installieren.md#du-nutzt-caddy-schild-als-caddy-distribution).

**Hinter deinem Webserver** leitet nginx, Apache oder ein Caddy, den du behalten willst, an Schild (Port 8080) weiter, Schild an deine Anwendung. Die kurzen Konfigurationen stehen unter [Traffic über Schild leiten](00-installieren.md#traffic-über-schild-leiten). Vollständige Vorlagen, die bei einem Ausfall von Schild direkt an die Anwendung weiterreichen, liegen im Repository: [nginx-front.conf](../../gateway/deploy/nginx-front.conf) und [Caddyfile.front](../../gateway/deploy/Caddyfile.front). `schild front` ist ein kleiner mitgelieferter Front-Proxy, falls du keinen hast.

### Echte Adresse der Besucher:innen

Steht etwas vor Schild, ein Webserver, ein Load Balancer oder Cloudflare, sieht Schild zuerst nur dessen Adresse. Die echte Adresse steht im Header `X-Forwarded-For`. Schild glaubt diesem Header nur, wenn die Anfrage von einer Adresse kommt, die im Caddyfile unter `trusted_proxies` steht. Das ist eine Option von Caddy in den globalen Optionen. Ohne sie vertraut Schild keinem Proxy.

Stimmt die Liste nicht, zählen alle Besucher:innen als eine Adresse: die deines Proxys. Statistiken zeigen dann nur diese eine Adresse, und Szenarien sperren niemanden, weil Schild private Adressen nie sperrt. Du merkst es an zwei Stellen: Unter „Zugriffe“ stehen fast alle Anfragen mit derselben Adresse, und unter „Einstellungen › Allgemein“ steht der Hinweis „Schild sieht nur die Adresse deines Proxys“.

| Was vor Schild steht | Was du einträgst |
| --- | --- |
| nginx oder Apache auf demselben Server, Schild ohne Docker | `127.0.0.1/32 ::1/128`, so schreibt es `schild init --upstream` schon in die Datei |
| nginx oder Apache auf dem Server, Schild im Docker-Container | die Docker-Netze: `127.0.0.1/32 ::1/128 172.16.0.0/12 192.168.0.0/16`, so steht es schon im Caddyfile des Quickstarts. Veröffentliche Port 8080 dann nur auf `127.0.0.1` |
| ein Load Balancer oder Proxy auf einem anderen Rechner | dessen Adresse oder sein privates Netz, etwa `10.0.1.0/24` |
| Cloudflare | zusätzlich die Adressbereiche von Cloudflare (<https://www.cloudflare.com/ips/>), und nginx hängt die Adresse an, statt sie zu ersetzen: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` |

```caddyfile
{
	servers {
		trusted_proxies static 127.0.0.1/32 ::1/128 172.16.0.0/12 192.168.0.0/16
	}
}
```

Schild braucht die Adressen selbst, deshalb nimmt es hier nur `static` an. Hast du mehrere `servers`-Blöcke mit `trusted_proxies`, müssen überall dieselben Adressen stehen. Steht die echte Adresse in einem anderen Header, nennst du ihn darunter mit `client_ip_headers`, zum Beispiel `client_ip_headers CF-Connecting-IP`.

Trag nie ein ganzes Netz wie `0.0.0.0/0` ein: Dann könnte jede Anfrage eine beliebige Adresse behaupten, auch die eines Unbeteiligten, der dann gesperrt würde. Schild ignoriert so eine Liste und meldet das im Dashboard. Schild liest `X-Forwarded-For` von rechts: Was ein Client selbst in den Header schreibt, steht links und zählt nicht.

Dieselbe Option sorgt dafür, dass auch deine Anwendung die echte Adresse bekommt. Eine Änderung gilt nach `schild reload`.

## Konfiguration und Dashboard

### Konfiguration ändern

Schild hat eine Konfigurationsdatei: das Caddyfile `/etc/schild/Caddyfile`. Darin stehen drei Dinge:

- **Optionen von Caddy** in den globalen Optionen, zum Beispiel `servers`, `email` oder `storage`.
- **Einstellungen von Schild** im Block `schild` der globalen Optionen.
- **Deine Websites.** Als Caddy-Distribution bindet die Datei dafür dein bisheriges Caddyfile mit `import` ein.

```caddyfile
{
	servers {
		trusted_proxies static 127.0.0.1/32 ::1/128
	}
	schild {
		node_name web-1
		dashboard {
			allowed_hosts schild.example.org
		}
	}
}

shop.example {
	schild
	reverse_proxy 127.0.0.1:3000
}
```

Caddy erlaubt nur einen Block mit globalen Optionen, und er muss am Anfang stehen. Hat dein eingebundenes Caddyfile schon einen, setzt du den Block `schild { … }` dort hinein und löschst die globalen Optionen in `/etc/schild/Caddyfile`. Der `import` bleibt.

Nach einer Änderung prüfst du die Datei und lädst sie im laufenden Betrieb neu:

```bash
schild preflight
sudo schild reload
```

Beide Befehle lesen `/etc/schild/Caddyfile`. Liegt deine Datei woanders, setz `SCHILD_CONFIG` oder häng `--config DATEI` an. Einen falschen Wert oder einen unbekannten Schlüssel nennt `schild preflight` mit Namen.

Mit Docker Compose stellst du `docker compose exec schild` vor beide Befehle und lässt `sudo` weg. Zähler, Datenbank und Dashboard laufen dabei weiter. Schlägt der Reload fehl, bleibt alles, wie es war.

Manche Einstellungen liest Schild nur beim Start. Hast du so eine geändert, lehnt `schild reload` die ganze Datei ab und nennt sie. Dann startest du Schild neu (`sudo systemctl restart schild` oder `docker compose restart`).

Hast du in der systemd-Unit eigene Umgebungsvariablen gesetzt, etwa `SCHILD_DATA_DIR`, nimm `sudo systemctl reload schild`. Ein `schild reload` von Hand kennt sie nicht. Eigene Regeln lädt `schild rules sync local` ohne Neustart neu.

### Caddyfile und Dashboard

Viele Einstellungen kannst du im Caddyfile oder im Dashboard machen. Was im Caddyfile steht, ist fest: Das Dashboard zeigt den Wert und sagt, dass er dort steht, ändern kannst du ihn nur in der Datei. Was du im Caddyfile weglässt, stellst du im Dashboard ein. Das gilt sofort und bleibt bei Reload und Neustart erhalten.

Willst du im Caddyfile festhalten, dass eine Einstellung im Dashboard gemacht wird, schreibst du `dashboard` als Wert. Das wirkt genauso wie eine weggelassene Zeile:

```caddyfile
{
	schild {
		waf {
			crs {
				mode dashboard
				paranoia_level 2
			}
		}
	}
}
```

Hier wählst du im Dashboard, ob das Core Rule Set sperrt, die Strenge steht fest. Nimmst du eine Zeile wieder aus der Datei, gilt der Wert, der zuletzt im Dashboard eingestellt war, sonst der Standard.

### Nachsehen, was gilt

Unter „Einstellungen › Was gilt wo“ zeigt das Dashboard jede Einstellung mit ihrem Wert und woher er kommt: aus dem Caddyfile, aus dem Dashboard oder als Standard ab Werk. Dort stehen auch deine Websites und die Optionen von Caddy.

Im Caddyfile können Geheimnisse stehen, zum Beispiel ein Token für DNS. Deshalb zeigt Schild außerhalb von `schild { … }` nur bekannte Angaben wie Hosts, Ports, Ziele von `reverse_proxy` und Zeiten. Bei allem anderen steht „Wert verborgen“. Von einer URL siehst du nur Protokoll, Host und Port. Eine Umgebungsvariable als `{$NAME}` hat Caddy an dieser Stelle schon durch ihren Wert ersetzt. Für Geheimnisse nimmst du besser `{env.NAME}`, wo die Einstellung das kann.

Im Cluster vergleicht die Seite alle Server: [Unterschiede im Cluster finden](03-cluster.md#unterschiede-finden).

### Einstellungen der Module

Dashboard, Regeln, Agent-API, Cluster und viele andere Teile von Schild sind Module. Jedes hat einen eigenen Block in `schild { … }`. Reichen dir die Werte ab Werk, lässt du den Block weg: Das Modul läuft trotzdem. Jede einzelne Einstellung mit Bedeutung und Wert ab Werk findest du unter [Alle Einstellungen im Caddyfile](05-caddyfile.md).

| Block | Was du dort einstellst | Eine Änderung gilt nach |
| --- | --- | --- |
| `agent_api` | [Agent-API](#agent-api-einrichten) | Reload |
| `allowlist` | [eigene Adressen](#eigene-adressen-eintragen) | Reload |
| `audit_log` | [Protokoll](#protokoll-wer-was-geändert-hat) | Reload, `output` Neustart |
| `behaviour` | [Szenarien, Limits und verteilte Angriffe](01-funktionen.md#szenarien-und-limits) | Reload |
| `bots` | wie Schild Crawler überprüft | Reload |
| `cluster` | [Cluster](03-cluster.md) | Neustart |
| `dashboard` | [Adresse, Namen und Zertifikat des Dashboards](#dashboard-von-außen-erreichen) | Reload |
| `export` | [Export von Ereignissen und Anfragen](#ereignisse-und-anfragen-exportieren-otlp-und-nats) | Reload |
| `geo` | [Geodatenbank](#geodatenbank-wählen) | Reload |
| `limits` | Grenzen für Anfragen und Verbindungen, Warteseite | Neustart, `waiting_page` und `expose_server_headers` Reload |
| `integration_api` | [Integration-API](04-integration-api.md) | Reload |
| `metrics` | [Adresse der Metriken](#monitoring-und-alarme) | Reload |
| `monitoring` | Kennzahlen und die Liste der Anfragen | Neustart |
| `server_check` | [Server-Check](#server-check-einrichten) | Reload |
| `storage` | wie lange Ereignisse bleiben | Reload, `keep_raw_ips` und `keep_events` Neustart |
| `waf` | [Regeln](#regeln-einstellen) | Neustart, `mode` zwischen `detect` und `block` Reload |

Vier Einstellungen gehören dem Gateway selbst und stehen direkt in `schild { … }`. Sie gelten nach einem Neustart:

| Schlüssel | Bedeutung |
| --- | --- |
| `node_name` | Name dieses Gateways im Dashboard und in den Logs. Ohne ihn nimmt Schild den ersten Teil des Hostnamens |
| `data_dir` | Datenverzeichnis. Fehlt die Angabe, gilt die Umgebungsvariable `SCHILD_DATA_DIR`, sonst `/var/lib/schild` |
| `health` | [eigener Port für die Prüfung eines Load Balancers](03-cluster.md#was-der-loadbalancer-braucht), ab Werk aus |
| `profile` | `production` (Standard) oder [`test`](#was-sperrt) |

In dieser Anleitung steht der Name des Moduls vor dem Schlüssel: `dashboard.allowed_hosts` ist die Zeile `allowed_hosts` im Block `dashboard`. Die Adresse, auf der ein Modul hört, steht direkt hinter seinem Namen (`dashboard 127.0.0.1:8788`). Wir nennen sie `dashboard.listen`.

So schreibst du Werte:

- **Schalter:** `on` oder `off`, zum Beispiel `auto_update off`. Einen ganzen Block schaltest du mit `off` hinter seinem Namen aus, zum Beispiel `agent_api off`. Steht der Block da, ist er an.
- **Listen:** alle Werte hintereinander in einer Zeile, zum Beispiel `allowed_hosts a.example b.example`.
- **Einträge mit mehreren Angaben:** ein Block je Eintrag, wie bei [eigenen Adressen](#eigene-adressen-eintragen).
- **Text mit Leerzeichen:** in Anführungszeichen.

Im Bridge-Netz von Docker hören Dashboard und Agent-API ab Werk nur im Container selbst. Damit die Ports auf dem Server ankommen, stehen in den Vorlagen für Docker diese beiden Einträge:

```caddyfile
dashboard 0.0.0.0:8788
agent_api 0.0.0.0:8789
```

Für das Dashboard gehört `SCHILD_DASHBOARD_ANY_INTERFACE=1` dazu (siehe [Dashboard von außen erreichen](#dashboard-von-außen-erreichen)). Veröffentliche beide Ports nur auf `127.0.0.1` des Servers.

### Eigene Adressen eintragen

Eigene Adressen schaltest du im Dashboard oder mit `schild allow` frei. Einträge aus dem Dashboard oder von `schild allow` kannst du im Dashboard unter „Eigene IPs“ auch nachträglich bearbeiten (Adresse, Bezeichnung, Umfang, Ausblenden und Gültigkeit). Sollen Adressen fest in der Konfiguration stehen, trägst du sie beim Modul `allowlist` ein:

```caddyfile
allowlist {
	entry 203.0.113.42 {
		label "Büro"
		level no_block
		expires never
	}
	entry 198.51.100.0/24 {
		label "Agentur"
		level no_block
		expires 2027-03-31T00:00:00Z
	}
	entry home.example.net {
		label "Homeoffice"
		level no_block
		expires never
	}
}
```

- Hinter `entry` steht eine IP-Adresse, ein Netz oder ein DynDNS-Name.
- `label`, `level` und `expires` sind Pflicht. `expires` ist `never` oder eine Zeit in UTC.
- `no_block` prüft weiter und sperrt nie. Mit `bypass_waf` prüft Schild Anfragen von dieser Adresse gar nicht. Zusammen mit `bypass_waf` blendet `quiet on` diese Adresse zusätzlich aus den Ereignissen (samt Stundenzählern), der Anfragen-Liste (Dashboard und Integration-API) und den Traffic-Zahlen aus, etwa für Monitoring-Pings. Harte Limits und Vorfälle bleiben erfasst.
- Die Einträge gelten für alle Websites, zusätzlich zu denen aus dem Dashboard und von `schild allow`. Möglich sind höchstens 1024.

### Geodatenbank wählen

Ab Werk nutzt Schild die mitgelieferte Datenbank DB-IP Lite. Mit einem eigenen Token lädt es stattdessen die Datenbank von IPinfo oder MaxMind:

```caddyfile
geo {
	provider ipinfo
	token_file /etc/schild/ipinfo.token
	auto_update_interval 1d
}
```

- `provider` ist `dbip` (Standard), `ipinfo` oder `maxmind`. `token_file`, `databases` und `auto_update_interval` gehen nur mit den beiden letzten.
- `auto_update_interval` ist der Abstand der Downloads, höchstens `7d`.
- Das Token steht in einer eigenen Datei, die nur der Benutzer `schild` lesen kann. Für MaxMind steht darin `<Konto-ID>:<Lizenzschlüssel>`. Ohne `token_file` nimmt Schild die Umgebungsvariable `SCHILD_GEO_TOKEN`.
- `database_file` nennt eine Datenbank, die du selbst ablegst (Standard: `/var/lib/schild/geo/geo.mmdb`).

Schild schlägt jede Adresse auf deinem Server nach. An den Anbieter geht nur der Abruf der Datenbank.

### Websites im Caddyfile

Läuft Schild als Caddy-Distribution, ist jeder Block mit Backend eine Website. In seinem Block steht, ob Schild sie prüft:

| Im Block | Was es bewirkt |
| --- | --- |
| `schild` | Schild prüft die Anfragen dieser Website |
| `schild { name intranet }` | dasselbe, und die Website heißt immer `intranet` |
| `schild { label "Der Laden" }` | dasselbe, und das Dashboard zeigt die Website als „Der Laden“ |
| `schild off` | die Website läuft mit Absicht ohne Schild |

Mit Snippets oben in der Datei reicht in jedem Block eine Zeile:

```caddyfile
(schild) {
	schild
}

(schild_name) {
	schild {
		name {args[0]}
	}
}

(schild_off) {
	schild off
}

shop.example, www.shop.example {
	import schild
	reverse_proxy 127.0.0.1:3000
}

intern.example {
	import schild_name intranet
	reverse_proxy 127.0.0.1:3001
}

status.example {
	import schild_off
	reverse_proxy 127.0.0.1:3002
}
```

Du kannst die Direktiven auch direkt in den Block schreiben. Mit Snippets geht der [Weg zurück zu Caddy](#in-einer-minute-wieder-raus) schneller, weil du dafür nur oben in der Datei etwas auskommentierst.

Fehlt in einem Block mit Backend beides, `schild` und `schild off`, lehnt Schild das Caddyfile beim Start und beim Reload ab und nennt den Block. `schild ingress validate` zeigt es dir vorher. Ein Block, der nur Dateien ausliefert, darf ohne die Zeile bleiben. Der Befehl warnt dann, und mit `schild off` ist die Warnung weg.

**Ohne Schild.** Bei `schild off` prüft, zählt und protokolliert Schild keine Anfrage dieser Website. Regeln, Limits, Sperren und Zugriffsschutz wirken dort nicht, und das Dashboard zeigt sie ohne Zahlen. `schild off` gilt immer für den ganzen Block mit seinem `handle_errors`. Steht es nur in einem Teil des Blocks, mit einem Matcher oder neben `schild`, lehnt Schild das Caddyfile ab.

**Der Name einer Website.** Ohne `name` heißt eine Website wie der erste Host ihres Blocks. An diesem Namen hängen:

- Zugriffsschutz und Wartungsmodus,
- Browser-Prüfung und Crawler-Regeln,
- die Rechte von Portal-Schlüsseln der [Integration-API](04-integration-api.md) und die Adressen, die ein Portal nur für diese Website gesperrt oder freigegeben hat,
- die Zahlen im Dashboard.

Stellst du in einem Block ohne `name` einen anderen Host nach vorne, ist er für Schild eine neue Website. Nichts aus der Liste geht mit. Gesperrte Adressen, die für das ganze Gateway gelten, bleiben gesperrt. Ist der Zugriffsschutz oder der Wartungsmodus an, lehnt Schild so einen Reload ab. Bei einem Neustart prüft es das nicht: Die Website ist danach offen, bis du den Schutz unter dem neuen Namen wieder einschaltest.

Willst du die Hosts eines Blocks ändern, gib ihm dabei seinen bisherigen Namen, zum Beispiel mit `import schild_name shop.example`. Dann bleibt er dieselbe Website, egal welche Hosts er hat.

Ein Name besteht aus Kleinbuchstaben, Ziffern, Bindestrichen und Punkten. `default` ist vergeben. Mehrere Blöcke mit demselben Namen sind eine Website. Blöcke ohne `name`, die sich einen Host teilen, sind es auch.

**Der Anzeigename.** Mit `label` zeigt das Dashboard einen anderen Text als den Namen. Du kannst ihn jederzeit ändern, auch bei aktivem Zugriffsschutz: Alles aus der Liste oben hängt am `name` und bleibt. Das passt, wenn eine Website eine neue Hauptadresse bekommt:

```caddyfile
neu.example, shop.example {
	schild {
		name shop.example
		label neu.example
	}
	reverse_proxy 127.0.0.1:3000
}
```

Ein `label` hat höchstens 100 Zeichen. Text mit Leerzeichen gehört in Anführungszeichen. In einem Block gibt es nur ein `label`. Hat eine Website mehrere Blöcke, gilt das erste in der Datei.

Mit `name` können zwei Websites denselben Host haben, etwa auf verschiedenen Ports. Ein Block ohne Host wie `:8080` braucht dann auch einen `name`, sonst lehnt Schild das Caddyfile ab. Er ist damit eine eigene Website, und der Zugriffsschutz der beiden anderen gilt dort nicht.

### Caddyfile ändern

Als Caddy-Distribution lädt Schild ein geändertes Caddyfile im laufenden Betrieb neu:

```bash
schild ingress validate
sudo schild reload
```

Nimm zum Prüfen `schild ingress validate` und nicht Caddys eigenen Befehl `schild validate`. Der legt schon beim Prüfen Dateien an: die Logdateien aus deinem Caddyfile und bei `tls internal` die interne Zertifizierungsstelle im Zertifikatsspeicher. Führst du ihn vor dem ersten Start mit `sudo` aus, gehören sie root, und Schild kann sie danach nicht lesen oder beschreiben. `schild ingress validate` legt keine davon an.

Mit Docker Compose stellst du `docker compose exec schild` davor und lässt `sudo` weg. Neue Websites, Backends, Header und TLS-Einstellungen gelten sofort. Laufende Anfragen werden noch mit dem bisherigen Caddyfile zu Ende bedient; Sperren, Zähler und der Lernstand bleiben erhalten.

Lehnt Schild das neue Caddyfile ab, läuft das alte weiter und der Befehl nennt den Grund. Neben den normalen Startprüfungen weist ein Reload folgende Änderungen ab:

- **Ein anderer Zertifikatsspeicher:** Dafür ist ein Neustart von Schild nötig. Andere Ports und Listen-Adressen übernimmt der Reload.
- **Ein Port fällt weg, den eine Website aus `/api/v0/routes` noch braucht:** Der Befehl nennt die Website. Startest du Schild mit so einem Caddyfile neu, läuft es ohne diese Website und nennt sie im Log.
- **Änderungen an einer Website mit aktivem Zugriffsschutz oder Wartungsmodus:** Solange dieser Schutz aktiv ist, müssen alle Blöcke unverändert bleiben, die einen Namen der Website bedienen. Dazu gehören:
  - die Blöcke der Website selbst (Adressen und Inhalt),
  - jeder Block, der einen Hostnamen mit ihr teilt (etwa `*.example.de` neben `intern.example.de` oder ein einzelner Host unter ihrem Wildcard-Host),
  - jeder Block ohne Hostnamen (und bei einer Website ohne Hostnamen sämtliche Blöcke),
  - jede benannte Route (`&(name)`), die einer dieser Blöcke per `invoke` aufruft,
  - die `servers`-Einstellungen (zum Beispiel `trusted_proxies`, `client_ip_headers`, `protocols` und `strict_sni_host`),
  - die TLS-Einstellungen für ihre Namen (`tls` inkl. `client_auth`, `auto_https` und globale TLS-Optionen),
  - `http_port`, `https_port` und `pki` in den globalen Optionen,
  - ob der Port TLS verwendet (die erste TLS-Website auf einem `http://`-Port aktiviert TLS für den gesamten Port),
  - die Reihenfolge von Websites, die sich einen Namen teilen (ein neuer Block davor verschiebt die Zuordnung).

  Auch neue Blöcke dieser Art werden abgelehnt, damit keine Änderung versehentlich einen Namen aus dem Zugriffsschutz oder Wartungsmodus herausnimmt. Schild lehnt dabei bewusst streng ab. Andere Websites kannst du wie gewohnt ändern, auch mit eigenem Zertifikat oder eigenen TLS-Einstellungen. Wenn du einen der gesperrten Blöcke anpassen willst, beende vorher den Schutz.

  Zwei Dinge prüft Schild beim Reload nicht:

  - **Den Inhalt externer Dateien, die im Caddyfile nur per Pfad stehen** (etwa eine CA-Datei hinter `trust_pool file` oder Zertifikatsdateien hinter `tls cert.pem key.pem`). Caddy liest sie bei jedem Reload neu; Änderungen daran wirken nach dem Reload auch für Websites mit aktivem Schutz. Dasselbe gilt, wenn das Zertifikat einer anderen Website auch einen Hostnamen der gesperrten Website abdeckt.
  - **Die Caddy-Regel, dass Host und SNI übereinstimmen müssen.** Caddy aktiviert sie für einen Port, sobald dort eine Website Client-Zertifikate verlangt, und schaltet sie wieder ab, wenn die letzte wegfällt. Verlangt die gesperrte Website selbst Client-Zertifikate, bleibt die Regel aktiv.

Wichtige Details zum Reload:

- Ein Reload dauert mindestens eine halbe Sekunde, damit das alte Caddyfile bereits angenommene Verbindungen noch verarbeiten kann.
- Was mit offenen WebSockets und laufenden Downloads geschieht, steht unter [Offene Verbindungen bei Reload und Stopp](#offene-verbindungen-bei-reload-und-stopp).
- `schild reload --force` lädt auch ein unverändertes Caddyfile neu. Das brauchst du nach dem Tausch einer Zertifikats-, Schlüssel- oder Token-Datei, auf die das Caddyfile verweist.
- Browser-Prüfung und Crawler-Regeln hängen am [Namen einer Website](#websites-im-caddyfile). Gibt es einen Namen nach dem Reload nicht mehr, gelten seine Einstellungen für keine Website. Schild lädt das Caddyfile trotzdem und schreibt eine Warnung mit dem Namen ins Log.
- `schild reload` übernimmt die Einstellungen von Schild und deine Websites zusammen ([Konfiguration ändern](#konfiguration-ändern)). Lehnt es eine Einstellung ab, bleibt das ganze alte Caddyfile aktiv.
- Websites, die ein Programm über `/api/v0/routes` angelegt hat, liegen in `schild.db` und laufen beim Reload ohne Unterbrechung weiter. Schild hängt sie bei jedem Start und Reload an dein Caddyfile an und ändert deine Datei dabei nicht. Sie laufen immer mit Schild: Einen Aufruf mit `schild: false` lehnt es mit 400 ab. Eine Website ohne Schild trägst du selbst mit `schild off` ins Caddyfile ein.
- Führt ein Reload zu einer geänderten Konfiguration, erscheint ein Eintrag im [Protokoll](#protokoll-wer-was-geändert-hat) mit dem Zeitpunkt und `config:caddyfile` als Auslöser. Das gilt auch, wenn sich nur eine per `import` eingebundene Datei geändert hat. Wer den Befehl ausgeführt hat, steht nicht darin. Reine Kommentar-Änderungen erzeugen keinen Eintrag, und der Inhalt des Caddyfiles wird nicht protokolliert.
- Wenn du das Caddyfile als einzelne Datei in einen Container einbindest, bekommt der Container manche Editor-Änderungen (neu schreiben und umbenennen) nicht mit. Binde deshalb den gesamten Ordner ein, wenn du ohne Neustart neu laden willst.
- Schild führt ab Werk für 32 Websites eigene Kennzahlen (`monitoring.websites.max_tracked`, einstellbar bis `4096`). Eine entfernte Website behält ihren Platz bis zum nächsten Start; sind alle Plätze belegt, zählt eine neue Website bis dahin unter „Weitere Websites“.

### Offene Verbindungen bei Reload und Stopp

**WebSockets nach einem Reload.** Ein offener WebSocket läuft nach einem Reload noch bis zu 5 Minuten weiter. Als Reload zählt auch, wenn ein Programm eine Website über `/api/v0/routes` anlegt, ändert oder löscht. Eine andere Zeit legst du mit `stream_close_delay` in `reverse_proxy` fest:

```caddyfile
shop.example {
	import schild
	reverse_proxy 127.0.0.1:3000 {
		stream_close_delay 1m
	}
}
```

Eine `0` behandelt Schild wie keine Angabe, es bleibt also bei 5 Minuten. Sollen WebSockets beim Reload sofort enden, schreibst du `1ms`.

Bis er endet, gilt für einen offenen WebSocket das alte Caddyfile. Nimmst du eine Website heraus oder stellst du sie von `schild off` auf `schild` um, trennt der Reload ihre offenen WebSockets nicht sofort. Auch ein neuer Zugriffsschutz gilt erst für neue Verbindungen. Mit einem Neustart von Schild enden alle. Wie viele WebSockets noch mit dem alten Caddyfile laufen, zeigt die Metrik `schild_streams_on_replaced_config` ([Monitoring und Alarme](#monitoring-und-alarme)).

**Laufende Anfragen nach einem Reload.** Über HTTP/1.1 und HTTP/2 laufen sie mit dem alten Caddyfile zu Ende, auch ein langer Download. Über HTTP/3 haben sie noch 30 Sekunden, danach brechen sie ab. Die 5 Minuten für WebSockets gelten über HTTP/3 nicht.

**Schild stoppen.** Beim Stoppen und beim Neustart wartet Schild höchstens 30 Sekunden auf laufende Anfragen, dann endet es. Offene WebSockets halten es nicht auf. Docker wartet von sich aus nur 10 Sekunden. Gib ihm mit `docker stop -t 90 schild` oder in `compose.yaml` mit `stop_grace_period: 90s` mehr Zeit, unsere Vorlagen haben die Zeile schon.

Als Caddy-Distribution änderst du die 30 Sekunden mit `grace_period` in den globalen Optionen deines Caddyfiles, für das Stoppen und für HTTP/3 zugleich. Auch hier zählt eine `0` wie keine Angabe, und `1ms` beendet Anfragen sofort. Im [Cluster](03-cluster.md#einen-server-geplant-anhalten) kommt vor dem Stoppen noch `shutdown_delay` dazu.

### Zertifikate über Hetzner DNS

Let's Encrypt prüft normalerweise über Port 80 oder 443, ob dir eine Domain gehört. Für ein Wildcard-Zertifikat wie `*.example.org` und für Namen, die von außen nicht erreichbar sind, geht das nur über einen DNS-Eintrag. Liegt die Zone bei Hetzner (Hetzner Console, Cloud-API), setzt Schild diesen Eintrag selbst und löscht ihn danach wieder. Das Modul ist eingebaut und tut nichts, solange es nicht im Caddyfile steht.

1. **Eigenes Projekt:** Leg in der Hetzner Console ein Projekt nur dafür an. Ein API-Token gilt für das ganze Projekt. Liegen dort auch Server, reicht das Token auch für sie.
2. **Eigene Zone:** Leg in diesem Projekt eine Zone nur für die Prüfungen an, zum Beispiel `acme.example.net`. In der Zone deiner Website verweist ein CNAME darauf. Die Website-Zone muss dann nicht bei Hetzner liegen:

   ```text
   _acme-challenge.example.org.  CNAME  _acme-challenge.acme.example.net.
   ```

3. **Token:** Erstell im Projekt ein API-Token mit Lesen und Schreiben. Leg es in eine Datei, die nur der Benutzer `schild` lesen kann:

   ```bash
   sudo install -o schild -g schild -m 0400 /dev/null /etc/schild/hetzner.token
   sudo nano /etc/schild/hetzner.token
   ```

4. **Caddyfile:**

   ```caddyfile
   *.example.org {
   	tls {
   		dns hetzner {file./etc/schild/hetzner.token}
   		dns_challenge_override_domain _acme-challenge.acme.example.net
   		propagation_delay 30s
   	}
   	import schild
   	reverse_proxy 127.0.0.1:3000
   }
   ```

5. **Prüfen:** `sudo -u schild schild ingress validate` warnt bei einem fehlenden, leeren oder nicht lesbaren Token. Ob Hetzner es annimmt, zeigt erst die erste Ausstellung.

Liegt die Zone deiner Website selbst in dem Projekt, lässt du den CNAME und die Zeile `dns_challenge_override_domain` weg. Wer das Token hat, kann dann aber alle Einträge dieser Zone ändern. Auch mit der eigenen Zone kann jemand mit dem Token Zertifikate für die Namen holen, die dorthin verweisen.

Fehlt das Token beim Start, startet Schild trotzdem, meldet den Fehler im Log und liefert die vorhandenen Zertifikate aus. Neue und erneuerte gibt es erst, wenn du das Token ergänzt und Schild neu gestartet oder `schild reload --force` ausgeführt hast. Bei einem Reload ist ein fehlendes Token eine Warnung des Befehls, und das neue Caddyfile gilt trotzdem. Im [Cluster](03-cluster.md) braucht jeder Server die Token-Datei.

Getestet ist die Ausstellung gegen einen Nachbau der Hetzner-API und eine Test-Zertifizierungsstelle, noch nicht gegen Hetzner selbst.

### Dashboard von außen erreichen

Ab Werk hört das Dashboard auf `127.0.0.1:8788` und ist damit nur auf dem Server selbst erreichbar. Der einfachste Weg hinein ist der SSH-Tunnel aus den [ersten Schritten](00-installieren.md#erste-schritte). Über Loopback spricht das Dashboard weiter Klartext-HTTP. Für einen Container im Bridge-Netz mit `dashboard.listen` auf `0.0.0.0:8788` ohne TLS musst du `SCHILD_DASHBOARD_ANY_INTERFACE=1` setzen — das gilt innerhalb wie außerhalb eines Containers und ist nur dann gedacht, wenn der Port ausschließlich auf `127.0.0.1` des Hosts veröffentlicht ist (`127.0.0.1:8788:8788`, nie mit `network_mode: host`). Mit dem Schalter warnt Schild beim Start, dass das Dashboard im Klartext auf jeder Adresse hört.

Willst du das Dashboard direkt über eine VPN-Adresse erreichen, legst du `dashboard.listen` auf diese Adresse und gibst unter `dashboard.tls` Zertifikat und Schlüssel an. Beides steht [beim Modul `dashboard`](#einstellungen-der-module). Ohne `dashboard.tls` startet Schild auf einer Adresse außerhalb von Loopback nicht. Der Listener spricht nur TLS 1.3 und setzt beim Sitzungs-Cookie `Secure`. Schild holt für diesen Port kein eigenes Zertifikat; nach einem Tausch der Dateien startest du Schild neu.

```caddyfile
dashboard 10.8.0.1:8788 {
	allowed_hosts schild.vpn.example
	tls /etc/schild/dashboard.crt /etc/schild/dashboard.key
}
```

Alternativ lässt du `dashboard.listen` auf `127.0.0.1:8788`, stellst einen eigenen Proxy mit TLS davor und beschränkst den Zugang dort, zum Beispiel auf dein VPN. Lass den Proxy nur HTTPS anbieten oder HTTP auf HTTPS umleiten, sonst geht dein Passwort im Klartext über die Leitung.

Das Dashboard prüft bei jeder Anfrage, unter welchem Namen es angesprochen wird (den `Host`-Header). Das schützt vor DNS-Rebinding: Eine fremde Webseite kann deinen Browser sonst dazu bringen, das Dashboard unter ihrem eigenen Namen abzufragen. Ohne Eintrag antwortet das Dashboard unter `localhost`, unter jeder IP-Adresse (`127.0.0.1`, die Adresse im VPN) und unter dem Host aus `dashboard.listen`. Für den SSH-Tunnel und den Aufruf über eine IP-Adresse musst du also nichts einstellen.

Einen DNS-Namen musst du beim Modul `dashboard` erlauben, egal ob er von deinem Proxy, aus dem VPN oder aus `/etc/hosts` kommt. Sonst antwortet das Dashboard mit 403 und nennt den fehlenden Eintrag:

```caddyfile
dashboard {
	allowed_hosts schild.example.org
}
```

Die Namen stehen ohne Port, ohne `https://` und ohne Platzhalter (`*`), höchstens 32. Groß- und Kleinschreibung ist egal. Jeder Name gilt nur für sich, Subdomains trägst du einzeln ein. Die Änderung gilt nach einem [Reload](#konfiguration-ändern).

## Aktualisieren

Schild aktualisiert sich nie von allein. Was sich geändert hat, steht bei jedem [Release](https://github.com/deutschland-schild/schild/releases).

- **Docker Compose:** die Versionsnummer des Images in `compose.yaml` ändern, dann `docker compose pull && docker compose up -d`.
- **Paket:** `sudo apt update && sudo apt install schild`, dann `sudo systemctl restart schild`. apt tauscht nur die Dateien. Den Neustart machst du selbst, bis dahin läuft die alte Version weiter: Als Caddy-Distribution ist Schild dein Webserver, und ein Neustart ist ein kurzer Moment ohne Antwort auf Port 443. Auch `sudo apt upgrade` nimmt Schild mit. Die automatischen Sicherheitsupdates von Debian und Ubuntu (`unattended-upgrades`) fassen in ihrer Standardeinstellung nur Pakete der Distribution an, Schild also nicht.
- **Binary:** das neue Archiv laden und prüfen wie bei der Installation, dann `sudo install -m 0755 schild /usr/local/bin/schild`, die Geodaten (`sudo install -m 0644 geo/* /usr/share/schild/geo/`) und bei Änderungen die Unit-Dateien (`sudo install -m 0644 schild.service /etc/systemd/system/schild.service` und ggf. `schild-firewall.service`, danach `sudo systemctl daemon-reload`) aktualisieren und `sudo systemctl restart schild` ausführen.

Hast du mit Docker den [Server-Check eingerichtet](#server-check-einrichten), liegt eine Kopie des Binarys auf dem Server. Hol sie nach dem Update neu: `docker cp schild:/usr/local/bin/schild /tmp/schild && sudo /tmp/schild check install`. Bei Paket und Binary prüft der Check von selbst mit der neuen Version.

Läuft der Server in einem [Cluster](03-cluster.md), aktualisierst du die Server nacheinander. Ein Server nimmt sich mit `schild cluster drain` selbst aus dem Traffic, bevor er stoppt; `systemctl restart schild` und `docker compose up -d` tun dasselbe. Das dauert in der Vorgabe bis zu 45 Sekunden und das Herunterfahren dazu. Die mitgelieferte systemd-Unit wartet deshalb 90 Sekunden, unter Docker Compose setzt du beim Dienst `schild` die Zeile `stop_grace_period: 90s`. Die Schritte stehen unter [Einen Server geplant anhalten](03-cluster.md#einen-server-geplant-anhalten). Ein Cluster braucht außerdem gleiche Uhren auf allen Servern, also eine Zeitsynchronisation wie chrony oder systemd-timesyncd.

Passwort, freigeschaltete Adressen, Ausnahmen und Einstellungen liegen in `schild.db` im Datenverzeichnis und bleiben bei einem Update erhalten. Dein Caddyfile fasst Schild nicht an.

Braucht eine neue Version ein anderes Format der Datenbank, stellt Schild sie beim Start selbst um. Das macht nur `schild run`, also der Neustart des Dienstes oder Containers. Vorher legt Schild eine Sicherungskopie neben die Datenbank: `schild.db.backup-v<N>`, `<N>` ist die Nummer des alten Formats. Dafür muss ungefähr so viel Platz frei sein, wie die Datenbank groß ist. Klappt die Kopie oder die Umstellung nicht, bleibt die Datenbank unverändert, Schild startet nicht und nennt im Log den Grund. Es bleibt immer nur die Kopie des letzten Updates liegen. Die Nummer kann bei zwei Updates gleich sein, dann ersetzt die neue Kopie die alte.

In zwei Fällen startet Schild nicht und schreibt nichts:

- **Die Datenbank ist neuer als das Programm**, zum Beispiel nach dem Zurückwechseln auf eine ältere Version. Starte wieder die neuere Version. Willst du bei der älteren bleiben, halte Schild an und kopiere die Sicherung zurück (`schild.db.backup-v<N>` über `schild.db`). Was seit dem Update dazukam, fehlt dann.
- **Die Datenbank stammt aus einem Entwicklungsstand vor `0.1.0-alpha.1`.** Die Meldung nennt die Datei. Schieb sie weg, Schild legt beim nächsten Start eine neue an und zeigt einen neuen Einmal-Code.

Befehle wie `schild allow` oder `schild token` stellen die Datenbank nie um. Treffen sie nach einem Update auf eine Datenbank im alten Format, bitten sie dich, Schild erst neu zu starten.

Die Zugriffsliste und die Zahlen für die Diagramme (`metrics.db`) liegen in eigenen Dateien. Ändert sich ihr Format, beginnen sie leer. Einstellungen stehen dort keine.

### Von 0.1.0-alpha.17 oder älter aktualisieren

Version 0.1.0-alpha.18 ändert zwei Dinge, die du vor dem Neustart erledigst: Die Konfiguration steht in einem Caddyfile, `schild.yaml` gibt es nicht mehr. Und Schild startet mit der Befehlszeile von Caddy. Schild übersetzt weder die alte Datei noch die alten Aufrufe. Wie du die Datei umstellst, steht unter [Einstellungen aus schild.yaml umziehen](#einstellungen-aus-schildyaml-umziehen).

Sieh auch nach, wie Schild bei dir startet:

- **Paket oder Image, ohne eigenen Startbefehl:** Am Aufruf musst du nichts ändern. Unit und Image bringen den neuen mit.
- **Binary:** Die Unit liegt als Kopie unter `/etc/systemd/system/schild.service`. Installiere sie diesmal auf jeden Fall zusammen mit dem Binary neu, wie [oben](#aktualisieren) beschrieben.
- **Eigene Unit, eigenes Drop-in mit `ExecStart`, eigener Container-Befehl oder `command:` in der Compose-Datei:** Stell den Aufruf nach dieser Tabelle um.

| Bisher | Jetzt |
| --- | --- |
| `schild run` | bleibt |
| `schild run -config DATEI` | `schild run --config DATEI`, mit zwei Strichen, `DATEI` ist jetzt ein Caddyfile |
| `schild run -data ORDNER` | `data_dir ORDNER` in `schild { … }` |
| `schild run -check` | `schild preflight` |
| `schild ingress reload` | `schild reload` |
| `schild ingress load DATEI` | Caddyfile schreiben, dann `schild reload` |
| `/etc/schild/schild.yaml` | `/etc/schild/Caddyfile` ([Einstellungen umziehen](#einstellungen-aus-schildyaml-umziehen)) |
| `ingress.unprotected_sites` in `schild.yaml` | `schild off` im Block der Website ([Websites ohne Schild umstellen](#caddyfile-logs-und-plugin)) |
| Websites aus `/api/v0/routes` in `routes.json` | in `schild.db`, du legst sie [neu an](#caddyfile-logs-und-plugin) |
| Neustart nach einer Änderung an `schild.yaml` | `schild reload`, ein Neustart nur für Einstellungen, die der Befehl ablehnt ([Konfiguration ändern](#konfiguration-ändern)) |
| Socket `control/schild.sock` im Datenverzeichnis | Socket `caddy-admin.sock` im Datenverzeichnis |
| Log auf `stdout` | Log von Caddy auf `stderr`, Feld `logger` mit dem Wert `schild` |

In der Unit steht dann:

```ini
ExecStart=/usr/local/bin/schild run --config /etc/schild/Caddyfile
ExecReload=/usr/local/bin/schild reload --config /etc/schild/Caddyfile
```

Beim Paket heißt das Programm `/usr/bin/schild`. In einem Drop-in steht vor der neuen Zeile `ExecStart=` eine leere, die den alten Aufruf löscht.

#### Einstellungen aus dem Dashboard prüfen

In dieser Version heißen viele Einstellungen anders. Was du vorher im Dashboard geändert hast, steht in `schild.db` noch mit den alten Wörtern, und Schild übersetzt sie nicht. Eine solche Änderung gilt nach dem Update nicht mehr. Bis du sie neu speicherst, zählen dein Caddyfile und die Vorgaben.

Sieh deshalb nach dem Update im Dashboard nach:

- die Regel-Repositorys mit Schalter, Strenge und Sperrschwelle
- die Szenarien, Limits und Wellen mit ihren Schwellen
- wie lange Schild Daten aufbewahrt

Betreibst du einen Cluster, lies vorher [Cluster von 0.1.0-alpha.17 oder älter aktualisieren](03-cluster.md#von-010-alpha17-oder-älter-aktualisieren).

#### Einstellungen aus schild.yaml umziehen

So gehst du vor:

1. Installiere die neue Version, aber starte Schild noch nicht neu.
2. Schreib das neue Caddyfile. Läuft Schild als Caddy-Distribution, nimmst du `sudo schild init --caddyfile /etc/caddy/Caddyfile`, hinter einem Webserver `sudo schild init --upstream http://127.0.0.1:3000`. Mit Docker lädst du die neue Vorlage wie bei der [Installation](00-installieren.md) und änderst in deinem Startbefehl oder in `compose.yaml` die Zeile, die `schild.yaml` einbindet.
3. Übertrag deine Werte nach der Tabelle in das neue Caddyfile. Was ein Wert ab Werk war, lässt du weg.
4. Prüfe die Datei mit `schild preflight` und starte Schild neu. Die alte `schild.yaml` kannst du danach löschen.

| Bisher in `schild.yaml` | Jetzt im Caddyfile |
| --- | --- |
| `node_name`, `profile` | dieselben Schlüssel in `schild { … }` |
| `storage.path` | `data_dir` in `schild { … }` |
| `listen.health` | `health` in `schild { … }` |
| `listen.proxy`, `upstream.url` | eine Website mit `reverse_proxy`, zum Beispiel `http://:8080` |
| `upstream.timeout_ms` | `response_header_timeout` in `reverse_proxy` unter `transport http` |
| `ingress.caddyfile` | `import /etc/caddy/Caddyfile` |
| `ingress.storage` | Option `storage file_system ORDNER` von Caddy; ohne sie `caddy` im Datenverzeichnis |
| `ingress.trusted_proxies`, `ingress.client_ip_headers` | Optionen von Caddy in `servers { … }` ([Echte Adresse](#echte-adresse-der-besucherinnen)) |
| `ingress.unprotected_sites` | `schild off` im Block der Website |
| `ingress.expose_server_headers` | `limits.expose_server_headers` |
| `websites.<name>.rules` | `waf` im [Block der Website](#ein-repository-für-eine-einzelne-website-einstellen) |
| `waf.request_body_limit_bytes`, `waf.raw_body_limit_bytes` | `limits.request_body_limit`, `limits.raw_body_limit`, mit Einheit: `12.5MiB` |
| `waf.body`, `waf.requests`, `waf.connections` | dieselben Schlüssel in `limits`. In `body` heißt `max_in_flight_bytes` jetzt `max_in_flight_size`, `max_waiting_bytes…` heißt `max_waiting_size…` |
| `waf.eval_timeout_ms`, `waf.queue_wait_ms` | `waf.eval_timeout`, `waf.queue_wait`, mit Einheit: `1s`, `100ms` |
| `waf.max_concurrent_evals` | derselbe Schlüssel |
| `waiting_page.enabled` | `limits.waiting_page`, `on` oder `off` |
| `rules.crs`, `rules.crowdsec`, `rules.local` | `waf.crs`, `waf.crowdsec`, `waf.local`. `state` heißt dort `mode`, `crowdsec.interval_s` heißt `auto_update_interval`, `crowdsec.settling_s` heißt `settling` |
| `listen.dashboard` | `dashboard.listen` |
| `listen.metrics` | `metrics.listen` |
| `retention` | `storage`: `raw_ip_days`, `events_days` und `summaries_days` heißen `keep_raw_ips`, `keep_events` und `keep_summaries` (`14d`), `max_size_mb` heißt `max_size` (`100MiB`) |
| `audit` | `audit_log`. `keep_days: 365` heißt `keep 365d`, `stream` heißt `output stdout` oder `output file PFAD` |
| `agent_api`, `integration_api` | derselbe Name |
| `host_check` | `server_check` |
| `allowlist` (eine Liste) | `allowlist`, je Eintrag ein Block `entry ADRESSE` |
| `behaviour` | derselbe Name. Je Szenario, Limit und Erkennung ein eigener Block, siehe [Szenarien und Limits](01-funktionen.md#szenarien-und-limits). `window_s: 60` und `per: 1m` heißen `window 1m`, `site` heißt `website`, bei Wellen heißt `respond` jetzt `block` |
| `bots` | derselbe Name. `ranges_fetch` heißt `auto_update` |
| `geo` | derselbe Name. `db_path` heißt `database_file`, `database` heißt `databases`, `refresh_hours: 24` heißt `auto_update_interval 24h` |
| `cluster` | derselbe Name. `name` und `name_from_host` entfallen, es gilt `node_name`. `drain.delay_s: 15` und `drain.grace_s: 30` sind die Optionen `shutdown_delay 15s` und `grace_period 30s` von Caddy |
| `dashboard`, `export`, `monitoring` | derselbe Name |
| `mode`, `config_version`, `upstream.site_hosts` | entfallen. Zu `mode` siehe [Was sperrt](#was-sperrt) |

Aus dieser `schild.yaml`

```yaml
config_version: 0
node_name: web-1
upstream:
  url: "http://127.0.0.1:3000"
listen:
  dashboard: "127.0.0.1:9788"
agent_api:
  enabled: false
rules:
  crs:
    state: detect
```

wird dieses Caddyfile:

```caddyfile
{
	auto_https off
	servers {
		trusted_proxies static 127.0.0.1/32 ::1/128
	}
	schild {
		node_name web-1
		dashboard 127.0.0.1:9788
		agent_api off
		waf {
			crs {
				mode detect
			}
		}
	}
}

http://:8080 {
	bind 127.0.0.1
	schild
	reverse_proxy 127.0.0.1:3000
}
```

Achte auf zwei Unterschiede:

- **Vertraute Proxys stehen immer in der Datei.** Bisher vertraute Schild `127.0.0.1` und `::1` von selbst. Fehlt `trusted_proxies` hinter einem Webserver, zählen alle Besucher:innen als eine Adresse. `schild init --upstream` schreibt die Zeile.
- **Das Caddyfile geht vor.** Ein Wert in der Datei lässt sich im Dashboard nicht mehr ändern. Lass weg, was du im Dashboard einstellen willst ([Caddyfile und Dashboard](#caddyfile-und-dashboard)).

Was du im Dashboard eingestellt hast, liegt in der Datenbank und bleibt erhalten.

In einem Cluster aktualisierst du alle Server auf diese Version. Eine ältere Version versteht die Einstellungen der Regeln aus dem Dashboard der neuen nicht.

#### Caddyfile, Logs und Plugin

**Caddyfile neu laden.** `schild ingress reload` und `schild ingress load` gibt es nicht mehr. Statt `schild ingress reload` nimmst du `schild reload`. Ein Programm, das sein Caddyfile bisher mit `schild ingress load` gesendet hat, schreibt es jetzt in die Datei, die `/etc/schild/Caddyfile` einbindet, und ruft danach `schild reload` auf.

**Websites ohne Schild.** Den Schlüssel `ingress.unprotected_sites` gibt es nicht mehr. Schreib in den Block jeder Website, die dort stand, `schild off` ([Websites im Caddyfile](#websites-im-caddyfile)). Vergisst du eine, startet Schild nicht und nennt sie. Ältere Versionen kennen `schild off` nicht. Ändere das Caddyfile deshalb erst, wenn die neue Version installiert ist, prüf es mit `schild ingress validate` und starte dann neu.

**Websites aus `/api/v0/routes`.** Schild speichert sie jetzt in `schild.db`. Die Dateien `routes.json` und `routes-handover.json` im Datenverzeichnis liest es nicht mehr und übernimmt auch nichts daraus. Leg diese Websites gleich nach dem Update mit `PUT /api/v0/routes/{id}` neu an, bis dahin sind sie nicht erreichbar. Danach kannst du beide Dateien löschen. Eine Website mit `schild: false` nimmt die API nicht mehr an. Sie bekommt einen eigenen Block mit `schild off` im Caddyfile.

**Kopie des Caddyfiles.** Ältere Versionen haben nach `schild ingress load` und nach einer Änderung über `/api/v0/routes` eine eigene Kopie des Caddyfiles benutzt, `ingress/sent.caddyfile` im Datenverzeichnis. Stehen darin nur dein Caddyfile und die Websites aus `/api/v0/routes`, löscht Schild die Kopie beim ersten Start. Steht noch etwas anderes darin, startet Schild nicht und nennt beide Dateien. Vergleiche sie dann vor dem nächsten Start:

- Soll die Kopie gelten, übernimm ihre Websites in dein Caddyfile. Blöcke, über denen `# schild-route:` steht, lässt du weg und legst diese Websites nach dem Start über `/api/v0/routes` neu an. Danach löschst du die Kopie.
- Soll dein Caddyfile gelten, löschst du nur die Kopie.

Die übrigen Befehle auf dem Server behalten ihre Namen und Schalter. In der Anleitung stehen die Schalter jetzt mit zwei Strichen, die Form mit einem funktioniert bei ihnen weiter.

**Auswertung der Logs.** Wertest du die Logs mit einem Programm aus, pass es an: Die Zeit steht in `ts` statt in `time`, `level` ist klein geschrieben, und statt `component` gibt es `logger`. `SCHILD_LOG_LEVEL`, `SCHILD_CADDY_LOG_LEVEL` und `SCHILD_LOG_FORMAT` wirken bei `schild run` nicht mehr. Stattdessen zählen die `log`-Optionen in den globalen Optionen des Caddyfiles. Die Startzeile heißt immer `schild running as ingress` und nennt jeden Port, den ein Modul öffnet. Das Feld heißt wie das Modul, zum Beispiel `dashboard` oder `agent_api`. Ist das Dashboard aus, fehlt sein Feld. Lehnt ein Modul eine Konfiguration ab, steht es in der Meldung, zum Beispiel `module schild.limits: …`.

**Schild als Plugin in deinem eigenen Caddy (`xcaddy`).** Der Start bleibt gleich. Das ändert sich:

- Gebaut wird es jetzt mit `xcaddy build --with github.com/deutschland-schild/schild/gateway/caddyplugin/standard` (alle Module) oder mit `…/gateway/caddyplugin/waf` für ein minimales WAF-Profil (`schild.limits`, `schild.storage`, `schild.waf`). Der bisherige Pfad ohne `/standard` baut nur den Kern. Er startet nicht, denn ihm fehlen der Weg einer Anfrage (Modul `schild.limits`) und der Speicher für `schild.db` (Modul `schild.storage`). Außerdem fehlen zum Beispiel die WAF-Regeln, die Verhaltensregeln mit Rate-Limits und Sperren, die Zugangssperre, die Auslastungsanzeige mit der Liste der Anfragen und die Integrations-API.
- Die Einstellungen stehen im Block `schild` der globalen Optionen deines Caddyfiles. Die Angabe `config` mit dem Pfad einer `schild.yaml` gibt es nicht mehr.
- Geänderte Einstellungen übernimmt das laufende Schild bei `caddy reload`. Bisher startete dafür eine neue Instanz. Was nur ein Start liest, lehnt der Reload ab und nennt es.
- Steht dein Caddy hinter einem Proxy, brauchst du in `servers` neben `trusted_proxies` auch `trusted_proxies_strict`. Sonst nimmt Schild die Adresse des Proxys.
- Schild schreibt sein Log nach den `log`-Optionen deines Caddyfiles. `SCHILD_LOG_LEVEL` und `SCHILD_LOG_FORMAT` wirken nicht mehr.
- Gib deinen Websites Namen, dann führt Schild sie einzeln: `schild { name shop }` im Block der Website. Alle Blöcke ohne Namen zählen zusammen als eine Website, `default`. Eine Fehlerseite (`handle_errors`) gehört zur Website ihres Blocks. Ist das nicht eindeutig, steht ein Hinweis im Dashboard. Eigene Regel-Modi je Website (`schild { waf { … } }`) gelten für die benannte Website (oder für `default`, wenn kein Name steht); widersprüchliche Blöcke derselben Website lehnt Schild ab.
- Die 5 Minuten für offene WebSockets und die 30 Sekunden beim Stoppen setzt Schild hier nicht. Trag `stream_close_delay` und `grace_period` selbst ein, wenn du sie brauchst.
- Dein Caddy bringt die Befehle der eingebauten Module mit, zum Beispiel `caddy lock` oder `caddy allow`. `caddy help` listet sie auf.
- Befehle wie `caddy lock` erreichen das laufende Plugin nur, wenn Caddys Admin-API auf einem Unix-Socket liegt. Trag dafür in die globalen Optionen `admin unix//pfad/zu/admin.sock|0600` ein. Auf einem Netzwerk-Port, auch auf Caddys Standard `localhost:2019`, lehnt Schild sie ab.

Mehr dazu steht in der [Anleitung des Plugins](../../gateway/caddyplugin/README.md).

## Agent-API einrichten

Über die [Agent-API](01-funktionen.md#agent-api-für-ki-agenten) arbeitet zum Beispiel der Coding-Agent deiner Website mit dem Gateway: Er liest, was die Firewall sieht, testet Anfragen gegen die Regeln und legt mit eigener Berechtigung Ausnahmen an. Sie ist ab Werk an, antwortet aber ohne Token auf nichts. Du brauchst zwei Schritte: ein Token anlegen und den Agenten verbinden.

### Ein- und ausschalten

Im Dashboard unter „Einstellungen“ steht die Karte „Agent-API“ mit dem Schalter, der Adresse und den Tokens. Der Schalter wirkt sofort, ohne Neustart, und gilt, bis du ihn mit „Änderung zurücknehmen“ zurücksetzt.

Willst du sie fest aus haben, trägst du das [beim Modul `agent_api`](#einstellungen-der-module) ein und lädst die Datei neu. Dann lässt sie sich auch im Dashboard nicht einschalten, nur wieder in der Datei:

```caddyfile
agent_api off
```

Ob die API läuft, siehst du auf dem Server so:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8789/agent/v0/status
```

`401` heißt: Sie läuft und wartet auf ein Token. Kommt keine Verbindung zustande, ist sie aus oder der Port 8789 war beim Start belegt. Dann zeigt die Karte „Nicht offen“, und du gibst ihr mit `agent_api.listen` einen anderen, zum Beispiel `127.0.0.1:8799`. Läuft Schild in einem Container, lies [Agent-API mit Docker](#agent-api-mit-docker).

Ist die Agent-API aus, holt auch `schild firewall run` keine Sperren mehr ab ([Sperren in der Firewall](#sperren-in-der-firewall)). Das Dashboard fragt deshalb nach, bevor es sie ausschaltet, wenn es ein Token für die Firewall gibt.

### 1. Token anlegen

Tokens legst du auf dem Server an, mit dem Befehl, der zu deiner Installation passt:

```bash
# Paket oder Binary mit systemd
sudo schild token add --scope exceptions:write --label coding-agent

# Docker Compose
docker compose exec schild schild token add --scope exceptions:write --label coding-agent

# Docker
docker exec schild schild token add --scope exceptions:write --label coding-agent
```

Die erste Zeile der Ausgabe ist das Token, es beginnt mit `sat1_`. Schild zeigt es nur dieses eine Mal und speichert nur seinen Hash. Leg es dort ab, wo dein Agent seine Geheimnisse liest, zum Beispiel in einer Umgebungsvariable. In ein Repository gehört es nicht. Ist es weg, legst du ein neues an.

- **`--scope`** legt fest, was das Token darf. Ohne die Angabe gilt `agent:read`. Ein Token hat genau einen Scope, und der lässt sich später nicht erweitern. Braucht dein Agent zwei Schreibrechte, bekommt er zwei Tokens.
- **`--expires`** legt fest, wie lange das Token gilt: 1 bis 365 Tage (`1d` bis `365d`). Ohne die Angabe sind es 90 Tage. Danach lehnt Schild das Token ab.
- **`--label`** ist bei jedem Schreibrecht Pflicht. Der Name steht bei jeder Änderung im Verlauf.

| Scope | Erlaubt |
| --- | --- |
| `agent:read` (Standard) | alles lesen und Beispielanfragen gegen die Regeln testen |
| `exceptions:write` | dazu Ausnahmen anlegen und entfernen |
| `blocks:write` | dazu einzelne Sperren setzen und aufheben |
| `rules:write` | dazu die [Regel-Repositories](01-funktionen.md#regeln) schalten, neu laden oder zurücksetzen und einzelne Regeln ausschalten |
| `crawlers:write` | dazu die Crawler-Regeln ändern |
| `portal:write` | dazu Rechte von Portal-Schlüsseln je Website und `data_from` pflegen ([Integration-API](04-integration-api.md)) |
| `firewall:sync` | nur für `schild firewall run`: die gesperrten Adressen abholen, sonst nichts |
| `export:read` | nur den Export für ein zentrales Dashboard |

Zum Ausprobieren reicht `agent:read`. Soll dein Agent die Firewall an deine Anwendung anpassen, nimmst du `exceptions:write`.

`schild token list` zeigt alle Tokens mit ID, Scope, Ablaufdatum und Name. `schild token revoke tok_…` widerruft eines, es gilt ab der nächsten Anfrage nicht mehr. `schild token log` zeigt die letzten Aufrufe.

### 2. Agenten verbinden

Läuft dein Agent auf dem Server, spricht er direkt mit `http://127.0.0.1:8789/agent/v0`. Von einem anderen Rechner aus baust du einen SSH-Tunnel auf, auch durch ein VPN:

```bash
ssh -N -L 8789:127.0.0.1:8789 du@dein-server
```

Lass den Port im Tunnel bei 8789. Schild lehnt Anfragen ab, die einen anderen Host oder Port nennen (Schutz gegen DNS-Rebinding). Eine Adresse aus deinem Netz nimmt `agent_api.listen` nicht an, und einen direkten Zugang über die VPN-Adresse des Servers gibt es noch nicht.

Prüf den Zugang einmal von Hand:

```bash
export SCHILD_TOKEN=sat1_…
curl -s -H "Authorization: Bearer $SCHILD_TOKEN" http://127.0.0.1:8789/agent/v0/status
```

Dann gibst du deinem Agenten drei Dinge: die Adresse, die Variable mit dem Token und den Hinweis, zuerst `http://127.0.0.1:8789/agent/v0/openapi.json` zu lesen. Dort beschreibt sich die API selbst, mit den typischen Aufgaben und den Aufrufen dafür. Für Menschen steht dieselbe Beschreibung in der [API-Referenz](/api). Ein Auftrag kann so aussehen:

```text
Unter http://127.0.0.1:8789/agent/v0 läuft die Agent-API meines Schild Gateways.
Das Token steht in der Umgebungsvariable SCHILD_TOKEN. Lies zuerst /openapi.json.
Teste dann die Formulare unserer Anwendung gegen die Regeln und schlag mir
Ausnahmen vor, bevor du sie anlegst.
```

### Agent-API mit Docker

Im Container zeigt `127.0.0.1` auf den Container selbst. Damit du die Agent-API vom Server aus erreichst, hört sie im Container auf allen Schnittstellen, und Docker veröffentlicht den Port nur auf `127.0.0.1` des Servers. Die Adresse trägst du [beim Modul `agent_api`](#einstellungen-der-module) ein:

```caddyfile
agent_api 0.0.0.0:8789
```

Den Port veröffentlicht die Vorlage `compose.yaml` aus der Installation schon. Fehlt er bei dir, trägst du ihn nach:

```yaml
# compose.yaml, beim Dienst schild unter ports
      - "127.0.0.1:8789:8789"
```

Mit `docker run` ist es `-p 127.0.0.1:8789:8789`. Danach `docker compose up -d`, und der SSH-Tunnel von oben funktioniert.

- Das `127.0.0.1` vor dem Port muss bleiben. Ohne es wäre die Agent-API aus dem Internet erreichbar, und ein Token ginge im Klartext über die Leitung.
- Die Portnummer bleibt auf beiden Seiten gleich, sonst lehnt Schild die Aufrufe ab.
- `0.0.0.0` gilt nur im Container. Läuft Schild direkt auf dem Server, öffnet es die Agent-API mit dieser Adresse nicht, und die Karte im Dashboard nennt den Grund. Dort bleibt es bei `127.0.0.1`. Außer Loopback und „alle Schnittstellen“ nimmt `agent_api.listen` nichts an.
- Mit `network_mode: host` brauchst du nichts davon: Dann ist `127.0.0.1:8789` schon die Adresse auf dem Server.

### Wenn es nicht klappt

| Antwort | Ursache |
| --- | --- |
| keine Verbindung | Agent-API ausgeschaltet, Port 8789 beim Start belegt, Tunnel nicht aufgebaut, Schild läuft im Container und der Port ist nicht veröffentlicht, oder `0.0.0.0` steht in der Datei, obwohl Schild nicht im Container läuft |
| 401 `unauthenticated` | Token fehlt, ist abgelaufen oder widerrufen. `schild token list` zeigt den Stand |
| 403 `forbidden` | Die Anfrage nennt einen anderen Host oder Port als `127.0.0.1:8789`, oder sie kommt aus einem Browser |
| 403 `scope_required` | Das Token darf das nicht. Leg eines mit dem passenden Scope an |
| 429 `rate_limited` | mehr als 120 Anfragen pro Minute oder mehr als 2 gleichzeitig je Token (`agent_api.requests_per_minute_per_token`, `agent_api.max_concurrent_per_token`) |

## Was sperrt

Was gesperrt wird, entscheiden die Schalter der einzelnen Quellen:

| Quelle | Schalter | ab Werk |
| --- | --- | --- |
| Core Rule Set (`waf.crs.mode`) | aus, erkennen, sperren | sperren |
| CrowdSec Hub (`waf.crowdsec.mode`) | aus, erkennen, sperren | erkennen |
| eigene Regeln (`waf.local.mode`) | aus, erkennen, sperren | sperren |
| Szenarien | aus, erkennen, sperren (erst nach 14 Tagen Lernzeit) | die Empfehlung: sperren, „Aggressives Abrufen“ nur erkennen |
| Limits | aus, erkennen, begrenzen, je Limit | die Empfehlung: Login, Passwort vergessen und `xmlrpc.php` begrenzen, bei den übrigen nur erkennen |
| Crawler-Regeln je Website | erlauben, sperren | erlauben |

Die [harten Grenzen](01-funktionen.md#harte-grenzen) gelten immer. Sperren, die du im Dashboard setzt oder ein Agent mit seinem Token, wirken auch immer. Das hat ja jemand bewusst entschieden, und mit „Sperre aufheben“ ist es wieder vorbei.

Eine Regel stoppt die einzelne Anfrage, auf die sie passt. Eine Adresse für eine Weile sperrt nur ein Szenario, ein Limit oder du selbst. Was eine Quelle, ein Szenario oder ein Limit auf „erkennen“ findet, steht im Dashboard als „Erkannt“, mit dem Grund dazu. Bei einem Szenario kannst du es direkt dort auf „sperren“ stellen. Unter „Regeln“ → „Szenarien und Limits“ ist an jedem Schalter die empfohlene Stellung markiert. „Empfehlung übernehmen“ stellt alle abweichenden Schalter auf einmal um, über das Menü daneben auch alle Szenarien auf „sperren“ oder „erkennen“. Das ist kein eigener Modus: Danach stellst du jeden Schalter wieder einzeln.

**Erst zusehen:** Bei einer empfindlichen Anwendung stellst du das Core Rule Set für ein paar Tage auf „erkennen“ (im Dashboard unter „Regeln“ oder mit `mode detect` im Block `waf`, `crs`). Dann siehst du, was gesperrt worden wäre, legst Ausnahmen an und schaltest auf „sperren“.

**Regeln aus Updates:** Neue oder geänderte Regeln aus dem CrowdSec Hub erkennen zuerst nur und sperren nach einer Wartezeit von selbst (`waf.crowdsec.settling`, Standard 24 Stunden), wenn der Hub auf „sperren“ steht. Willst du eine Regel nicht, schaltest du sie einzeln aus.

**Testprofil:** Mit `profile test` sperrt Schild gar nichts, egal wie die Schalter stehen, auch nicht von Hand. Das Profil ist für Testlabore gedacht, Release-Versionen lehnen es ab.

Einen Schalter für alles wie `mode: observe` in älteren Versionen gibt es nicht mehr. Stell jede Regelquelle auf „erkennen“, die nur zusehen soll.

## Regeln einstellen

Die drei [Regel-Repositories](01-funktionen.md#regeln) stellst du [beim Modul `waf`](#einstellungen-der-module) ein. So sieht es mit den Werten ab Werk aus; was du nicht angibst, bleibt beim Standard:

```caddyfile
waf {
	crs {
		mode block
		paranoia_level 1
		inbound_anomaly_threshold 5
	}
	crowdsec {
		mode detect
		auto_update on
		auto_update_interval 1h
		settling 1d
	}
	local {
		mode block
		dir /etc/schild/rules.d
	}
}
```

- `mode` ist `off` (aus), `detect` (nur erkennen) oder `block` (sperren).
- `paranoia_level` ist die Strenge des Core Rule Sets, 1 bis 4. `inbound_anomaly_threshold` sind die Punkte, ab denen es sperrt.
- `auto_update off` schaltet die Anfragen an den CrowdSec Hub ab. `auto_update_interval` ist der Abstand der Update-Prüfungen, `settling` die Wartezeit, bis Regeln aus Updates sperren.
- `dir` ist der Ordner mit deinen eigenen Regeln. Schild liest `*.conf` in der Reihenfolge der Dateinamen.
- `disabled_rules` schaltet in jedem Repository einzelne Regeln aus. Es nimmt Nummern wie `942100`, beim CrowdSec Hub Namen wie `crowdsecurity/vpatch-CVE-2026-1207`, mehrere in einer Zeile.

Eine Änderung hier gilt nach einem Neustart, bei `mode` zwischen `detect` und `block` nach einem Reload.

Lässt du den Schalter eines Repositorys weg, stellst du ihn im Dashboard unter „Regeln“ oder über die Agent-API. Das gilt sofort, bis du den Wert zurücksetzt. Einzelne Regeln schaltest du dort ebenfalls aus. Strenge und Schwelle des Core Rule Sets stellst du auch im Dashboard ein, wenn sie nicht im Caddyfile stehen, unter „Regeln › OWASP CRS“ mit „Strenge und Schwelle anpassen“; die Agent-API liest beide Werte nur. Eine Regel in `disabled_rules` bleibt aus, egal was dort eingestellt wird. Mit `waf.crowdsec.pin` (ein Commit des Hubs, 40 Zeichen) nagelst du die CrowdSec-Regeln auf einen Stand fest; dann holt Schild genau diesen einen Stand und keine Updates mehr.

### Ein Repository für eine einzelne Website einstellen

Wenn mehrere Websites über ein Gateway laufen, kannst du den Modus eines Regel-Repositorys für einzelne Websites getrennt festlegen, etwa damit Schild auf einer neuen Website erst nur erkennt und auf allen anderen schon sperrt. Die Einstellung steht im Caddyfile, im Block der Website:

```caddyfile
shop.example, www.shop.example {
	schild {
		waf {
			crs detect        # off, detect oder block
			crowdsec off
		}
	}
	reverse_proxy 127.0.0.1:3000
}
```

- Die Einstellung gilt für alle Hosts der Website. Hat eine Website mehrere Blöcke, reicht sie in einem davon. Stehen in zwei Blöcken verschiedene Werte, lehnt Schild das Caddyfile ab.
- Websites ohne `waf` übernehmen den Zustand des Gateways. Alle übrigen Websites bleiben unverändert.
- Steht ein Repository für das gesamte Gateway auf `off`, bleibt es auf jeder Website aus, weil Schild dessen Regeln dann gar nicht lädt.
- Ein eigener Wert im Caddyfile hat Vorrang, auch wenn du das Repository für das Gateway im Dashboard umstellst. Eine Website mit `block` sperrt also weiter, selbst wenn das Gateway nur erkennt.
- Eine Änderung gilt nach `schild reload`.

In dieser Version lässt sich pro Website nur dieser Zustand festlegen, und ausschließlich im Caddyfile. Im Dashboard zeigt „Regeln“ bei jedem Repository, welche Websites einen eigenen Zustand haben; der Schalter dort gilt für alle übrigen Websites. Steht das Core Rule Set für eine Website auf `off` oder `detect`, erscheint sie mit dem Status „bitte ansehen“ samt Begründung, und die Startseite listet sie unter der Zeile zum Grundschutz auf. Die Zeile selbst und die Metrik `schild_baseline_protection_active` beziehen sich weiter auf das gesamte Gateway. Auch der Regeltest der Agent-API wertet Anfragen mit dem Zustand der jeweils angegebenen Website aus.

## Sperren in der Firewall

Eine Sperre von Schild gilt in Schild: Die gesperrte Adresse bekommt auf jeder Website die Sperrseite mit ihrer Vorfallnummer, bei deiner Anwendung kommt nichts an. Auf Wunsch trägt Schild seine Sperren zusätzlich in die Firewall des Servers ein. Dann kommen gesperrte Adressen gar nicht mehr an die Ports 80 und 443, und unter „Sperren“ steht bei jeder Adresse, ob die Firewall sie hält.

Das übernimmt `schild firewall run`: dasselbe Image wie das Gateway, als eigener kleiner Container mit genau einem Recht, `NET_ADMIN`. Er fragt die Agent-API des Gateways nach den laufenden Sperren und trägt sie in eine eigene nftables-Tabelle `inet schild` ein, jede mit ihrer Restlaufzeit. Kommt eine Sperre dazu oder gibst du eine frei, erfährt er es sofort und ändert die Tabelle innerhalb einer Sekunde. Das Gateway selbst bekommt keine Rechte an der Firewall. So arbeiten auch die Firewall-Bouncer von CrowdSec.

**Voraussetzungen:** Linux mit nftables im Kernel (Debian, Ubuntu, Alma, Rocky in aktuellen Versionen) und die [Agent-API](#agent-api-einrichten). Sie ist ab Werk an.

Dann einen Token für die Firewall anlegen. Er darf nur die Sperren abholen, sonst nichts:

```sh
schild token add --scope firewall:sync --expires 365d --label firewall
```

Der Token läuft nach höchstens einem Jahr ab. Dann zeigt „Sperren“ an, dass die Firewall nicht mehr abgleicht, und du legst einen neuen an.

### Mit Kamal

Ein zweites Accessory neben dem Gateway, mit **demselben Image** und dem Netz des Gateways. Läuft das Gateway mit `network: host`, dann so:

```yaml
accessories:
  ingress:
    image: ghcr.io/deutschland-schild/schild:<version>
    # ...wie bisher
  firewall:
    image: ghcr.io/deutschland-schild/schild:<version>   # immer dieselbe Version wie ingress
    host: <server>
    cmd: firewall run
    options:
      network: host
      user: "0:0"
      cap-add: NET_ADMIN
    env:
      secret:
        - SCHILD_FIREWALL_TOKEN
```

Den Token trägst du in `.kamal/secrets` als `SCHILD_FIREWALL_TOKEN` ein, dann `kamal accessory boot firewall`. Bei einem Update änderst du beide Image-Zeilen und startest beide Accessories neu.

### Mit Docker Compose

Die Vorlage [compose.yaml](../../gateway/deploy/quickstart/caddy/compose.yaml) enthält den Dienst `firewall`. Er teilt das Netz von `schild` (`network_mode: service:schild`) und startet nur auf Wunsch: Token in `.env` als `SCHILD_FIREWALL_TOKEN`, dann `docker compose --profile firewall up -d`.

### Ohne Docker

Die Unit `schild-firewall.service` aus dem Release-Archiv (oder `docs/ops/systemd/`) nach `/etc/systemd/system/` kopieren, den Token nach `/etc/schild/firewall.env` schreiben (`SCHILD_FIREWALL_TOKEN=sat1_…`, nur für root lesbar), dann `sudo systemctl daemon-reload && sudo systemctl enable --now schild-firewall`.

### Was du wissen solltest

- **Nur die Web-Ports.** Gesperrt wird der Zugang zu 80 und 443 (TCP und UDP). SSH und alle anderen Ports bleiben, wie sie sind. Du sperrst dich also nicht aus.
- **Sperren enden von selbst.** Jede Sperre hat im Kernel ihre Ablaufzeit. Fällt der Firewall-Container aus oder ist das Gateway kurz weg, läuft sie trotzdem pünktlich ab.
- **Von Hand sperren.** Unter „Sperren“ mit „Adresse sperren“, beim Ereignis oder beim Vorfall: eine IP-Adresse für 1 Stunde, 24 Stunden oder 7 Tage, mit Grund. Beim Ereignis reicht ein Klick: Adressen aus Rechenzentren sperrt Schild dann für 7 Tage, alle anderen für 24 Stunden. Als Grund steht das Ereignis da, und der Hinweis danach bietet „Rückgängig“ an. Eine andere Dauer und „Zu Eigene IPs hinzufügen“ stehen im Menü „…“ daneben. Dasselbe Menü hat jede Zeile in „Ereignisse“ und in den Anfragen einer Website. Sie landet wie jede andere Sperre innerhalb einer Sekunde in der Firewall. Eigene IPs, der Server selbst und private Adressen lassen sich nicht sperren. Adressen aus dem Mobilfunk, hinter CGNAT oder von Tor nur nach einer Bestätigung, weil sich viele Menschen eine solche Adresse teilen.
- **Aufheben geht im Dashboard.** Unter „Sperren“ und beim Vorfall mit „Sperre aufheben“ oder indem du die Adresse unter „Eigene IPs“ einträgst: Die Sperre endet sofort in Schild und innerhalb einer Sekunde in der Firewall.
- **Eigene Tabelle.** Schild ändert nur `inet schild`. Deine Regeln, ufw, firewalld und fail2ban bleiben unberührt. Läuft fail2ban auf denselben Ports, kann eine Adresse an zwei Stellen gesperrt sein. Das schadet nicht.
- **Docker und IPv6:** Im Bridge-Netz mit `network_mode: service:schild` filtert die Tabelle im Netzwerk-Namespace des Containers. Bei Dockers Standardeinstellung (`userland-proxy`) kommen IPv6-Verbindungen oft über die Bridge-Adresse (`172.x.0.1`) im Container an statt mit der echten IPv6-Adresse der Besucher:innen. Dann greifen weder `blocked6` noch die IP-Zuordnung im WAF. Für echte IPv6-Filterung nutze `network_mode: host` (wie im Kamal-Beispiel oben) oder natives Docker-IPv6-Routing ohne `userland-proxy`.
- **Nachsehen und ausschalten:** `schild firewall status` zeigt, was die Tabelle hält. Stoppst du den Firewall-Container, entfernt er die Tabelle. `schild firewall off` entfernt sie sofort.

## Server-Check einrichten

Der [Server-Check](01-funktionen.md#server-check) läuft als eigener Prozess direkt auf dem Server, weil er nur dort SSH, Firewall, Updates und Logs lesen kann. Einmal am Tag schreibt er einen Bericht in ein Verzeichnis, und das Gateway zeigt ihn im Dashboard unter „Server“. Ein Befehl richtet das ein: `schild check install` legt die systemd-Units an, schaltet den täglichen Lauf ein und startet die erste Prüfung.

### Mit Docker

Das Binary steckt im Image. Kopier es aus dem laufenden Container auf den Server und führ es einmal aus. `schild` ist in der ersten Zeile der Name deines Containers, `docker ps` zeigt ihn:

```sh
docker cp schild:/usr/local/bin/schild /tmp/schild
sudo /tmp/schild check install
```

Der Befehl legt das Binary nach `/usr/local/bin/schild`. Danach gibst du dem Container zwei Verzeichnisse und eine Variable mit und startest ihn damit neu:

```sh
  -v /var/lib/schild/host-check:/var/lib/schild/host-check:ro \
  -v /run/schild-check:/run/schild-check \
  -e SCHILD_HOST_CHECK_TRIGGER=/run/schild-check/request \
```

In den `compose.yaml` aus `gateway/deploy/quickstart/` stehen diese Zeilen schon, mit einem `#` davor. Nimm es weg und führ `docker compose up -d` aus.

In der Konfiguration musst du dafür nichts eintragen.

Im ersten Verzeichnis liegen die Berichte, der Container darf sie nur lesen. Über das zweite fordert „Jetzt prüfen“ im Dashboard einen Lauf an. Lässt du es weg, läuft der Check trotzdem einmal am Tag.

Zwei Dinge gehören bei Docker dazu:

- **Zertifikate.** Schilds Zertifikate liegen im Docker-Volume, dort sucht der Check nicht von selbst. Findet der Befehl ein solches Volume, nennt er dir die passende Zeile, zum Beispiel `sudo /tmp/schild check install --cert '/var/lib/docker/volumes/schild-data/_data/caddy/certificates/*/*/*.crt'`.
- **Updates.** Nach einem Update des Images wiederholst du die beiden Befehle oben. Dann hat der Check auf dem Server dieselbe Version wie das Gateway.

### Mit Paket oder Binary

```sh
sudo schild check install
```

Danach startest du Schild neu (`sudo systemctl restart schild`). In der Konfiguration musst du nichts eintragen. Der Befehl erkennt den Dienst `schild`, gibt dessen Gruppe Leserecht auf die Berichte und erlaubt dem Dienst, „Jetzt prüfen“ anzufordern. Schild startet er nicht neu, den Moment bestimmst du.

### Was du wissen solltest

- **Der Check liest nur.** Er ändert nichts am Server. Seine Unit lässt ihm dafür auch keine Rechte: Schreiben darf er nur in das Verzeichnis der Berichte. Was er nicht lesen kann, meldet er als „nicht lesbar“. `schild check --privileges` zeigt, was jede Prüfung liest.
- **Anwendungen nennst du selbst.** WordPress, TYPO3, Laravel und Nextcloud sucht der Check nur unter Pfaden, die du angibst: `sudo schild check install --app /var/www/shop`, mehrere Pfade mit mehreren `--app`.
- **Berichte bleiben auf dem Server.** Sie liegen in `/var/lib/schild/host-check`, aufbewahrt werden die letzten 30 (`server_check.report_dir` und `server_check.keep_reports`).
- **Von Hand starten:** `sudo systemctl start schild-check.service`. Wann der nächste Lauf ansteht, zeigt `systemctl list-timers schild-check.timer`.
- **Vorher ansehen:** `schild check install --dry-run` zeigt alle Dateien und Befehle und ändert nichts.
- **Wieder entfernen:** `sudo schild check uninstall` nimmt die Units heraus. Berichte und Binary bleiben liegen.
- **Ohne systemd** rufst du `schild check` aus deinem eigenen Zeitplaner auf, zum Beispiel per cron.

## Wenn Schild ausfällt

- **Schild läuft nicht, hinter deinem Webserver** (Prozess beendet, Verbindung abgelehnt): Mit unserer nginx- oder Caddy-Vorlage schickt dein Webserver die Anfragen direkt an die Anwendung; ohne sie antwortet er mit 502. Die Website bleibt dann erreichbar, nur ohne Prüfung.
- **Schild läuft nicht, als Caddy-Distribution:** Es gibt keinen Webserver davor, deine Websites sind nicht erreichbar. systemd und Docker starten Schild nach einem Absturz von selbst neu. Startet es nicht wieder, nimmst du den [Weg zurück zu Caddy](#in-einer-minute-wieder-raus).
- **Schild antwortet zu langsam** oder die Prüfung bricht ab: 503, nie ungeprüft durch. Sonst könnte ein Angreifer Schild absichtlich überlasten, um vorbeizukommen.
- **Zugriffsschutz aktiv:** Dann gibt es keinen Weg an Schild vorbei, auch nicht bei einem Ausfall. Sonst wäre die geschützte Seite plötzlich offen. Dafür muss dein Webserver davor Schilds Datenverzeichnis lesen können (nur lesend einbinden). Sieht er den Zustand nicht, reicht er gar nicht durch und zeigt die Wartungsseite.

## In einer Minute wieder raus

**Schild als Caddy-Distribution:**

1. Setz im Caddyfile im Snippet `(schild)` ein `#` vor die Zeile `schild`. Caddy kennt sie nicht und startet sonst nicht. Die Zeilen `import schild` können bleiben. Hast du auch `(schild_name)` und `(schild_off)`, kommt dort ein `#` vor jede Zeile zwischen den äußeren Klammern. Dasselbe gilt für `schild`-Zeilen, die direkt im Block einer Website stehen.
2. Hast du für Schild einen Log-Ordner umgestellt, gib ihn wieder Caddy: `sudo chown -R caddy /var/log/caddy`.
3. Zurück zu deinem bisherigen Caddy wechseln: `sudo systemctl disable --now schild && sudo systemctl enable --now caddy`, `docker rm -f schild && docker start caddy` oder `docker compose down && docker start caddy`.
4. Nachsehen, ob Caddy läuft: `systemctl is-active caddy` oder `docker ps --filter name=caddy`. `docker start` meldet keinen Fehler, wenn Caddy sich wegen des fehlenden `#` gleich wieder beendet.

Caddy startet mit seinen eigenen Zertifikaten. Schild hat mit einer Kopie gearbeitet und Caddys Speicher nie angefasst.

**Schild hinter deinem Webserver:**

1. Schild stoppen: `sudo systemctl disable --now schild`, `docker rm -f schild` oder `docker compose down`. Schickt dein Webserver bei abgelehnter Verbindung direkt an die Anwendung, geht der Traffic sofort dorthin.
2. Dauerhaft: im Webserver `proxy_pass` oder `reverse_proxy` wieder auf die Anwendung zeigen lassen und neu laden.

Deine Anwendung hängt von nichts ab, was Schild speichert. Wer auch die Daten loswerden will, löscht `/var/lib/schild` und `/etc/schild` oder nimmt `docker compose down -v`.

## Protokoll: wer was geändert hat

Schild hält jede Änderung im Protokoll (Audit-Log) fest: wer etwas geändert hat, wann, über welchen Weg und welcher Wert vorher galt. Du findest es im Dashboard unter „Einstellungen“ → „Protokoll“.

![Schild Dashboard, Seite Protokoll: Filter für Website, Art, Weg und Aktion, darunter die Liste der Einträge mit den Spalten Wann, Was, Wer und Website. Zu sehen sind ein abgelehnter Aufruf der Agent-API mit 48 Versuchen, eine geänderte Aufbewahrung, Anmeldungen, eine Änderung durch einen Agenten und eine geänderte Konfigurationsdatei. Testdaten.](../../site/public/img/dashboards/doku-protokoll.webp)

Die Liste zeigt die neuesten Einträge oben und lässt sich nach Website, Art, Weg (Dashboard, Agent-API, Befehl auf dem Server) oder Aktion filtern. Ein Klick auf eine Zeile öffnet die Details:

![Schild Dashboard, ein Eintrag im Protokoll als Seitenleiste: Aufbewahrung geändert, von admin im Dashboard mit Sitzung, Weg updateSettings, darunter „Vorher und nachher“ mit /retention/events_days, vorher 30, nachher 14, am Ende Server web-1 und die Nummer des Eintrags. IP-Adresse unkenntlich gemacht. Testdaten.](../../site/public/img/dashboards/doku-protokoll-eintrag.webp)

Unter „Vorher und nachher“ siehst du jeden geänderten Wert. Über „Alles aus dieser Sitzung“ springst du zu den übrigen Änderungen derselben Anmeldung.

### Was protokolliert wird

- Änderungen im Dashboard (mit Benutzer und Sitzung)
- Änderungen über die Agent-API (mit Token-ID und Bezeichnung)
- Schreibende Befehle auf dem Server wie `schild allow`, `schild token add` oder `schild lock` (mit dem ausführenden Systemkonto)
- Geändertes Caddyfile beim Start und beim Reload (bei den Einstellungen von Schild nur die Namen der geänderten Schlüssel, keine Werte)
- Automatische Vorgänge von Schild selbst, etwa wenn eine eigene IP oder ein Token abläuft
- An- und Abmeldungen im Dashboard
- Abgelehnte Aufrufe wie fehlgeschlagene Anmeldungen oder unbekannte Tokens (zusammengefasst als ein Eintrag pro Absender und Minute mit Zähler)

Lesende Aufrufe erscheinen nicht im Protokoll; für die Agent-API bleibt dafür `schild token log`.

Passwörter, Tokens, Schlüssel und Codes speichert das Protokoll nie im Klartext. Bei solchen Feldern vermerkt Schild nur, ob sie gesetzt, geändert oder entfernt wurden. Konkrete Werte stehen generell nur bei Feldern, die für die jeweilige Aktion ausdrücklich freigegeben sind; bei allen anderen erscheint nur der Feldname.

### Wie lange Einträge gespeichert werden

Änderungen speichert Schild 365 Tage lang, Anmeldungen und abgelehnte Aufrufe 90 Tage lang (höchstens 20.000 Einträge je Art). Die Aufbewahrungsdauer stellst du [beim Modul `audit_log`](#einstellungen-der-module) ein:

```caddyfile
audit_log {
	keep 365d   # 1d bis 36500d, oder unlimited
}
```

Das Protokoll liegt in einer eigenen Datei (`audit.db` im Datenverzeichnis). Sie zählt nicht gegen `storage.max_size`, und Schild löscht wegen ihrer Größe keine Einträge. Bei 100 Änderungen am Tag wächst die Datei um rund 36 MB pro Jahr; ab 1 GB zeigt das Dashboard einen Hinweis.

### IP-Adressen im Protokoll

Ein Protokolleintrag bleibt nach dem Schreiben unverändert. Er enthält die IP-Adresse des Aufrufers sowie Adressen, die per Aktion eingetragen wurden (etwa eine eigene IP). `storage.keep_raw_ips` kürzt diese Adressen nicht, und auch das Löschen einer IP-Adresse unter „Datenschutz“ lässt das Protokoll unberührt. Beim Export zu einer IP-Adresse werden die passenden Einträge mit ausgegeben.

Wenn IP-Adressen schneller entfernt werden sollen, kannst du `audit_log.keep` verkürzen (zum Beispiel auf 14 Tage); danach endet allerdings auch der Änderungsverlauf. Ob das für eine konkrete Löschanfrage ausreicht, entscheidest du je nach Fall.

### Kopie in ein Log-System

Über `audit_log.output` schreibt Schild jeden Eintrag zusätzlich als JSON-Zeile auf `stdout` oder in eine Datei:

```caddyfile
audit_log {
	output stdout   # oder eine Datei: output file /var/log/schild/audit.jsonl
}
```

Diese Kopie löscht Schild nicht, auch nicht nach Ablauf von `audit_log.keep`. Wer `root`-Rechte auf dem Server hat, kann `audit.db` lokal verändern. Nur eine Kopie auf einem separaten System bleibt davon unberührt.

### Auf dem Server und im Cluster

```bash
schild audit                          # alle Einträge, neueste zuerst
schild audit --since 7d --json        # die letzten 7 Tage als JSON-Zeilen
schild audit --token tok_0123456789ab # was ein Token geändert hat
schild audit check                    # fehlende Nummern im Protokoll melden
```

`schild audit check` erkennt, wenn Einträge von Hand aus der Datei entfernt wurden. Die reguläre Bereinigung über `audit_log.keep` löscht immer nur die ältesten Einträge und hinterlässt keine Lücken.

Im Cluster schreibt jeder Server seine eigenen Einträge und holt sich die der anderen. Jedes Dashboard zeigt die gesamte Liste samt Servername; `audit_log.keep` gilt jeweils pro Server.

## Welche Daten wo bleiben

**Was den Server verlässt:** nichts aus deinem Traffic. Schild ruft nur öffentliche Daten ab, und jede dieser Verbindungen lässt sich abschalten:

| Abruf | Wohin | Abschalten |
| --- | --- | --- |
| Index der CrowdSec-Hub-Regeln, stündlich | GitHub | `waf.crowdsec.auto_update` auf `off` oder `waf.crowdsec.mode` auf `off` |
| Adresslisten echter Crawler, täglich | die Betreiber der Crawler (Google, OpenAI …) | `bots.auto_update` auf `off` |
| Geodaten, nur wenn du [IPinfo oder MaxMind einrichtest](#geodatenbank-wählen) | der jeweilige Anbieter | Anbieter nicht einrichten |
| Export von Ereignissen oder Anfragen, nur wenn du `export` einschaltest | dein eigenes OTLP-Ziel (z. B. VictoriaLogs, Loki) oder NATS | ab Werk aus |

Ohne aktivierten Export wird keine Besucheradresse übertragen. Schaltest du `export` ein, verlässt nur das den Server, was du dort unter `streams` und `ip_mode` freigibst (Standard: gekürzte Adressen auf `/24` bzw. `/48`). Deine lokalen Aufbewahrungsfristen und eine Löschung nach Art. 17 DSGVO im Dashboard erreichen bereits exportierte Kopien nicht.

**Offline- / Air-Gap-Betrieb:** Soll Schild gar keine Verbindungen nach draußen aufbauen, schalte beide Abrufe [bei ihren Modulen](#einstellungen-der-module) ab:

```caddyfile
bots {
	auto_update off
}
waf {
	crowdsec {
		auto_update off
	}
}
```

Die mitgelieferten Regeln und der Bot-Katalog aus dem Binary bleiben dann aktiv, ohne regelmäßige Abrufe. Steht `geo.provider` auf `ipinfo` oder `maxmind`, lädt Schild auch die Geodatenbank nach – für den Offline-Betrieb lässt du `geo.provider` weg und nutzt nur die mitgelieferte DB-IP-Lite-Datei.

**Was auf dem Server bleibt:**

- Ereignisse mit IP-Adresse und Land. Nach 14 Tagen wird die IP gekürzt (IPv4 auf /24, IPv6 auf /48) und das Ereignis gelöscht; höchstens 100 MB. Alles einstellbar [beim Modul `storage`](#einstellungen-der-module) mit `keep_raw_ips 7d`, `keep_events 30d`, `keep_summaries 90d` und `max_size 1GB`.
- Einzelne Anfragen für die Ansicht „Zugriffe“, mit IP-Adresse und Browserkennung, ohne Query-String und Cookies. Sie bleiben so lange wie die vollen IP-Adressen der Ereignisse, ab Werk 14 Tage (`storage.keep_raw_ips`), und zusammen höchstens 512 MB; darüber gehen die ältesten zuerst. Einstellen kannst du das mit `monitoring.requests.keep` und `monitoring.requests.max_size`, ganz aus mit `monitoring.requests.enabled` auf `off`. Alle drei stehen [beim Modul `monitoring`](#einstellungen-der-module) und gelten nach einem Neustart.
- Zahlen ohne IP-Adressen für Diagramme, Zusammenfassungen 90 Tage.
- Inhalte von Anfragen speichert Schild nie, Passwörter und Tokens werden geschwärzt.
- Das [Protokoll](#protokoll-wer-was-geändert-hat) der Änderungen und Anmeldungen, mit den IP-Adressen der Aufrufe. Es bleibt 365 Tage (`audit_log.keep`).

Im Dashboard unter „Datenschutz“ suchst, exportierst und löschst du alles zu einer IP-Adresse. Mehr im [Datenschutzkonzept](../concept/24-datenschutz.md).

## Backup und Wiederherstellung

Für einen schnellen Wiederaufbau reichen diese Dateien:

- `/etc/schild/Caddyfile`, dein eigenes Caddyfile, wenn die Datei eines einbindet, und eigene Regeln unter `/etc/schild/rules.d/`
- `/var/lib/schild/schild.db` (Dashboard-Passwort, Einstellungen, Ausnahmen, eigene IPs, API-Tokens sowie gespeicherte Ereignisse mit IP-Adressen – beachte das bei der Aufbewahrungsdauer deiner Backups)
- `/var/lib/schild/caddy/` (Zertifikate und ACME-Konto, wenn Schild als Caddy-Distribution läuft)

`metrics.db` enthält nur historische Diagrammdaten und muss nicht gesichert werden. `audit.db` enthält das [Protokoll](#protokoll-wer-was-geändert-hat). Sichere sie mit, wenn du nach einem Wiederaufbau noch wissen willst, wer was geändert hat. Fehlt die Datei beim Start, beginnt Schild ein neues Protokoll und vermerkt das als ersten Eintrag. Kopiere `schild.db` im laufenden Betrieb nicht einfach mit `cp` (SQLite nutzt WAL-Dateien): Nutze entweder `sqlite3 /var/lib/schild/schild.db ".backup /pfad/zum/backup/schild.db"` oder stoppe Schild kurz für die Kopie. Beim Zurückspielen gehören die Dateien wieder dem Benutzer `schild` (bzw. UID/GID `65532:65532` im Container).

## Monitoring und Alarme

Schild stellt auf `127.0.0.1:9101` einen Health-Endpunkt (`/readyz`) und Prometheus-Metriken (`/metrics`) bereit (eine andere Adresse gibst du mit `metrics.listen` an). Die Metriken enthalten keine Besucheradressen, Pfade oder User-Agents.

Für Alarme im Alltag sind besonders diese Metriken nützlich:

| Metrik | Bedeutung / Alarm-Auslöser |
| --- | --- |
| `schild_baseline_protection_active` | `1`, wenn Grundschutz aktiv (WAF + CRS laufen); alarmieren bei `== 0` |
| `schild_memory_pressure` | `-1` kein Bremswerk aktiv (keine cgroup-v2-Speichergrenze lesbar; im Log steht „no memory pressure brake“), `0` normal, `1` Bodies werden abgewiesen, `2` alle Anfragen werden abgewiesen; alarmiere bei `> 0` und prüfe bei dauerhafter `-1`, ob für dein Setup ein Bremswerk möglich ist |
| `schild_events_dropped_total` | Verlorene Ereignisse bei voller Writer-Queue; alarmieren bei Anstieg |
| `schild_summary_counts_dropped_total` | Anfragen, die in der Stundenstatistik fehlen, weil die Datenbank ihr Intervall nicht angenommen hat; alarmieren bei Anstieg |
| `schild_hard_limit_rejects_total` | Abweisungen durch harte Grenzen (nach `code`) |
| `schild_requests_total` | Anfragen nach Ergebnis (`outcome`) |
| `schild_streams_open` | Offene WebSockets (nach `website`); Event-Streams und Downloads zählen nicht dazu |
| `schild_streams_on_replaced_config` | Offene WebSockets, die nach einem Reload noch mit dem alten Caddyfile laufen (nach `website`) |
| `schild_streams_ended_by_reload_total` | WebSockets, die nach einem Reload beendet wurden, weil `stream_close_delay` abgelaufen war (nach `website`) |
| `schild_waf_seconds` | WAF-Latenz pro Anfrage (Histogramm) |
| `schild_export_sent_total` | An ein Export-Ziel zugestellte Einträge (nach `sink`) |
| `schild_export_dropped_total` | Verworfene Export-Einträge bei voller Queue oder Zustellfehler (nach `sink`); alarmieren bei Anstieg |
| `schild_export_errors_total` | Fehlgeschlagene Batch-Zustellungen (nach `sink`); alarmieren bei Anstieg |
| `schild_export_queue_len` | Aktuelle Füllung der Export-Queue (nach `sink`) |

Willst du Metriken in **VictoriaMetrics** sammeln, reicht ein lokaler `vmagent`, der `127.0.0.1:9101/metrics` abfragt und per Prometheus Remote Write an dein zentrales VictoriaMetrics weiterreicht. In einem Cluster fragt `vmagent` jeden Server einzeln ab; die Summe über den Cluster bildet VictoriaMetrics.

## Ereignisse und Anfragen exportieren (OTLP und NATS)

Wenn du bereits ein zentrales Log- oder Messaging-System betreibst, kann Schild die eigenen Ereignisse (WAF-Treffer, Sperren, Szenarien, Limits, Wellen) und auf Wunsch auch einzelne Anfragen direkt dorthin streamen. Ab Werk ist der Export aus.

Jedes Ziel arbeitet hinter einer eigenen, begrenzten Queue im Arbeitsspeicher. Ist dein Zielsystem langsam oder nicht erreichbar, bremst das weder die Prüfung von Anfragen noch die lokale Datenbank: Überzählige Einträge werden verworfen und in `schild_export_dropped_total` gezählt.

Eingestellt wird der Export [beim Modul `export`](#einstellungen-der-module):

```caddyfile
export {
	streams {
		events on
		requests off
	}
	ip_mode truncated
	queue_size 8192
	batch_size 500
	flush_interval 1s
	otlp https://logs.example.internal/insert/opentelemetry/v1/logs {
		bearer_token_file /etc/schild/otlp.token
		headers {
			AccountID 0
		}
		timeout 5s
		resource_attributes {
			deployment.environment prod
		}
	}
	nats tls://nats.example.internal:4222 {
		subject_prefix schild
		jetstream off
		creds_file /etc/schild/nats.creds
		timeout 5s
	}
}
```

- `streams`: `events` sind Sicherheitsereignisse (Standard: an), `requests` einzelne Anfragen ohne Query, Cookies und Body (Standard: aus).
- `ip_mode`: `truncated` (`/24`, `/48`), `full` oder `none`.
- `endpoint`: Das Beispiel gilt für VictoriaLogs. Loki nimmt `/otlp/v1/logs`, der OTel Collector `/v1/logs`.
- Zugangsdaten: bei OTLP `bearer_token_file` oder `basic_auth`, bei NATS `creds_file`, `nkey_file` oder `token_file`.
- `jetstream`: `on` sendet über JetStream.

Was du beim Betrieb beachten solltest:

- **Zugangsdaten gehören in Dateien:** Schild lehnt Zugangsdaten direkt in URLs sowie `Authorization`- oder `Cookie`-Header unter `headers` ab. Lege Tokens, Passwörter oder NATS-Credentials in eigene Dateien mit Modus `0600` ab, die nur der Benutzer `schild` lesen darf.
- **OTLP/HTTP (VictoriaLogs, Loki, OTel Collector):** Schild sendet gzip-komprimiertes OTLP/HTTP-JSON (`ExportLogsServiceRequest`) mit `service.name: schild-gateway`, `host.name: <node>` und deinen `resource_attributes`. VictoriaLogs übernimmt diese Resource-Attributes automatisch als Stream-Felder.
- **NATS:** Schild verbindet sich mit automatischem Reconnect. Ist der Broker beim Start von Schild nicht erreichbar, startet Schild trotzdem und verbindet sich beim nächsten Versand neu. Ereignisse landen unter `<subject_prefix>.events.<kurztyp>` (zum Beispiel `schild.events.request.blocked`), Anfragen unter `<subject_prefix>.requests`.
- **Im Cluster:** Jeder Server exportiert ausschließlich die Ereignisse und Anfragen, die er selbst bedient hat. Einträge, die ein Server für das Dashboard von anderen Peers nachzieht, werden nicht noch einmal exportiert. Du kannst denselben `export`-Block auf alle Server im Cluster ausrollen; ohne `node_name` trägt jeder Server seinen Hostnamen (`host.name` bzw. `node`).
- **Datenschutz:** `ip_mode truncated` (Standard) kürzt IPv4 auf `/24` und IPv6 auf `/48`, `none` lässt das Feld weg, `full` überträgt die vollständige Adresse. Lokale Aufbewahrungsfristen (`storage`) und Löschungen nach Art. 17 DSGVO im Dashboard greifen nicht auf bereits exportierte Daten im Zielsystem.

## Befehle

| Befehl | Wofür |
| --- | --- |
| `schild init --caddyfile <datei>` | eine Start-Konfiguration schreiben: Schild als Caddy-Distribution mit deinem Caddyfile. Nennt die Zeilen, die das Caddyfile noch braucht, und die Schritte bis zum Wechsel |
| `schild init --upstream <url>` | eine Start-Konfiguration schreiben: Schild hinter einem Webserver vor einer Anwendung |
| `schild run` | starten (prüft vorher die Konfiguration) |
| `schild proxy --listen <adresse> --upstream <url>` | zum Ausprobieren: Schild vor einer Anwendung starten, ohne ein Caddyfile zu schreiben |
| `schild reload` | Änderungen am Caddyfile ohne Neustart übernehmen (siehe [Konfiguration ändern](#konfiguration-ändern)) |
| `schild preflight` | Konfiguration und Speicherplatz prüfen, ohne zu starten |
| `schild ingress validate` | Prüfen, bevor Schild der Webserver wird: das Caddyfile, ob Schild in sein Datenverzeichnis schreiben kann, ob es die Kopie der Zertifikate lesen und schreiben kann und ob es in die Logdateien des Caddyfiles schreiben darf, unter systemd auch nach den Regeln der Unit. Läuft als der Benutzer, als der Schild läuft, auch im Container mit schreibgeschütztem Dateisystem. Mit `--adapt-only` nur das Caddyfile |
| `schild status` | Profil, Backend, eigene IPs, ob Dashboard und Metriken antworten |
| `schild allow …` | eigene IPs freischalten, auflisten, entfernen |
| `schild lock on/off/status` | Zugriffsschutz für Website oder Pfade |
| `schild rules sync local` | eigene Regeln ohne Neustart neu laden (ein `SIGHUP` macht dasselbe) |
| `schild rules sync crowdsec` | jetzt nach Updates im CrowdSec Hub schauen |
| `schild rules reset crowdsec` | CrowdSec-Hub-Regeln auf den Stand des Programms zurücksetzen |
| `schild check` | Server-Check auf diesem Server |
| `schild check install`, `uninstall` | den täglichen Server-Check als systemd-Units einrichten oder wieder entfernen (siehe [Server-Check einrichten](#server-check-einrichten)) |
| `schild firewall run`, `status`, `off` | Sperren von Schild in der Firewall halten, ansehen oder alle wieder herausnehmen (siehe [Sperren in der Firewall](#sperren-in-der-firewall)) |
| `schild token add`, `list`, `revoke`, `log` | Tokens der [Agent-API](#agent-api-einrichten) anlegen, auflisten, widerrufen, Protokoll ansehen |
| `schild portal add`, `list`, `revoke`, `website`, `prune`, `data-from` | Portal-Schlüssel der [Integration-API](04-integration-api.md) anlegen, auflisten, widerrufen, Rechte einer Website setzen, alte Schlüssel entfernen, Daten einer Website ab einem Zeitpunkt liefern |
| `schild audit`, `schild audit check` | das [Protokoll](#protokoll-wer-was-geändert-hat) der Änderungen ansehen und auf Lücken prüfen |
| `schild dashboard setup-code` | den Einmal-Code für die erste Anmeldung noch einmal anzeigen, solange kein Passwort gesetzt ist |
| `schild dashboard reset-password` | Dashboard-Zugang zurücksetzen, neuer Einmal-Code |
| `schild front` | kleiner Front-Proxy vor Schild, falls du keinen Webserver davor hast: reicht nur bei abgelehnter Verbindung direkt an die Anwendung durch, nie bei aktivem Zugriffsschutz |
| `schild health` | Health-Check für Container (fragt `/readyz` ab) |
| `schild version` | Versionen von Schild, Caddy, Coraza und Core Rule Set |

Die Prüfung von Access-Logs (`schild logcheck`) und alle Flags stehen in [gateway/README.md](../../gateway/README.md#commands), `schild help` zeigt sie auf dem Server.

## Bekannte Grenzen

- Schild ist in der Alpha. Befehle, Konfiguration und Dashboard können sich noch ändern.
- Pakete gibt es für Debian und Ubuntu (apt), für dnf noch nicht. Windows und Shared Hosting ohne Root werden nicht unterstützt.
- Den alten Modus `challenge` für ein Szenario gibt es nicht mehr, Schild lehnt ihn ab. Die [Browser-Prüfung](01-funktionen.md#kurze-prüfung-im-browser-und-under-attack) schaltest du pro Website im Dashboard unter „Zugriffsschutz“ ein.
- Sperren bis 24 Stunden liegen im Arbeitsspeicher, auch die von Hand gesetzten. Ein Neustart beendet sie früher, nie später. Sperren über 24 Stunden (7 Tage) überstehen einen Neustart.
- Antworten deiner Anwendung prüft Schild nicht.
- WebSockets gehen bei Websites mit `schild` nur über HTTP/1.1. Über HTTP/2 bietet Schild sie nicht an, Browser nehmen dafür von selbst HTTP/1.1.
- Hinter einem Webserver sieht Schild den TLS-Handshake nicht und kann daraus keinen Fingerabdruck bilden.
- Eine Upstream-Adresse mit Pfad (`http://app:8081/unterordner`) geht nicht.
- Im Dashboard gibt es eine Rolle: Admin.
