---
short: Integration-API
description: "Die Integration-API des Schild Gateways für Portale von Hostern und Agenturen: Portal-Schlüssel anlegen, Sitzung für eine Website öffnen, Traffic und Ereignisse lesen, Regel-Ausnahmen setzen. Jeder Schritt als curl."
---

# Integration-API für Portale

**Status:** Alpha · Stand 24.12.2026 · technische Quelle: [contracts/api/integration.openapi.yaml](../../contracts/api/integration.openapi.yaml)

**Gebaut, noch nicht unabhängig gemessen.** Die Tests des Gateways prüfen die Trennung zwischen zwei Websites mit jeder Operation. Die technische Spezifikation steht in `specs/features/integration-api.md` (FEAT-14).

**Kurz:**

- Über die Integration-API zeigt dein Portal seinen Kund:innen, was das Gateway von ihrer Website sieht: Traffic, gestoppte Anfragen, Ereignisse. Kund:innen können Regel-Ausnahmen für ihre Website setzen.
- Schild liefert nur die API. Die Seiten baut dein Portal, und dein Portal meldet die Kund:innen an. Im Gateway gibt es keinen Kunden-Login.
- Das Backend deines Portals öffnet für jede Website eine kurze Sitzung. Die Sitzung gilt für genau eine Website. Das Gateway prüft das bei jedem Aufruf.
- Die API hat einen eigenen Port und ist ab Werk aus.

## So arbeitet die API

Zwei Dinge musst du auseinanderhalten:

| | Portal-Schlüssel | Sitzung |
| --- | --- | --- |
| Beginnt mit | `spk1_` | `sst1_` |
| Wer legt an | du, auf dem Server des Gateways | das Backend deines Portals, mit dem Portal-Schlüssel |
| Gilt für | die Websites, die du nennst | eine Website |
| Lebt | bis zu 365 Tage | 15 Minuten, einstellbar von 1 bis 60 Minuten |
| Kann | Sitzungen öffnen, seine Websites auflisten | lesen und Ausnahmen setzen, so weit die Rechte reichen |

Der Portal-Schlüssel bleibt im Backend. Er kommt nie in einen Browser. Auch die Sitzung hält dein Backend: Es ruft das Gateway auf und gibt die Daten an deine Seiten weiter.

Dein Portal entscheidet, welche Person welche Website sehen darf. Das Gateway kennt deine Kund:innen nicht. Es stellt sicher, dass eine Sitzung nichts von einer anderen Website liest oder ändert.

## 1. API einschalten

Die API ist ein Modul. Du schaltest sie im JSON von Caddy ein, beim Modul `integrationapi` ([Einstellungen der Module](02-betrieb.md#einstellungen-der-module)):

```json
"integrationapi": {
  "enabled": true,
  "listen": "127.0.0.1:8790"
}
```

Die Änderung gilt nach einem Reload. Läuft dein Portal-Backend auf einem anderen Server, nimmst du eine private Adresse und ein Zertifikat:

```json
"integrationapi": {
  "enabled": true,
  "listen": "10.0.0.5:8790",
  "allowed_hosts": ["schild.intern.example"],
  "tls": {
    "cert_file": "/etc/schild/integration.crt",
    "key_file": "/etc/schild/integration.key"
  }
}
```

Schild nimmt für diesen Port nur Loopback und private Adressen an. Auf einer privaten Adresse verlangt es TLS. Über die Ports deiner Websites ist die API nie erreichbar. `allowed_hosts` nennt die Namen, unter denen dein Backend das Gateway anspricht.

Ob die API läuft, siehst du so:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8790/integration/v0/website
```

`401` heißt: Sie läuft und wartet auf einen Schlüssel.

## 2. Portal-Schlüssel anlegen

Auf dem Server des Gateways:

```bash
schild portal add --website shop.example --website blog.example \
  --allow traffic:read --allow events:read --allow exceptions:write \
  --label "Kundenportal"
```

Schild zeigt den Schlüssel einmal. Es speichert nur seinen SHA-256. Lege den Schlüssel in den Secret-Speicher deines Backends.

Die ID einer Website ist ihr Name aus dem Caddyfile. Das Dashboard zeigt sie dir, oder später `listWebsites`. Ändert sich der Name, gelten die Rechte des Schlüssels für die Website nicht mehr. Mit [`schild { name … }`](02-betrieb.md#websites-im-caddyfile) bleibt er gleich, auch wenn sich die Hosts ändern. Verwaltet dein Portal alle Websites des Gateways, auch künftige, nimmst du `--all-websites` statt `--website`.

| Recht | Erlaubt |
| --- | --- |
| `traffic:read` | Bericht, Listen, die letzten 30 Minuten |
| `events:read` | Ereignisse der Website und Ausnahme-Vorschläge (`GET /events/{event}/exception`) |
| `exceptions:write` | Regel-Ausnahmen lesen, setzen, entfernen; Änderungen der Website lesen |
| `allowlist:write` | Eigene IPs der Website lesen, hinzufügen und entfernen (`no_block`, max. 50) |
| `blocks:write` | Manuelle IP-/CIDR-Sperren nur für diese Website lesen, setzen und entfernen (max. 50) |
| `blocks:release` | Automatische Sperren zu einem Vorfall dieser Website freigeben |
| `access:write` | Zugriffsschutz und Wartungsmodus dieser Website lesen und ändern (ohne Passwörter auszulesen) |
| `addresses:full` | eine Sitzung darf volle IP-Adressen anfordern |

Jedes Recht nennst du einzeln. Keins schließt ein anderes ein.

Weitere Befehle:

```bash
schild portal list                                   # Schlüssel mit ID, Status, Websites, Rechten
schild portal revoke pk_0123456789ab                 # sofort widerrufen, alle Sitzungen enden
schild portal website pk_0123456789ab --website blog.example --allow traffic:read
                                                     # eigene Rechte für eine Website des Schlüssels
schild portal prune                                  # widerrufene und abgelaufene Schlüssel aus der Liste nehmen
```

In einem [Cluster](03-cluster.md) gilt ein Schlüssel auf jedem Server. Du legst ihn auf einem an.

## 3. Sitzung öffnen

Dein Backend öffnet eine Sitzung, sobald eine angemeldete Person die Seite ihrer Website aufruft:

```bash
KEY=spk1_...

curl -s http://127.0.0.1:8790/integration/v0/sessions \
  -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"website":"shop.example","capabilities":["traffic:read","events:read"],"actor":"u-48213","ttl_s":900}'
```

```json
{
  "token": "sst1_...",
  "website": "shop.example",
  "capabilities": ["events:read", "traffic:read"],
  "actor": "u-48213",
  "addresses": "network",
  "expires_at": "2026-11-30T12:15:00Z"
}
```

`actor` ist die ID, unter der dein Portal die Person führt. Nimm eine interne ID, keinen Namen und keine E-Mail-Adresse: Der Wert steht im Protokoll des Gateways.

Fordere nur die Rechte an, die die Seite braucht. Verlangt die Sitzung mehr, als der Schlüssel für diese Website erlaubt, antwortet das Gateway mit `403` und dem Code `capability_required`. Es kürzt nichts stillschweigend.

Welche Websites der Schlüssel kennt und was er für jede erlaubt:

```bash
curl -s http://127.0.0.1:8790/integration/v0/websites -H "Authorization: Bearer $KEY"
```

## 4. Lesen

Alle weiteren Aufrufe nutzen die Sitzung. Keiner nimmt eine Website-ID: Die Website steht in der Sitzung.

```bash
S=sst1_...
API=http://127.0.0.1:8790/integration/v0

curl -s $API/website   -H "Authorization: Bearer $S"    # Name, Hosts, Schutz, Status
curl -s "$API/report?range=7d" -H "Authorization: Bearer $S"
curl -s $API/realtime  -H "Authorization: Bearer $S"    # die letzten 30 Minuten
curl -s "$API/breakdown?by=path&range=24h" -H "Authorization: Bearer $S"
curl -s "$API/events?outcome=blocked&limit=50" -H "Authorization: Bearer $S"
curl -s $API/events/0b9f3c52-7a41-4e0d-9c1e-5d2f8a6b7c90 -H "Authorization: Bearer $S"
```

Der Bericht enthält die Kennzahlen des Zeitraums und des Zeitraums davor, eine Zeitreihe, Markierungen für Vorfälle und Angriffswellen sowie die Top-Listen. `range` nimmt Stunden oder Tage (`24h`, `7d`, `30d`), höchstens 90 Tage. Mit `filter=country:DE` oder `filter=path:/checkout` schränkst du die Kennzahlen ein, mit höchstens zwei Filtern.

Drei Dinge solltest du beim Bauen der Seiten wissen:

- **Zähler und Listen einer Website schließen alle zehn Minuten ab.** Die neuesten Anfragen erscheinen im Bericht, wenn ihr Abschnitt vorbei ist. Aktuell bis auf Sekunden sind `realtime`, die Ereignisse und jede Abfrage mit zwei Filtern.
- **Ein Bericht wird 30 Sekunden aus dem Speicher beantwortet.** Rufst du ihn in dieser Zeit mit denselben Parametern noch einmal ab, bekommst du dieselbe Antwort.
- **Eine Kennzahl kann `null` sein.** `unavailable` nennt dann den Grund. `exact: false` heißt: geschätzt. `partial: true` heißt: Der Zeitraum war nicht ganz abgedeckt.

Sucht jemand eine Vorfallnummer von der Sperrseite, findest du die Ereignisse so:

```bash
curl -s "$API/events?incident=K7QM-2D4X" -H "Authorization: Bearer $S"
```

## 5. Regel-Ausnahmen setzen

Stoppt eine Regel eine erwünschte Anfrage, kann die Kundin für ihre Website eine Ausnahme setzen. Die Sitzung braucht dafür `exceptions:write`.

Das Ereignis nennt unter `matches` die Regeln, die angeschlagen haben. `exception: yes` heißt: Für diese Regel kannst du eine Ausnahme setzen.

```bash
curl -s $API/exceptions \
  -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"path":"/checkout","target":"ARGS:note","rules":["942100"],"reason":"Bestellnotizen enthalten freien Text"}'
```

Die Ausnahme gilt sofort, nur für die Hosts dieser Website, nur für diesen Pfad und nur für diesen einen Wert (`ARGS:note` ist der Parameter `note`). Eine ganze Regel schaltet die API nicht ab.

```bash
curl -s $API/exceptions -H "Authorization: Bearer $S"            # auflisten
curl -s $API/exceptions/$ID/remove \
  -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"reason":"nicht mehr nötig"}'                             # entfernen
curl -s $API/changes -H "Authorization: Bearer $S"               # was an der Website geändert wurde
```

`$ID` ist die `id` der Ausnahme aus der Liste: ein Text aus 64 Hex-Zeichen. Er ist auf jedem Gateway eines Clusters derselbe. Bis 0.1.0-alpha.15 war die `id` eine Zahl.

Eine Ausnahme gilt für einen Wert auf einem Pfad. Setzt du für denselben Wert weitere Regeln, kommen sie zur bestehenden Ausnahme dazu.

Die Liste zeigt auch die Ausnahmen, die du als Betreiber gesetzt hast. Entfernen kann eine Sitzung nur, was über die API gesetzt wurde. Hast du als Betreiber für denselben Wert eigene Regeln ausgenommen, bleiben sie beim Entfernen stehen.

Eine Website hält über die API höchstens 50 Ausnahmen und nimmt 60 Änderungen pro Stunde an. Darüber antwortet das Gateway mit `429` und dem Code `write_budget`.

## 5a. Eigene IPs, Sperren und Zugriffsschutz

Mit den passenden Rechten verwaltet dein Portal auch die übrigen Schutzfunktionen pro Website, ohne andere Websites auf demselben Gateway zu beeinflussen:

```bash
# Eigene IP der Website (allowlist:write, immer no_block, IPv4 <= /24, IPv6 <= /48)
curl -s $API/allowlist -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"ip":"203.0.113.10","label":"Büro Kundin"}'
curl -s $API/allowlist -H "Authorization: Bearer $S"
curl -s -X DELETE $API/allowlist/wa_0123456789ab -H "Authorization: Bearer $S"

# Manuelle Sperre nur für diese Website (blocks:write, nie in der Host-Firewall)
curl -s $API/blocks -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"ip":"198.51.100.7","duration_s":3600,"reason":"Scraper auf Checkout"}'
curl -s $API/blocks -H "Authorization: Bearer $S"
curl -s -X DELETE $API/blocks/wb_0123456789ab -H "Authorization: Bearer $S"

# Automatische Sperre eines Vorfalls dieser Website freigeben (blocks:release)
curl -s $API/blocks/K7QM-2D4X/release -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"reason":"Zahlungs-Webhook"}'

# Zugriffsschutz und Wartungsmodus der Website (access:write)
curl -s $API/access -H "Authorization: Bearer $S"
curl -s -X PUT $API/access -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"scope":"site","password":"geheim-mindestens-8","own_networks":true,"message":"Staging"}'
curl -s -X PUT $API/maintenance -H "Authorization: Bearer $S" -H "Content-Type: application/json" \
  -d '{"enabled":true,"message":"Kurze Wartung"}'
```

Eigene IPs der Website haben immer Vorrang vor manuellen Sperren derselben Website. Über die Agent-API (`portal:write`) kann dein Betriebs-Backend außerdem Rechte pro Website (`PUT/DELETE /agent/v0/portal-keys/{key}/websites/{website}`) und `data_from` (`PUT /agent/v0/portal-keys/data-from/{website}`) ohne Shell-Zugang pflegen.

## 6. Sitzung beenden

Meldet sich die Person im Portal ab, beendest du die Sitzung:

```bash
curl -s -X DELETE $API/session -H "Authorization: Bearer $S"
```

Sonst endet sie mit ihrer Zeit. Antwortet ein Aufruf mit `401`, öffnest du eine neue. Eine Sitzung endet auch sofort, wenn du ihren Schlüssel widerrufst oder ihm ein Recht nimmst, das sie hält.

## Was du absichern musst

- **Text von außen.** Pfade, Hosts, User-Agents, Listeneinträge und Begründungen stammen von Besucher:innen oder Kund:innen. Im OpenAPI-Dokument tragen diese Felder `x-untrusted: true`. Das Gateway ersetzt Steuerzeichen und kürzt die Länge. HTML maskieren musst du selbst, bevor du die Werte anzeigst.
- **Die Zuordnung.** Dein Backend nennt beim Öffnen der Sitzung die Website. Prüfe an dieser Stelle, dass die angemeldete Person diese Website sehen darf.
- **Der Schlüssel.** Wer ihn hat, liest alle Websites des Schlüssels. Gib einem Portal nur die Websites und Rechte, die es braucht, und widerrufe ihn bei Verdacht mit `schild portal revoke`.

## IP-Adressen

Ein Ereignis zeigt den Client ab Werk als Netz (`203.0.113.0/24`, bei IPv6 ein /48) und als Pseudonym. Das Pseudonym ist pro Website verschieden: Zwei Websites können ihre Besucher:innen darüber nicht abgleichen.

Volle Adressen bekommt eine Sitzung nur, wenn der Schlüssel `addresses:full` für die Website erlaubt und die Sitzung mit `"addresses":"full"` geöffnet wird. Kläre vorher, ob du sie deinen Kund:innen zeigen darfst. Das Gateway liefert eine Adresse nur, solange es sie speichert (`retention.raw_ip_days`).

## Wenn eine Website den Besitzer wechselt

Übernimmt jemand eine Domain, soll er die Ereignisse des Vorgängers nicht sehen. Du setzt dafür einen Zeitpunkt, vor dem die API für diese Website nichts liefert:

```bash
schild portal data-from shop.example now
schild portal data-from shop.example 2026-11-30T12:00:00Z
schild portal data-from shop.example none     # Grenze wieder entfernen
```

`getWebsite` nennt den Zeitpunkt als `data_from`.

## Protokoll

Jede Änderung über die API steht im [Protokoll](02-betrieb.md#protokoll-wer-was-geändert-hat) des Gateways: mit der ID des Schlüssels, der Sitzung, dem `actor` und der Begründung. Abgelehnte Aufrufe stehen dort auch. Auf dem Server liest du sie mit `schild audit`.

## Fehler und Grenzen

Fehler kommen als Problem-Details nach RFC 9457. `code` ist der feste Grund, `detail` sagt, was zu ändern ist.

| Status | Code | Bedeutung |
| --- | --- | --- |
| 400 | `invalid` | ein Parameter oder der Body passt nicht |
| 401 | `unauthenticated` | Schlüssel oder Sitzung fehlt, ist abgelaufen, beendet oder widerrufen |
| 403 | `capability_required` | das Recht fehlt, oder der Schlüssel erlaubt die Website nicht |
| 403 | `forbidden` | Aufruf aus einem Browser, unter fremdem Host oder mit dem falschen Token-Typ |
| 404 | `not_found` | gibt es für diese Website nicht |
| 409 | `not_own` | die Ausnahme hat der Betreiber gesetzt |
| 409 | `filter_unavailable` | dieser Filter geht nur für die letzten 48 Stunden |
| 429 | `rate_limited`, `write_budget` | zu viele Aufrufe oder Änderungen; `Retry-After` nennt die Wartezeit |

Eine ID einer anderen Website beantwortet das Gateway genau wie eine unbekannte ID: mit `404`.

| Grenze | Wert | Schlüssel beim Modul `integrationapi` |
| --- | --- | --- |
| Aufrufe pro Schlüssel und pro Sitzung | 600 pro Minute, 8 gleichzeitig | `requests_per_minute`, `max_concurrent` |
| Aufrufe aller Portale gleichzeitig | 32 | `max_concurrent_total` |
| neue Sitzungen pro Schlüssel | 600 pro Minute | `sessions_per_minute` |
| Änderungen pro Website | 60 pro Stunde | `writes_per_hour` |
| Änderungen aller Portale | 600 pro Stunde | `gateway_writes_per_hour` |
| Anfrage, Antwort, Seite | 4 KiB, 1 MiB, 200 Einträge | fest |
| Portal-Schlüssel pro Gateway | 64 | fest |

Das Gateway führt ab Werk eigene Zahlen für 32 Websites (`websites.max_tracked` beim Modul `monitoring`, einstellbar bis `4096`). Jede weitere Website zählt in einen gemeinsamen Topf. Für sie liefert die API Ereignisse und Ausnahmen; der Bericht bleibt für sie leer.

Die ganze API mit allen Feldern, Einheiten und Beispielen liefert das Gateway selbst:

```bash
curl -s $API/openapi.json -H "Authorization: Bearer $KEY"
```
