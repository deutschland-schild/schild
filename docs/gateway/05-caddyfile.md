---
short: Alle Einstellungen
description: "Alle Einstellungen des Schild Gateways in einem Caddyfile: jede Zeile mit Bedeutung, erlaubten Werten und dem Wert ab Werk. Auf der Website zum Anklicken."
---

# Alle Einstellungen im Caddyfile

**Status:** Alpha · Stand 28.12.2026 · technische Quelle: `gateway/feature/*/config`

Hier steht jede Einstellung des Schild Gateways in einem Caddyfile, mit den Werten ab Werk. Zeilen mit `#` am Anfang sind ab Werk nicht gesetzt, dort steht ein Beispiel. Was eine Zeile genau tut, steht in den Tabellen darunter.

Schreib in dein eigenes Caddyfile nur, was anders sein soll. Was dort steht, kannst du im Dashboard nicht mehr ändern. Kopierst du alles, sind auch die Einstellungen fest, die du sonst mit einem Klick umstellst.

```caddyfile
{
	schild {
		# node_name web-1  # sonst der Name des Servers
		data_dir /var/lib/schild  # Datenbank und Zertifikate
		# health 0.0.0.0:8081  # Prüfung für einen Load Balancer
		profile production  # test sperrt nichts

		dashboard 127.0.0.1:8788 {  # Adresse des Dashboards, oder off
			session_ttl 12h  # so lange bleibst du angemeldet
			# allowed_hosts schild.example.net  # weitere Namen fürs Dashboard
			# tls /etc/schild/cert.pem /etc/schild/key.pem  # Zertifikat und Schlüssel
		}

		waf {  # prüft jede Anfrage
			eval_timeout 1s  # höchstens so lange je Anfrage
			max_concurrent_evals 0  # 0 = passend zum Prozessor
			queue_wait 100ms  # Wartezeit, wenn viel los ist
			crs {  # OWASP Core Rule Set
				mode block  # off, detect oder block
				paranoia_level 1  # Strenge, 1 bis 4
				inbound_anomaly_threshold 5  # ab so vielen Punkten sperren
				livewire_exception on  # Ausnahme für Laravel Livewire
				# disabled_rules 942100 942110  # einzelne Regeln ausschalten
			}
			crowdsec {  # Regeln vom CrowdSec Hub
				mode detect  # off, detect oder block
				auto_update on  # neue Regeln selbst holen
				auto_update_interval 1h  # so oft nachsehen
				settling 24h  # neue Regeln erkennen erst nur
				# pin 0123456789abcdef0123456789abcdef01234567  # fester Stand statt Updates
				# disabled_rules crowdsecurity/vpatch-CVE-2026-1207  # einzelne Regeln ausschalten
			}
			local {  # deine eigenen Regeln
				mode block  # off, detect oder block
				dir /etc/schild/rules.d  # Ordner mit deinen *.conf
				# disabled_rules 1001  # einzelne Regeln ausschalten
			}
		}

		behaviour {  # Muster über mehrere Anfragen
			presets wordpress joomla drupal nextcloud typo3 laravel generic  # deine Anwendungen
			scenario login_bruteforce {  # Passwort-Raten
				mode block  # off, detect oder block
				count 5  # Fehlversuche …
				window 1m  # … in dieser Zeit
				slow_count 30  # langsames Raten: so viele …
				slow_window 1h  # … in dieser Zeit
			}
			scenario credential_stuffing {  # Ausprobieren von Zugangsdaten
				mode block
				count 10  # verschiedene Benutzernamen
				window 10m
			}
			scenario path_probing {  # Suche nach Schwachstellen
				mode block
				count 20  # Pfade mit 404 oder 403
				window 1m
			}
			scenario aggressive_crawl {  # Aggressives Abrufen
				mode detect
				count 120  # Seitenaufrufe
				window 1m
				baseline_factor 10  # und das 10-Fache des Üblichen
			}
			scenario waf_repeat {  # Wiederholte Angriffsversuche
				mode block
				count 2  # verschiedene WAF-Regeln
				window 1m
			}
			# preset_limits_mode detect  # ein Modus für alle Vorlagen
			# preset_limit preset-wordpress-search block  # Modus einer einzelnen Vorlage
			# rate_limit suche {  # ein eigenes Limit
			# 	label "Suche im Shop"  # Name im Dashboard
			# 	route /suche  # für diesen Pfad
			# 	methods GET POST  # nur diese Methoden
			# 	limit 5  # Anfragen je Absender …
			# 	window 1m  # … in dieser Zeit
			# 	burst 5  # so viele auf einmal
			# 	mode block  # off, detect oder block
			# 	website shop.example  # nur auf dieser Website
			# 	confirm_website_wide on  # nötig für Limits auf alle Pfade
			# }
			distributed {  # Wellen von vielen Adressen
				learning 14d  # so lange nur erkennen
				# routes /mein-login  # weitere Login-Pfade
				detector route_wave {  # Ansturm auf eine Route
					mode detect  # off, detect oder block
					count 30  # Fehlversuche …
					window 1m  # … in dieser Zeit
					factor 5  # und das 5-Fache des Üblichen
				}
				detector account_wave {  # ein Konto, viele Adressen
					mode detect
					count 10  # Fehlversuche
					window 10m
				}
				detector shape_wave {  # gleiche Anfrage, viele Adressen
					mode detect
					count 20  # Adressen
					window 1m
				}
				detector fingerprint_cluster {  # gleicher Fingerabdruck
					mode detect
					count 20  # Adressen
					window 5m
				}
				detector inconsistency {  # widersprüchliche Browser-Angaben
					mode detect
					count 20  # Fehlversuche
					window 5m
				}
				route_tighten {  # Antwort: Route einschränken
					duration 20m  # so lange beim ersten Mal
					max_duration 2h  # höchstens so lange
					limit_per_minute 10  # Anmeldeversuche pro Minute
				}
				account_slowdown {  # Antwort: Konto verlangsamen
					start 5s  # erste Wartezeit
					max 1m  # längste Wartezeit
				}
				# ja4_header X-JA4  # Fingerabdruck vom Proxy davor
			}
		}

		limits {  # harte Grenzen für jede Anfrage
			waiting_page on  # Warteseite statt Fehlerseite
			expose_server_headers off  # Server und Via entfernen
			request_body_limit 12.5MiB  # größter Body
			raw_body_limit 128KiB  # größter Body ohne Formular
			body {  # Bodys, die gerade ankommen
				max_per_client 8  # gleichzeitig je Absender
				max_per_network 32  # gleichzeitig je Netz
				max_in_flight 0  # insgesamt, 0 = nach Speicher
				max_in_flight_size 4GiB  # zusammen höchstens so groß
				max_waiting_size_per_client 64MiB  # Warten auf die Anwendung
				max_waiting_size_per_network 256MiB
				max_waiting_size 0B  # insgesamt, 0B = nach Speicher
				max_large_in_flight 0  # große Bodys, 0 = nach Speicher
			}
			requests {  # Anfragen, die auf die Anwendung warten
				max_waiting_per_client 1024
				max_waiting_per_network 4096
				max_waiting 0  # insgesamt, 0 = nach Speicher
			}
			connections {  # offene Verbindungen
				max_per_client 2048
				max_per_network 8192
				max_open 0  # insgesamt, 0 = nach Speicher
			}
		}

		# allowlist {  # deine eigenen Adressen
		# 	entry 203.0.113.42 {  # IP, Netz oder DynDNS-Name
		# 		label "Büro"  # Name im Dashboard
		# 		level no_block  # prüfen, aber nie sperren
		# 		quiet off  # nur mit bypass_waf: nicht in Ereignissen, Anfragen und Traffic erfassen
		# 		expires never  # oder eine Zeit in UTC
		# 	}
		# }

		bots {  # echte Suchmaschinen erkennen
			auto_update on  # Adresslisten täglich holen
			verify {
				ranges on  # mit den Adresslisten vergleichen
				fcrdns off  # im DNS nachfragen
			}
			# robots_upstream http://127.0.0.1:3000  # deine Anwendung, für robots.txt
		}

		geo {  # Land und Netz einer Adresse
			provider dbip  # dbip, ipinfo oder maxmind
			database_file /var/lib/schild/geo/geo.mmdb  # mitgelieferte Datenbank
			# token_file /etc/schild/geo.token  # Zugang bei ipinfo oder maxmind
			# databases GeoLite2-Country GeoLite2-ASN  # welche geladen werden
			# auto_update_interval 24h  # so oft nachsehen
		}

		storage {  # Ereignisse in schild.db
			keep_raw_ips 14d  # danach wird die IP gekürzt
			keep_events 14d  # danach gelöscht
			keep_summaries 90d  # Zahlen pro Tag
			max_size 100MiB  # größer wird schild.db nicht
		}

		audit_log {  # wer was geändert hat
			keep 365d  # oder unlimited
			# output file /var/log/schild/audit.log  # Kopie, auch: output stdout
		}

		monitoring {  # Traffic und Server, oder off
			host on  # auch CPU, Speicher, Platten
			# mounts / /var  # nur diese Platten
			# interfaces eth0  # nur diese Netzwerkkarten
			keep {  # so lange bleiben die Zahlen
				ten_seconds 6h  # alle 10 Sekunden
				minute 48h  # pro Minute
				ten_minutes 14d  # alle 10 Minuten
			}
			requests {  # einzelne Anfragen, oder off
				keep 30d  # höchstens keep_raw_ips
				max_size 512MiB  # danach gehen die ältesten
			}
			websites {  # Zahlen je Website
				max_tracked 32  # so viele Websites einzeln
				top_lists full  # full, small oder off
				top_lists_active_cap 0  # 0 = für alle
				max_size 0B  # 0B = ergibt sich von selbst
			}
		}

		metrics 127.0.0.1:9101  # Adresse für Prometheus

		server_check {  # Prüfung deines Servers
			report_dir /var/lib/schild/host-check  # hier liegen die Berichte
			keep_reports 30  # so viele bleiben
		}

		agent_api 127.0.0.1:8789 {  # für KI-Agenten, oder off
			requests_per_minute_per_token 120
			max_concurrent_per_token 2  # Aufrufe gleichzeitig
			keep_log 30d  # Protokoll der Aufrufe
			block_writes_per_hour_per_token 600  # Sperren setzen und aufheben
			max_agent_blocks 2000  # Sperren von allen Agenten
		}

		# integration_api 127.0.0.1:8790 {  # für Portale von Hostern
		# 	allowed_hosts schild.portal.example  # weitere Namen
		# 	tls /etc/schild/portal.pem /etc/schild/portal-key.pem  # Zertifikat und Schlüssel
		# 	requests_per_minute_per_key 600
		# 	max_concurrent_per_key 8  # Aufrufe gleichzeitig
		# 	sessions_per_minute_per_key 600  # neue Sitzungen
		# 	writes_per_hour_per_website 60  # Änderungen je Website
		# 	writes_per_hour 600  # Änderungen insgesamt
		# 	max_concurrent 32  # Aufrufe aller Portale
		# }

		# cluster 10.0.0.2:8790 {  # mehrere Server gemeinsam
		# 	secret_file /etc/schild/cluster.secret  # auf allen Servern gleich
		# 	peers 10.0.0.1:8790 10.0.0.3:8790  # die anderen Server
		# 	advertise 10.0.0.2:8790  # so erreichen dich die anderen
		# 	allow_public_listen off  # nur private Adressen
		# }

		export {  # Ereignisse an andere Systeme
			streams {
				events on  # Ereignisse
				requests off  # auch einzelne Anfragen
			}
			ip_mode truncated  # truncated, full oder none
			queue_size 8192  # so viel darf warten
			batch_size 500  # so viel auf einmal
			flush_interval 1s  # spätestens dann senden
			# otlp https://otel.example.net {  # an OpenTelemetry
			# 	bearer_token_file /etc/schild/otlp.token  # Anmeldung mit Token
			# 	basic_auth {  # oder mit Benutzer und Passwort
			# 		username schild
			# 		password_file /etc/schild/otlp.password
			# 	}
			# 	headers {
			# 		X-Tenant shop  # Name und Wert, frei wählbar
			# 	}
			# 	resource_attributes {
			# 		deployment.environment production  # Name und Wert, frei wählbar
			# 	}
			# 	timeout 5s
			# }
			# nats nats://127.0.0.1:4222 {  # an NATS
			# 	subject_prefix schild  # Anfang jedes Themas
			# 	jetstream off  # mit Bestätigung senden
			# 	creds_file /etc/schild/nats.creds  # eine dieser drei Anmeldungen
			# 	nkey_file /etc/schild/nats.nkey
			# 	token_file /etc/schild/nats.token
			# 	ca_file /etc/schild/nats-ca.pem  # eigene Zertifizierungsstelle
			# 	timeout 5s
			# }
		}
	}
}

shop.example {
	schild {  # schaltet Schild für diese Website ein
		# name shop  # Name im Dashboard
		# waf {  # anders als beim Gateway
		# 	crs detect  # off, detect oder block
		# 	crowdsec off
		# 	local block
		# }
	}
	reverse_proxy 127.0.0.1:3000  # deine Anwendung
}
```

Zeiten schreibst du mit Einheit, zum Beispiel `500ms`, `10s`, `5m`, `12h` oder `30d`. Größen auch: `10MB` sind 10 Millionen Bytes, `10MiB` sind 10 × 1024 × 1024 Bytes. Wie das Caddyfile und das Dashboard zusammenspielen, steht unter [Caddyfile und Dashboard](02-betrieb.md#caddyfile-und-dashboard).

## Gateway

Diese Zeilen stehen direkt in `schild { … }`. Eine Änderung gilt nach einem Neustart.

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `node_name` | Name dieses Gateways im Dashboard, in den Logs und im Cluster. Ohne die Zeile nimmt Schild den ersten Teil des Hostnamens. | Kleinbuchstaben, Ziffern und `-`, höchstens 63 Zeichen | nein |
| `data_dir` | Ordner für Datenbanken und Zertifikate. Fehlt die Zeile, gilt die Umgebungsvariable `SCHILD_DATA_DIR`. | ein Pfad | nein |
| `health` | Eigener Port, der nur sagt, ob das Gateway bereit ist. Gedacht für einen Load Balancer. Ohne die Zeile gibt es ihn nicht. | Adresse und Port | nein |
| `profile` | Mit `test` sperrt Schild gar nichts und zeichnet nur auf, was es sperren würde. Die veröffentlichten Versionen lehnen `test` ab. | `production` oder `test` | nein |

## `dashboard`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Dashboard von außen erreichen](02-betrieb.md#dashboard-von-außen-erreichen).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `dashboard` | Adresse, auf der das Dashboard hört. Außerhalb von `127.0.0.1` braucht es ein Zertifikat. | Adresse und Port, oder `off` | nein |
| `dashboard.session_ttl` | So lange bleibst du nach dem Anmelden angemeldet. | `5m` bis `24h` | nein |
| `dashboard.allowed_hosts` | Weitere Namen, unter denen du das Dashboard öffnest. `localhost` und IP-Adressen gehen immer. | bis zu 32 Namen ohne Port | nein |
| `dashboard.tls` | Zertifikat und Schlüssel, in dieser Reihenfolge. | zwei absolute Pfade | nein |

## `waf`

Eine Änderung gilt nach einem Neustart, bei `mode` zwischen `detect` und `block` nach einem Reload. Mehr dazu: [Regeln einstellen](02-betrieb.md#regeln-einstellen).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `waf` | Die Web Application Firewall prüft jede Anfrage mit drei Sammlungen von Regeln. | ein Block | nein |
| `waf.eval_timeout` | So lange dürfen die Regeln für eine Anfrage brauchen. Dauert es länger, antwortet Schild mit 503 und lässt die Anfrage nicht ungeprüft durch. | `5ms` bis `10s` | nein |
| `waf.max_concurrent_evals` | So viele Anfragen prüft Schild gleichzeitig. Bei `0` richtet es sich nach den Prozessoren. | `0` oder `2` bis `1024` | nein |
| `waf.queue_wait` | So lange wartet eine Anfrage auf einen freien Platz zur Prüfung. Danach antwortet Schild mit 503. | `1ms` bis `10s` | nein |
| `waf.crs` | Das OWASP Core Rule Set: allgemeine Regeln gegen typische Angriffsversuche. | ein Block | nein |
| `waf.crs.mode` | Was das Core Rule Set mit einem Treffer macht. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | ja |
| `waf.crs.paranoia_level` | Wie streng das Core Rule Set prüft. Höhere Stufen finden mehr und treffen öfter auch harmlose Anfragen. | `1` bis `4` | ja |
| `waf.crs.inbound_anomaly_threshold` | Jede passende Regel gibt Punkte. Ab dieser Summe sperrt Schild. Ein kleinerer Wert ist strenger. | `1` bis `100` | ja |
| `waf.crs.livewire_exception` | Lässt den signierten Snapshot von Laravel Livewire ungeprüft, weil er sonst Fehlalarme auslöst. | `on` oder `off` | nein |
| `waf.crs.disabled_rules` | Regeln, die nicht laufen sollen, mehrere in einer Zeile. Im Dashboard schaltest du weitere aus, diese hier bleiben immer aus. | Nummern wie `942100` | nein |
| `waf.crowdsec` | Virtuelle Patches aus dem CrowdSec Hub gegen bekannte Lücken. | ein Block | nein |
| `waf.crowdsec.mode` | Was diese Regeln mit einem Treffer machen. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | ja |
| `waf.crowdsec.auto_update` | Holt neue Regeln vom CrowdSec Hub. Mit `off` fragt Schild dort nicht mehr nach, die geladenen Regeln bleiben. | `on` oder `off` | nein |
| `waf.crowdsec.auto_update_interval` | So oft sieht Schild nach neuen Regeln. | `5m` bis `7d` | nein |
| `waf.crowdsec.settling` | So lange erkennt eine neue Regel aus einem Update nur. Danach sperrt sie, wenn `mode` auf `block` steht. | `0` bis `30d` | nein |
| `waf.crowdsec.pin` | Hält die Regeln auf einem festen Stand des Hubs. Updates holt Schild dann nicht mehr. | ein Commit mit 40 Hex-Ziffern | nein |
| `waf.crowdsec.disabled_rules` | Regeln, die nicht laufen sollen, mehrere in einer Zeile. | Namen wie `crowdsecurity/vpatch-CVE-2026-1207` | nein |
| `waf.local` | Deine eigenen Regeln. | ein Block | nein |
| `waf.local.mode` | Was deine Regeln mit einem Treffer machen. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | ja |
| `waf.local.dir` | Ordner mit deinen Regeln. Schild liest alle Dateien `*.conf` in der Reihenfolge ihrer Namen. | ein absoluter Pfad | nein |
| `waf.local.disabled_rules` | Regeln, die nicht laufen sollen, mehrere in einer Zeile. | die Nummern deiner Regeln | nein |

## `behaviour`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Szenarien und Limits](01-funktionen.md#szenarien-und-limits) und [Verteilte Angriffe](01-funktionen.md#verteilte-angriffe).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `behaviour` | Schild achtet darauf, wie sich ein Absender über mehrere Anfragen verhält. | ein Block | nein |
| `behaviour.presets` | Für diese Anwendungen kennt Schild die Login-Pfade und bringt Vorlagen für Limits mit. | `wordpress`, `joomla`, `drupal`, `nextcloud`, `typo3`, `laravel`, `generic` | nein |
| `behaviour.scenario` | Ein Muster, an dem Schild einen Angriff erkennt. Jedes der fünf Szenarien hat seinen eigenen Block. | `login_bruteforce`, `credential_stuffing`, `path_probing`, `aggressive_crawl`, `waf_repeat` | nein |
| `behaviour.scenario.mode` | Was passiert, wenn das Szenario anschlägt. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | ja |
| `behaviour.scenario.count` | Ab dieser Zahl schlägt das Szenario an. Was gezählt wird, hängt vom Szenario ab. | `2` bis `100000`, bei `aggressive_crawl` ab `10` | ja |
| `behaviour.scenario.window` | In dieser Zeit muss `count` erreicht sein. | `1s` bis `24h`, bei `aggressive_crawl` `10s` bis `1h` | ja |
| `behaviour.scenario.slow_count` | Zweite Schwelle für langsame Angriffe, die `count` nie erreichen. Bei `aggressive_crawl` gibt es sie nicht. | `2` bis `100000` | ja |
| `behaviour.scenario.slow_window` | In dieser Zeit muss `slow_count` erreicht sein. | `1m` bis `24h` | ja |
| `behaviour.scenario.baseline_factor` | Nur bei `aggressive_crawl`: Der Absender muss außerdem so viele Male mehr abrufen, als auf dieser Website üblich ist. | `2` bis `1000` | ja |
| `behaviour.preset_limits_mode` | Ein Modus für alle Vorlagen, die keine eigene Zeile `preset_limit` haben. Ohne die Zeile gilt für jede Vorlage die Empfehlung. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | nein |
| `behaviour.preset_limit` | Der Modus einer einzelnen Vorlage. Erst kommt ihre Kennung, dann der Modus. | eine Kennung wie `preset-wordpress-login` und `off`, `detect` oder `block` | nein |
| `behaviour.rate_limit` | Ein eigenes Limit: So viele Anfragen darf ein Absender an einen Pfad schicken. Der Name dahinter ist frei. Weitere Limits legst du im Dashboard an. | Kleinbuchstaben, Ziffern und `-` | nein |
| `behaviour.rate_limit.label` | Name des Limits im Dashboard. | höchstens 64 Zeichen | nein |
| `behaviour.rate_limit.route` | Pfad, für den das Limit gilt. `*` steht für beliebige Zeichen. | ein Pfad mit `/` am Anfang | nein |
| `behaviour.rate_limit.methods` | Das Limit zählt nur diese Methoden. Ohne die Zeile zählt es alle. | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` | nein |
| `behaviour.rate_limit.limit` | So viele Anfragen sind in `window` erlaubt. | `1` bis `100000` | nein |
| `behaviour.rate_limit.window` | Zeit, auf die sich `limit` bezieht. | zum Beispiel `10s`, `1m` oder `1h` | nein |
| `behaviour.rate_limit.burst` | So viele Anfragen dürfen direkt hintereinander kommen. Ohne die Zeile gilt der Wert von `limit`. | `1` bis `100000` | nein |
| `behaviour.rate_limit.mode` | Was bei zu vielen Anfragen passiert. Ohne die Zeile erkennt das Limit nur. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | nein |
| `behaviour.rate_limit.website` | Das Limit gilt nur auf dieser Website. Ohne die Zeile gilt es auf allen. | ein Hostname | nein |
| `behaviour.rate_limit.confirm_website_wide` | Bestätigt, dass ein Limit für die ganze Website gewollt ist. Ohne die Zeile lehnt Schild einen Pfad wie `/*` ab. | `on` oder `off` | nein |
| `behaviour.distributed` | Angriffe, die über viele Adressen laufen. Schild antwortet am Ziel und sperrt dabei keine Adressen. | ein Block | nein |
| `behaviour.distributed.learning` | So lange lernt Schild nach dem ersten Start, was bei dir normal ist. Bis dahin erkennt es Wellen nur. | `14d` bis `365d` | nein |
| `behaviour.distributed.routes` | Weitere Pfade, die Schild wie einen Login überwacht. | bis zu 64 Pfade | nein |
| `behaviour.distributed.detector` | Erkennt eine Art von Welle. Jede der fünf Erkennungen hat ihren eigenen Block. | `route_wave`, `account_wave`, `shape_wave`, `fingerprint_cluster`, `inconsistency` | nein |
| `behaviour.distributed.detector.mode` | Was bei einer Welle passiert. Bei `block` schränkt Schild die Route ein, verlangsamt das Konto oder lehnt genau diese Anfrage ab. Im Dashboard heißt das „Reagieren“. | `off`, `detect` oder `block` | ja |
| `behaviour.distributed.detector.count` | Ab dieser Zahl schlägt die Erkennung an. | `3` bis `100000` | ja |
| `behaviour.distributed.detector.window` | In dieser Zeit muss `count` erreicht sein. | `30s` bis `1h` | ja |
| `behaviour.distributed.detector.factor` | Es müssen außerdem so viele Male mehr sein als üblich. Ab Werk nutzt das nur `route_wave`. | `2` bis `1000` | ja |
| `behaviour.distributed.route_tighten` | Alle Anmeldeversuche ohne Sitzung teilen sich auf der angegriffenen Route ein Limit. | ein Block | nein |
| `behaviour.distributed.route_tighten.duration` | So lange gilt das Limit nach einer Welle. Jede weitere Welle verlängert es. | `1m` bis `2h` | nein |
| `behaviour.distributed.route_tighten.max_duration` | Länger als das gilt es nie. | `1m` bis `2h` | nein |
| `behaviour.distributed.route_tighten.limit_per_minute` | So viele Anmeldeversuche pro Minute gehen dann noch durch. | `1` bis `10000` | nein |
| `behaviour.distributed.account_slowdown` | Anmeldeversuche an einem angegriffenen Konto müssen warten, jeder doppelt so lange wie der davor. Gesperrt wird das Konto nie. | ein Block | nein |
| `behaviour.distributed.account_slowdown.start` | Wartezeit beim ersten Versuch. | `1s` bis `1m` | nein |
| `behaviour.distributed.account_slowdown.max` | Länger als das wartet kein Versuch. | `5s` bis `5m` | nein |
| `behaviour.distributed.ja4_header` | Kopfzeile, in der ein Proxy vor Schild den TLS-Fingerabdruck (JA4) mitschickt. | Name einer Kopfzeile | nein |

## `limits`

Eine Änderung gilt nach einem Neustart, bei `waiting_page` und `expose_server_headers` nach einem Reload. „Netz“ meint die Nachbarschaft einer Adresse. Für Mobilfunk und andere geteilte Adressen gelten die Grenzen je Absender und je Netz vierfach.

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `limits` | Grenzen, die für jede Anfrage gelten, egal was die Regeln sagen. | ein Block | nein |
| `limits.waiting_page` | Ist gerade zu viel los, sehen Besucher:innen eine Seite, die es von selbst noch einmal versucht. | `on` oder `off` | nein |
| `limits.expose_server_headers` | Mit `off` entfernt Schild die Kopfzeilen `Server` und `Via` aus allen Antworten. | `on` oder `off` | nein |
| `limits.request_body_limit` | Größter Body einer Anfrage, also auch der größte Upload. Darüber antwortet Schild mit 413. | `1KiB` bis `128MiB` | nein |
| `limits.raw_body_limit` | Größter Body, der weder Text noch Formular ist, zum Beispiel ein Upload per `PUT`. | `1KiB` bis `128MiB` | nein |
| `limits.body` | Grenzen für Bodys, die gerade ankommen oder auf deine Anwendung warten. | ein Block | nein |
| `limits.body.max_per_client` | So viele Bodys nimmt Schild gleichzeitig von einem Absender an. | `1` bis `4096` | nein |
| `limits.body.max_per_network` | So viele gleichzeitig aus einem Netz. | `1` bis `65536` | nein |
| `limits.body.max_in_flight` | So viele gleichzeitig insgesamt. Bei `0` richtet es sich nach dem Speicher. | `0` bis `1048576` | nein |
| `limits.body.max_in_flight_size` | So groß dürfen alle ankommenden Bodys zusammen sein. | `1MiB` bis `1TiB` | nein |
| `limits.body.max_waiting_size_per_client` | So viel Speicher dürfen geprüfte Bodys eines Absenders belegen, während sie auf deine Anwendung warten. | `1MiB` bis `1TiB` | nein |
| `limits.body.max_waiting_size_per_network` | Dasselbe für ein Netz. | `1MiB` bis `1TiB` | nein |
| `limits.body.max_waiting_size` | Dasselbe insgesamt. Bei `0B` richtet es sich nach dem Speicher. | `0B` oder `1MiB` bis `1TiB` | nein |
| `limits.body.max_large_in_flight` | So viele große Bodys (über 128 KiB) gleichzeitig. Bei `0` richtet es sich nach dem Speicher. | `0` bis `1048576` | nein |
| `limits.requests` | Grenzen für Anfragen, die auf eine Antwort deiner Anwendung warten. | ein Block | nein |
| `limits.requests.max_waiting_per_client` | So viele Anfragen eines Absenders dürfen gleichzeitig warten. | `1` bis `1048576` | nein |
| `limits.requests.max_waiting_per_network` | Dasselbe für ein Netz. | `1` bis `4194304` | nein |
| `limits.requests.max_waiting` | Dasselbe insgesamt. Bei `0` richtet es sich nach dem Speicher. | `0` bis `4194304` | nein |
| `limits.connections` | Grenzen für offene Verbindungen. | ein Block | nein |
| `limits.connections.max_per_client` | So viele Verbindungen darf ein Absender offen halten. | `1` bis `1048576` | nein |
| `limits.connections.max_per_network` | Dasselbe für ein Netz. | `1` bis `4194304` | nein |
| `limits.connections.max_open` | Dasselbe insgesamt. Bei `0` richtet es sich nach dem Speicher. | `0` bis `4194304` | nein |

## `allowlist`

Eine Änderung gilt nach einem Reload. Einträge aus dem Dashboard kommen dazu. Mehr dazu: [Eigene Adressen eintragen](02-betrieb.md#eigene-adressen-eintragen).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `allowlist` | Adressen, die Schild nie sperrt, zum Beispiel dein Büro. | ein Block | nein |
| `allowlist.entry` | Eine eigene Adresse. `label`, `level` und `expires` gehören immer dazu. | eine IP-Adresse, ein Netz wie `198.51.100.0/24` oder ein DynDNS-Name | nein |
| `allowlist.entry.label` | Name des Eintrags im Dashboard. | 1 bis 64 Zeichen | nein |
| `allowlist.entry.level` | Mit `no_block` prüft Schild weiter und sperrt nie. Mit `bypass_waf` prüft es Anfragen von dort gar nicht. | `no_block` oder `bypass_waf` | nein |
| `allowlist.entry.quiet` | Nur mit `bypass_waf`: Anfragen dieser Adresse erscheinen weder in den Ereignissen (samt Stundenzählern) und der Anfragen-Liste (Dashboard und Integration-API) noch in den Traffic-Zahlen. Harte Limits und Vorfälle bleiben erfasst. Sinnvoll für Monitoring-Pings. | `on` oder `off` (ab Werk `off`) | nein |
| `allowlist.entry.expires` | Bis wann der Eintrag gilt. | `never` oder eine Zeit in UTC wie `2027-03-31T00:00:00Z` | nein |

## `bots`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Bots und KI-Crawler](01-funktionen.md#bots-und-ki-crawler).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `bots` | Prüft, ob ein Crawler wirklich der ist, für den er sich ausgibt. | ein Block | nein |
| `bots.auto_update` | Holt einmal am Tag die Adresslisten, die die Betreiber der Bots veröffentlichen. Mit `off` kommen neue Listen nur mit einer neuen Version, und nach 30 Tagen nutzt Schild die alten nicht mehr. | `on` oder `off` | nein |
| `bots.verify` | Womit Schild die Adresse eines Bots prüft. | ein Block | nein |
| `bots.verify.ranges` | Vergleicht die Adresse mit den veröffentlichten Listen. Dafür verlässt nichts den Server. | `on` oder `off` | nein |
| `bots.verify.fcrdns` | Fragt im DNS nach dem Namen der Adresse. Ab Werk aus, weil dein DNS-Anbieter so die Adressen von Besucher:innen erfährt. | `on` oder `off` | nein |
| `bots.robots_upstream` | Adresse deiner Anwendung. Schild holt von dort jede Stunde die `robots.txt` und zeigt sie im Dashboard. Bei mehreren Anwendungen lässt du die Zeile weg. | eine URL | nein |

## `geo`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Geodatenbank wählen](02-betrieb.md#geodatenbank-wählen).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `geo` | Sagt, aus welchem Land und Netz eine Adresse kommt. Nachgeschlagen wird nur auf deinem Server. | ein Block | nein |
| `geo.provider` | Woher die Datenbank kommt. `dbip` ist eingebaut. Für `ipinfo` und `maxmind` brauchst du einen eigenen Zugang. | `dbip`, `ipinfo` oder `maxmind` | nein |
| `geo.database_file` | Datei der mitgelieferten Datenbank. Geladene Datenbanken liegen in einem Ordner daneben. | ein absoluter Pfad | nein |
| `geo.token_file` | Datei mit deinem Zugang, bei `maxmind` in der Form `<Kontonummer>:<Lizenzschlüssel>`. Ohne die Zeile nimmt Schild die Umgebungsvariable `SCHILD_GEO_TOKEN`. | ein absoluter Pfad | nein |
| `geo.databases` | Welche Datenbanken Schild lädt. Es gilt die erste, die zu einer Adresse etwas weiß. | 1 bis 4 Namen | nein |
| `geo.auto_update_interval` | So oft sieht Schild nach einer neuen Datenbank. Nur bei `ipinfo` und `maxmind`, ohne die Zeile alle 24 Stunden. | `1h` bis `7d` | nein |

## `storage`

Eine Änderung gilt nach einem Reload, bei `keep_raw_ips` und `keep_events` nach einem Neustart. Mehr dazu: [Welche Daten wo bleiben](02-betrieb.md#welche-daten-wo-bleiben).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `storage` | Wie lange Schild Ereignisse in `schild.db` aufhebt. | ein Block | nein |
| `storage.keep_raw_ips` | So lange bleiben volle IP-Adressen. Danach kürzt Schild sie. | `1d` bis `30d` | ja |
| `storage.keep_events` | So lange bleiben einzelne Ereignisse. | `1d` bis `90d` | ja |
| `storage.keep_summaries` | So lange bleiben die Zusammenfassungen pro Tag. Darin stehen keine IP-Adressen. | `1d` bis `730d` | ja |
| `storage.max_size` | Wird `schild.db` größer, löscht Schild die ältesten Ereignisse. | `10MB` bis `100GB` | nein |

## `audit_log`

Eine Änderung gilt nach einem Reload, bei `output` nach einem Neustart. Mehr dazu: [Protokoll](02-betrieb.md#protokoll-wer-was-geändert-hat).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `audit_log` | Hält fest, wer was geändert hat. | ein Block | nein |
| `audit_log.keep` | So lange bleiben die Einträge. | ganze Tage, mindestens `1d`, oder `unlimited` | nein |
| `audit_log.output` | Schreibt jeden Eintrag zusätzlich als Zeile JSON hinaus, etwa für ein zentrales Log. | `stdout`, oder `file` und ein absoluter Pfad | nein |

## `monitoring`

Eine Änderung gilt nach einem Neustart. Mehr dazu: [Traffic und Server im Blick](01-funktionen.md#traffic-und-server-im-blick).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `monitoring` | Zählt Anfragen und misst den Server. Mit `off` gibt es keine Kurven im Dashboard. | ein Block, oder `off` | nein |
| `monitoring.host` | Zeigt auch Prozessor, Speicher, Platten und Netzwerk des Servers. | `on` oder `off` | nein |
| `monitoring.mounts` | Nur diese Platten zeigen. Ohne die Zeile wählt Schild selbst. | bis zu 16 Pfade | nein |
| `monitoring.interfaces` | Nur diese Netzwerkkarten zeigen. Ohne die Zeile wählt Schild selbst. | bis zu 16 Namen | nein |
| `monitoring.keep` | Wie lange die Zahlen bleiben. Eine gröbere Auflösung bleibt mindestens so lange wie die feinere. | ein Block | nein |
| `monitoring.keep.ten_seconds` | Werte alle 10 Sekunden. | `1h` bis `24h` | nein |
| `monitoring.keep.minute` | Werte pro Minute. | `6h` bis `7d` | nein |
| `monitoring.keep.ten_minutes` | Werte alle 10 Minuten. | `1d` bis `90d` | nein |
| `monitoring.requests` | Hebt einzelne Anfragen für die Ansicht „Zugriffe“ auf, ohne Query-String und Cookies. | ein Block, oder `off` | nein |
| `monitoring.requests.keep` | So lange bleiben sie. `storage.keep_raw_ips` begrenzt das zusätzlich, weil IP-Adressen darin stehen. | `1h` bis `30d` | nein |
| `monitoring.requests.max_size` | Wird es mehr, gehen die ältesten zuerst. | `16MB` bis `4GiB` | nein |
| `monitoring.websites` | Was Schild für jede Website einzeln zählt. | ein Block | nein |
| `monitoring.websites.max_tracked` | So viele Websites bekommen eigene Zahlen. Die übrigen fasst Schild zusammen. | `1` bis `4096` | nein |
| `monitoring.websites.top_lists` | Wie lang die Listen je Website sind, etwa der häufigsten Pfade. | `full`, `small` oder `off` | nein |
| `monitoring.websites.top_lists_active_cap` | Nur so viele Websites bekommen diese Listen, und zwar die mit dem meisten Traffic. Bei `0` bekommen sie alle, die eigene Zahlen haben. | `0` bis `4096`, höchstens `max_tracked` | nein |
| `monitoring.websites.max_size` | Größte Größe von `metrics.db`. Bei `0B` ergibt sie sich aus den anderen Einstellungen. | `0B` bis `64GiB` | nein |

## `metrics`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Monitoring und Alarme](02-betrieb.md#monitoring-und-alarme).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `metrics` | Adresse, auf der Prometheus die Metriken abholt. | Adresse und Port | nein |

## `server_check`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Server-Check einrichten](02-betrieb.md#server-check-einrichten).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `server_check` | Prüft Updates, offene Ports, Firewall, SSH und Zertifikate deines Servers. | ein Block | nein |
| `server_check.report_dir` | Ordner, in den `schild check` seine Berichte schreibt. | ein absoluter Pfad | nein |
| `server_check.keep_reports` | So viele Berichte bleiben je Server. | `1` bis `365` | nein |

## `agent_api`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Agent-API einrichten](02-betrieb.md#agent-api-einrichten).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `agent_api` | Schnittstelle für KI-Agenten und Programme auf diesem Server. Ohne Token lehnt sie jeden Aufruf ab. Solange hier nicht `off` steht, kannst du sie auch im Dashboard ausschalten. | eine Adresse auf dem Server selbst und ein Port, oder `off` | nein |
| `agent_api.requests_per_minute_per_token` | So viele Aufrufe pro Minute darf ein Token machen. | `1` bis `600` | nein |
| `agent_api.max_concurrent_per_token` | So viele Aufrufe eines Tokens laufen gleichzeitig. | `1` bis `8` | nein |
| `agent_api.keep_log` | So lange bleibt das Protokoll der Aufrufe. | `1d` bis `90d` | nein |
| `agent_api.block_writes_per_hour_per_token` | So viele Sperren darf ein Token pro Stunde setzen und aufheben. | `1` bis `36000` | nein |
| `agent_api.max_agent_blocks` | So viele Sperren aller Agenten dürfen gleichzeitig laufen. | `1` bis `4096` | nein |

## `integration_api`

Eine Änderung gilt nach einem Reload. Mehr dazu: [Integration-API](04-integration-api.md).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `integration_api` | Schnittstelle für das Portal eines Hosters oder einer Agentur. Ab Werk aus. Außerhalb von `127.0.0.1` braucht sie ein Zertifikat und eine private Adresse. | IP-Adresse und Port, oder `off` | nein |
| `integration_api.allowed_hosts` | Weitere Namen, unter denen das Portal die Schnittstelle aufruft. | bis zu 8 Namen | nein |
| `integration_api.tls` | Zertifikat und Schlüssel, in dieser Reihenfolge. | zwei absolute Pfade | nein |
| `integration_api.requests_per_minute_per_key` | So viele Aufrufe pro Minute je Portal-Schlüssel und je Sitzung. | `1` bis `6000` | nein |
| `integration_api.max_concurrent_per_key` | So viele davon laufen gleichzeitig. | `1` bis `64` | nein |
| `integration_api.sessions_per_minute_per_key` | So viele Sitzungen darf ein Portal-Schlüssel pro Minute öffnen. | `1` bis `6000` | nein |
| `integration_api.writes_per_hour_per_website` | So viele Änderungen pro Stunde an einer Website. | `1` bis `3600` | nein |
| `integration_api.writes_per_hour` | So viele Änderungen pro Stunde von allen Portalen zusammen. | `1` bis `36000` | nein |
| `integration_api.max_concurrent` | So viele Aufrufe aller Portale laufen gleichzeitig. | `1` bis `256` | nein |

## `cluster`

Eine Änderung gilt nach einem Neustart. Mehr dazu: [Cluster](03-cluster.md). Wie lange ein Server beim Stoppen noch Anfragen annimmt, steht in Caddys eigenen Optionen `shutdown_delay` und `grace_period` außerhalb von `schild { … }`.

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `cluster` | Mehrere Gateways teilen sich Sperren und Einstellungen. Ab Werk aus. Dahinter steht die Adresse, auf der dieser Server für die anderen erreichbar ist. | IP-Adresse und Port, oder `off` | nein |
| `cluster.secret_file` | Datei mit dem Geheimnis des Clusters. `schild cluster secret` erzeugt es. Es ist auf allen Servern gleich. | ein Pfad | nein |
| `cluster.peers` | Adressen der anderen Server. Die eigene darf dabei sein. | bis zu 32 Mal IP-Adresse und Port | nein |
| `cluster.advertise` | Adresse, die dieser Server den anderen nennt. Nötig, wenn er auf `0.0.0.0` hört. Ohne die Zeile gilt die Adresse hinter `cluster`. | IP-Adresse und Port | nein |
| `cluster.allow_public_listen` | Erlaubt eine öffentliche Adresse. Besser ist ein privates Netz zwischen den Servern. | `on` oder `off` | nein |

## `export`

Eine Änderung gilt nach einem Reload. Ohne `otlp` oder `nats` verlässt nichts den Server. Mehr dazu: [Ereignisse und Anfragen exportieren](02-betrieb.md#ereignisse-und-anfragen-exportieren-otlp-und-nats).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `export` | Schickt Ereignisse und auf Wunsch einzelne Anfragen an deine eigenen Systeme. | ein Block | nein |
| `export.streams` | Was Schild verschickt. | ein Block | nein |
| `export.streams.events` | Ereignisse, also was Schild erkannt und gesperrt hat. | `on` oder `off` | nein |
| `export.streams.requests` | Auch jede einzelne Anfrage. | `on` oder `off` | nein |
| `export.ip_mode` | Wie IP-Adressen verschickt werden: gekürzt, vollständig oder gar nicht. | `truncated`, `full` oder `none` | nein |
| `export.queue_size` | So viele Einträge dürfen warten, wenn das Ziel nicht erreichbar ist. Danach gehen welche verloren. | `64` bis `131072` | nein |
| `export.batch_size` | So viele Einträge schickt Schild höchstens auf einmal. | `1` bis `5000` | nein |
| `export.flush_interval` | Spätestens nach dieser Zeit schickt Schild, was da ist. | `100ms` bis `1m` | nein |
| `export.otlp` | Schickt die Einträge als Logs an OpenTelemetry. | eine URL mit `http://` oder `https://`, oder `off` | nein |
| `export.otlp.bearer_token_file` | Datei mit dem Token. Geht nicht zusammen mit `basic_auth`. | ein absoluter Pfad | nein |
| `export.otlp.basic_auth` | Anmeldung mit Benutzername und Passwort. | ein Block | nein |
| `export.otlp.basic_auth.username` | Der Benutzername. | höchstens 256 Zeichen | nein |
| `export.otlp.basic_auth.password_file` | Datei mit dem Passwort. | ein absoluter Pfad | nein |
| `export.otlp.headers` | Weitere Kopfzeilen für jede Übertragung, eine pro Zeile. Zugangsdaten gehören nicht hierher. | bis zu 16 Mal Name und Wert | nein |
| `export.otlp.resource_attributes` | Weitere Angaben, die an jedem Eintrag stehen, eine pro Zeile. | bis zu 16 Mal Name und Wert | nein |
| `export.otlp.timeout` | So lange wartet Schild auf eine Antwort. | `500ms` bis `1m` | nein |
| `export.nats` | Schickt die Einträge an NATS. | bis zu 16 URLs mit `nats://` oder `tls://`, oder `off` | nein |
| `export.nats.subject_prefix` | Damit beginnt jedes Thema (Subject) bei NATS. | Wörter mit Punkten dazwischen | nein |
| `export.nats.jetstream` | Schickt über JetStream. NATS bestätigt dann jeden Eintrag. | `on` oder `off` | nein |
| `export.nats.creds_file` | Anmeldung mit einer Creds-Datei. Nimm höchstens eine der drei Anmeldungen. | ein absoluter Pfad | nein |
| `export.nats.nkey_file` | Anmeldung mit einem NKey. | ein absoluter Pfad | nein |
| `export.nats.token_file` | Anmeldung mit einem Token. | ein absoluter Pfad | nein |
| `export.nats.ca_file` | Zertifikat deiner eigenen Zertifizierungsstelle. | ein absoluter Pfad | nein |
| `export.nats.timeout` | So lange wartet Schild auf eine Antwort. | `500ms` bis `1m` | nein |

## Website

Diese Zeilen stehen im Block einer Website. Eine Änderung gilt nach einem Reload. Mehr dazu: [Websites im Caddyfile](02-betrieb.md#websites-im-caddyfile).

| Einstellung | Bedeutung | Werte | Im Dashboard |
| --- | --- | --- | --- |
| `website.schild` | Schaltet Schild für diese Website ein. Mit `schild off` prüft Schild hier nichts. | ein Block, nichts, oder `off` | nein |
| `website.name` | Name der Website im Dashboard. Ohne die Zeile ist es der erste Hostname. | Kleinbuchstaben, Ziffern, `-` und Punkte | nein |
| `website.waf` | Ein anderer Modus der Regeln nur für diese Website. Was fehlt, gilt wie beim Gateway. | ein Block | nein |
| `website.waf.crs` | Modus des Core Rule Sets auf dieser Website. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | nein |
| `website.waf.crowdsec` | Modus der Regeln vom CrowdSec Hub auf dieser Website. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | nein |
| `website.waf.local` | Modus deiner eigenen Regeln auf dieser Website. | `off` (aus), `detect` (nur erkennen), `block` (sperren) | nein |
