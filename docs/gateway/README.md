# Schild Gateway – Dokumentation

Die Doku zum Schild Gateway, dem Teil von Deutschland-Schild, den es heute schon gibt. Die Website zeigt diese Dateien unter `/doku/gateway/<datei>`, als ersten Abschnitt der Dokumentation (Reihenfolge in `site/app/utils/hub.ts`).

| Datei | Inhalt |
| --- | --- |
| [00-installieren.md](00-installieren.md) | Voraussetzungen, die zwei Fälle (Schild als Caddy-Distribution oder hinter nginx, Apache oder einem Load Balancer) auf fünf Wegen (Docker, Paket für Debian und Ubuntu, Binary mit systemd, Docker Compose, eigenes Caddy-Binary mit `xcaddy` und Modulen), erste Schritte bis zum Dashboard, der Weg wieder heraus |
| [01-funktionen.md](01-funktionen.md) | Was das Gateway kann, Funktion für Funktion, mit den drei Regel-Repositories (OWASP CRS, CrowdSec Hub, eigene Regeln) |
| [02-betrieb.md](02-betrieb.md) | Einbauen, Konfiguration und Dashboard, Websites im Caddyfile, Reload und offene Verbindungen, aktualisieren, Agent-API einrichten, was sperrt, Regeln einstellen, Server-Check einrichten, Ausfall und Rückbau, Daten, Befehle, bekannte Grenzen |
| [04-integration-api.md](04-integration-api.md) | Integration-API für Portale von Hostern und Agenturen: Portal-Schlüssel, Sitzungen für eine Website, Traffic und Ereignisse lesen, Regel-Ausnahmen setzen, jeder Schritt als curl |
| [03-cluster.md](03-cluster.md) | Mehrere Gateways als Cluster betreiben: was sie teilen, einrichten, was der Loadbalancer braucht, Ausfall und Rückkehr eines Servers, Grenzen, Befehle |
| [05-caddyfile.md](05-caddyfile.md) | Alle Einstellungen in einem Caddyfile, mit Bedeutung, erlaubten Werten und dem Wert ab Werk. Die Website macht daraus eine Ansicht zum Anklicken |

**Regeln für diese Dateien:**

- Hier steht nur, was gebaut ist und im Gateway ohne Labs läuft. Quelle der Wahrheit ist [gateway/README.md](../../gateway/README.md); ändert sich dort etwas, wird es hier nachgezogen.
- Geplantes steht hier nicht, auch nicht als Liste. Die Doku beschreibt, was gebaut ist.
- Labs, Relays, Signale und Freigaben aus dem Netz gehören nicht in diese Doku (erste Gateway-Version ohne Labs). Sie stehen in den Konzeptdateien unter „Lab-Server“ und „Relays“.
- Sprache und Begriffe: [brand/01-marke.md](../brand/01-marke.md), Glossar; vor dem Veröffentlichen [skills/humanizer](../../skills/humanizer/SCHILD.md) anwenden.
