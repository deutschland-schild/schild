// Public changelog shown as a timeline on /ueber. Newest first. Only facts that are built, measured or decided –
// no partners, no amounts, nothing private. Milestones and releases, one or two sentences each.
import { REPO_URL } from './release'

// link: where the full text of an entry stands, for a release its notes on GitHub (they are CHANGELOG.md, in English).
export type ChangelogEntry = { date: string, title: string, items: string[], link?: { href: string, label: string } }

// One entry per release of the gateway: the version, one or two sentences on what it brings, its notes on GitHub.
const release = (date: string, version: string, text: string): ChangelogEntry => ({
  date,
  title: `Schild Gateway ${version}`,
  items: [text],
  link: { href: `${REPO_URL}/releases/tag/v${version}`, label: 'Änderungen auf GitHub' },
})

export const CHANGELOG: ChangelogEntry[] = [
  release('2027-01-01', '0.1.0-alpha.20', 'Eigene IPs mit „Filter überspringen“ und aktivem quiet (etwa Monitoring-Pings) tauchen jetzt auch nicht mehr in „Ereignisse“ und den Stundenzählern auf, selbst wenn sie auf einen Zugriffsschutz oder Wartungsmodus treffen (harte Limits und Vorfälle bleiben erfasst). Außerdem zeigt das Dashboard bei Nicht-WAF-Antworten (Zugriffsschutz, Crawler-Regeln, Anfragelimits, Browser-Prüfung, Schutzgrenzen) jetzt den echten Grund statt „–“, nennt keine falsche Vorfallnummer mehr und zeigt bei Sitzungen über mehrere Websites den jeweiligen Hostnamen im Verlauf an.'),
  release('2026-12-31', '0.1.0-alpha.19', 'Eigene IPs mit „Filter überspringen“ lassen sich jetzt optional aus Anfragen-Listen (Dashboard und Integration-API) sowie Traffic-Zahlen ausblenden (quiet, etwa für Monitoring-Pings), und gespeicherte Allowlist-Einträge können im Dashboard direkt bearbeitet statt gelöscht und neu angelegt werden. Dazu kommen der Agent-API-Scope fleet:blocks samt erstem internen Lab-/Fleet-Stand im Repository, behobene OSV-Sicherheitsmeldungen (u. a. OpenTelemetry-Exporter) sowie ein eigener OSV-Check in CI.'),
  release('2026-12-30', '0.1.0-alpha.18', 'Die gesamte Konfiguration steht jetzt in einem Caddyfile, schild.yaml entfällt und schild nutzt die Befehlszeile von Caddy samt Live-Reload (auch für WAF-Modi zwischen Erkennen und Sperren). Die interne Architektur ist in Module aufgeteilt (xcaddy-Profile caddyplugin/standard und caddyplugin/waf), das Dashboard bekommt die Seite „Was gilt wo“, und viele Begriffe sind vereinheitlicht (detect statt observe, mode statt state, waf statt rules). Vor dem Update bitte die Upgrade-Hinweise lesen.'),
  release('2026-12-21', '0.1.0-alpha.17', 'Schild Gateway läuft jetzt auch als xcaddy-Plugin in eigenen Caddy-Builds, streamt Ereignisse und Anfragen direkt an OTLP/HTTP (z. B. VictoriaLogs, Loki) oder NATS und liefert in der Agent-API einen Live-SSE-Stream sowie die Liste aktiver Sperren. Außerdem wurden der Request-Export, OTLP-Redirects und der Metrics-Listener gehärtet, die interne Gateway-Architektur geschichtet und die GeoIP- sowie Go-Abhängigkeiten aktualisiert.'),
  release('2026-12-16', '0.1.0-alpha.16', 'Ein Release für den Cluster: Geteilte Einstellungen, Regel-Ausnahmen und Routen enden jetzt auf jedem Gateway gleich, auch wenn zwei Gateways sie im selben Moment ändern. Eine Regel-Ausnahme hat in den APIs eine neue id, die auf allen Gateways dieselbe ist. Clients, die die id als Zahl lesen, müssen angepasst werden. schild init läuft jetzt auch auf Hosts, deren Name wie eine Zahl aussieht.'),
  release('2026-12-13', '0.1.0-alpha.15', 'Ein Wartungsrelease: Go 1.27.5 schließt sechs Schwachstellen der Standardbibliothek, die im Anfragepfad liegen. Im Cluster holt ein Gateway einen fehlgeschlagenen Regelaufbau jetzt selbst nach, statt mit den alten Regeln weiterzulaufen. Die Live-Ansicht der Ereignisse lädt nach einer Unterbrechung alle verpassten Ereignisse nach und filtert wie die Historie.'),
  release('2026-12-10', '0.1.0-alpha.14', 'Eine Freigabe über die Integration-API schreibt die Freigabe und ihren Eintrag im Audit-Log jetzt zusammen und gilt im Cluster auf allen Gateways. Im Cluster löst es keine Abweichungs-Meldung mehr aus, wenn Dashboard, Agent-API, Integration-API oder Server-Check nur auf einem Gateway an sind. Das OWASP Core Rule Set ist auf 4.31.0 aktualisiert.'),
  release('2026-12-09', '0.1.0-alpha.13', 'Das Dashboard unterstützt jetzt TLS 1.3 direkt über dashboard.tls (cert_file und key_file). Auf Adressen außerhalb von Loopback (etwa einer VPN-Adresse) verlangt Schild TLS; Loopback für SSH-Tunnel und Container-Quickstarts auf 0.0.0.0 funktionieren weiter unverändert.'),
  release('2026-12-04', '0.1.0-alpha.12', 'Korrekturen aus den ersten Cluster-Messungen: listen.health nimmt PROXY-Protokoll-Header von Loadbalancern an und löst keine falsche Abweichungs-Meldung mehr aus, schild cluster status zählt laufende Sperren richtig und credential_stuffing zählt die ersten 32 Benutzernamen exakt.'),
  release('2026-12-03', '0.1.0-alpha.11', 'Mit listen.health in schild.yaml bietet das Gateway optional einen eigenen HTTP-Readiness-Listener für Loadbalancer (GET /health, /readyz und /healthz), ohne /metrics oder das Dashboard freizugeben.'),
  release('2026-12-02', '0.1.0-alpha.10', 'Die neue Integration-API erlaubt es Portalen von Hostern und Agenturen, Traffic, Ereignisse, Regel-Ausnahmen, eigene IPs, Sperren und Zugangsschutz pro Website anzuzeigen und zu steuern, ohne dass sich Kundinnen und Kunden im Schild-Dashboard anmelden. Außerdem wurden Doku, Spezifikationen, OpenAPI-Typen und Paket-Tests auf den aktuellen Stand gebracht.'),
  release('2026-12-01', '0.1.0-alpha.9', 'Die Kurze Prüfung im Browser läuft wieder mit passendem CSP-Hash (danke an @Pjirlip fürs Melden), und während Under Attack ist der No-JS-Knopf abgeschaltet. Dazu kommen konfigurierbare Monitoring-Grenzen pro Website und eine deklarative Routen-API für Cluster.'),
  release('2026-11-30', '0.1.0-alpha.8', 'Das Gateway führt ein Protokoll über alle Änderungen und Anmeldungen, lädt geänderte Caddyfiles ohne Neustart und erlaubt eigene Regel-Schalter pro Website. Im Cluster erscheinen alle Gateways als eigene Server im Umschalter, mit einer zentralen Server-Check-Ansicht über alle Knoten.'),
  release('2026-11-27', '0.1.0-alpha.7', 'Im Cluster ist jede Sperre ein eigener Eintrag unter ihrer Vorfallnummer, und eine Freigabe gilt auf allen Servern. Zertifikate lassen sich per DNS-Challenge bei Hetzner holen, auch Wildcards. Sperren im Cluster sind nicht mit 0.1.0-alpha.6 verträglich.'),
  release('2026-11-23', '0.1.0-alpha.6', 'Zwei bis sechzehn Gateways laufen als Cluster und teilen Sperren, Einstellungen, Logins, Zertifikate und Zähler direkt untereinander. Ein einzelnes Gateway läuft wie bisher.'),
  release('2026-11-21', '0.1.0-alpha.5', 'Der Server-Check richtet sich mit einem Befehl ein, und seine Befunde stehen in einer durchsuchbaren Liste. Die Agent-API ist ab Werk an und hat einen Schalter im Dashboard.'),
  release('2026-11-21', '0.1.0-alpha.4', 'Die Prüfsummen eines Release sind mit cosign signiert, und die Anleitung beschreibt die Installation als Paket über apt.'),
  release('2026-11-20', '0.1.0-alpha.3', 'Jedes Release enthält jetzt Pakete für Debian und Ubuntu, für amd64 und arm64.'),
  release('2026-11-20', '0.1.0-alpha.2', 'Die Prüfung von Anfragen, die Erkennung von Anmeldeversuchen und die Übergabe der Sperren an die Firewall sind gehärtet.'),
  {
    date: '2026-11-20',
    title: 'Schild Gateway 0.1.0-alpha.1: Open Source',
    items: [
      'Das Schild Gateway ist Open Source unter MIT: Code, Doku und Tests auf GitHub, dazu ein Docker-Image und ein Binary für Linux.',
      'Neu in dieser Version: die Kurze Prüfung im Browser mit Under-Attack-Modus, einstellbare Schwellen für Szenarien und ein eigener Schalter für jedes Limit.',
    ],
    link: { href: `${REPO_URL}/releases/tag/v0.1.0-alpha.1`, label: 'Änderungen auf GitHub' },
  },
  {
    date: '2026-11-18',
    title: 'Sperren erreichen die Firewall des Servers',
    items: [
      'Alle gesperrten Adressen stehen in einer Liste. Auf Wunsch übernimmt Schild sie in die Firewall des Servers (nftables).',
    ],
  },
  {
    date: '2026-11-06',
    title: 'Regeln aus drei Quellen',
    items: [
      'OWASP CRS, öffentliche virtuelle Patches aus dem CrowdSec Hub und eigene Regeln, jede Quelle mit eigenem Schalter.',
      'Die erste Version des Gateways kommt ohne Labs und Relays aus. Beide sind geplant.',
    ],
  },
  {
    date: '2026-11-02',
    title: 'Erster Live-Betrieb',
    items: [
      'Das Gateway läuft vor einem eigenen Projekt des Initiators, zuerst nur beobachtend.',
    ],
  },
  {
    date: '2026-10-28',
    title: 'Prototyp im Testlabor gemessen',
    items: [
      'Gateway, Lab und Relay laufen als Docker-Images im Testlabor. Gemessen wird getrennt vom Bau, mit festen Eingaben und einem Befehl je Messung.',
    ],
  },
  {
    date: '2026-10-23',
    title: 'Landingpage online',
    items: [
      'Konzept v1 und diese Website mit lebendiger Dokumentation online.',
    ],
  },
]
