# Schild Lab – Dokumentation

Die Betreiber-Dokumentation zum Schild Lab (interner Fleet Server v1). Die Website zeigt diese Dateien unter `/doku/lab/<datei>` im Abschnitt „Lab-Server“ (`site/app/utils/hub.ts`).

| Datei | Inhalt |
| --- | --- |
| [00-quickstart.md](00-quickstart.md) | Schild Lab im internen Fleet-Modus installieren (Docker Compose oder Binary mit systemd), echten Signaturschlüssel erzeugen, Dashboard per SSH-Tunnel erreichen und eigene Schild Gateways über `fleet:blocks` anbinden |

**Regeln für diese Dateien:**

- Beschreibt nur Funktionen, die im internen Fleet Server v1 gebaut sind. Technische Quelle ist [lab/README.md](../../lab/README.md).
- Öffentliche Föderation über fremde Peer-Labs und Relays bleibt im Konzept unter [docs/concept/21-architektur-v1.md](../concept/21-architektur-v1.md).
- Sprache und Begriffe: [brand/01-marke.md](../brand/01-marke.md); vor dem Veröffentlichen [skills/humanizer](../../skills/humanizer/SCHILD.md) anwenden.
