import { session } from '@/api/client'

/** The modules this dashboard has pages or cards for, by their name in the build. */
export const MODULES = {
  accesslock: 'Zugriffsschutz und Wartung',
  agent_api: 'Agent-API',
  allowlist: 'Eigene IPs',
  audit_log: 'Protokoll',
  behaviour: 'Szenarien, Limits und Sperren',
  crawlers: 'KI-Crawler',
  events: 'Ereignisse',
  humancheck: 'Browser-Prüfung',
  server_check: 'Server-Check',
  settings_introspection: 'Was gilt wo',
  waf: 'Regeln',
} as const
export type ModuleName = keyof typeof MODULES

/**
 * Whether this build of the gateway has the module. An operator can leave modules out (xcaddy); what is stored
 * for one then has no effect. A gateway that names no modules is of an earlier release and has them all.
 */
export function hasModule(name: ModuleName): boolean {
  return session.value?.modules?.includes(name) ?? true
}
