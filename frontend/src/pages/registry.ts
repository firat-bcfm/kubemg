import { lazyPage } from '../lib/lazyPage'

/**
 * Every page of the console, each in a file of its own.
 *
 * Signing in used to fetch all of them, administration included, for somebody
 * who was going to read a pod list. Login, the sign-in callback and the expired
 * password screen are absent because they are drawn before there is anything to
 * fetch in the background of.
 */
export const pages = {
  Overview: lazyPage(() => import('./Overview').then((m) => m.Overview)),
  ClusterSummary: lazyPage(() => import('./ClusterSummary').then((m) => m.ClusterSummary)),
  Explore: lazyPage(() => import('./Explore').then((m) => m.Explore)),
  NamespaceDetail: lazyPage(() => import('./NamespaceDetail').then((m) => m.NamespaceDetail)),
  EventsTimeline: lazyPage(() => import('./EventsTimeline').then((m) => m.EventsTimeline)),
  ClusterAlerts: lazyPage(() => import('./ClusterAlerts').then((m) => m.ClusterAlerts)),
  ClusterIntegrations: lazyPage(() =>
    import('./ClusterIntegrations').then((m) => m.ClusterIntegrations),
  ),
  NodeCapacity: lazyPage(() => import('./NodeCapacity').then((m) => m.NodeCapacity)),
  Waste: lazyPage(() => import('./Waste').then((m) => m.Waste)),
  GitOps: lazyPage(() => import('./GitOps').then((m) => m.GitOps)),
  SecurityPosture: lazyPage(() => import('./SecurityPosture').then((m) => m.SecurityPosture)),
  Vulnerabilities: lazyPage(() => import('./Vulnerabilities').then((m) => m.Vulnerabilities)),
  AuditTrail: lazyPage(() => import('./AuditTrail').then((m) => m.AuditTrail)),
  AccessRequests: lazyPage(() => import('./AccessRequests').then((m) => m.AccessRequests)),
  IssuedCredentials: lazyPage(() =>
    import('./IssuedCredentials').then((m) => m.IssuedCredentials),
  ),
  Profile: lazyPage(() => import('./Profile').then((m) => m.Profile)),
}

/** The pages only an administrator can open, fetched early for nobody else. */
export const adminPages = {
  ClusterManagement: lazyPage(() =>
    import('./ClusterManagement').then((m) => m.ClusterManagement),
  ),
  ClusterWizard: lazyPage(() => import('./ClusterWizard').then((m) => m.ClusterWizard)),
  AppTemplates: lazyPage(() => import('./AppTemplates').then((m) => m.AppTemplates)),
  UserManagement: lazyPage(() => import('./UserManagement').then((m) => m.UserManagement)),
  UserDetail: lazyPage(() => import('./UserDetail').then((m) => m.UserDetail)),
  GroupManagement: lazyPage(() => import('./GroupManagement').then((m) => m.GroupManagement)),
  MachineAccounts: lazyPage(() => import('./MachineAccounts').then((m) => m.MachineAccounts)),
  PermissionsMatrix: lazyPage(() =>
    import('./PermissionsMatrix').then((m) => m.PermissionsMatrix),
  ),
  SessionRecordings: lazyPage(() =>
    import('./SessionRecordings').then((m) => m.SessionRecordings),
  ),
  GeneralSettings: lazyPage(() =>
    import('./settings/GeneralSettings').then((m) => m.GeneralSettings),
  ),
  AgentSettings: lazyPage(() => import('./settings/AgentSettings').then((m) => m.AgentSettings)),
  AuditSettings: lazyPage(() => import('./settings/AuditSettings').then((m) => m.AuditSettings)),
  GuardrailsSettings: lazyPage(() =>
    import('./settings/GuardrailsSettings').then((m) => m.GuardrailsSettings),
  ),
  AlertingSettings: lazyPage(() =>
    import('./settings/AlertingSettings').then((m) => m.AlertingSettings),
  ),
  HelmSettings: lazyPage(() => import('./settings/HelmSettings').then((m) => m.HelmSettings)),
  SsoSettings: lazyPage(() => import('./settings/SsoSettings').then((m) => m.SsoSettings)),
  AISettings: lazyPage(() => import('./settings/AISettings').then((m) => m.AISettings)),
  EmailSettings: lazyPage(() => import('./settings/EmailSettings').then((m) => m.EmailSettings)),
  BrandingSettings: lazyPage(() =>
    import('./settings/BrandingSettings').then((m) => m.BrandingSettings),
  ),
  DeploymentSettings: lazyPage(() =>
    import('./settings/DeploymentSettings').then((m) => m.DeploymentSettings),
  ),
}

/** Pages almost nobody opens twice: fetched when asked for and not before. */
export const rarePages = {
  Setup: lazyPage(() => import('./Setup').then((m) => m.Setup)),
  CliActivate: lazyPage(() => import('./CliActivate').then((m) => m.CliActivate)),
}

/** How long the page that is open has to itself before the rest are fetched. */
const SETTLE_MS = 1500

/**
 * preloadPages fetches the rest of the console one page at a time once the open
 * one has settled. One at a time so that a read the operator is waiting for
 * never queues behind a page they may not open. Returns its own cancel.
 */
export function preloadPages(isAdmin: boolean): () => void {
  let stopped = false
  const timer = setTimeout(async () => {
    const wanted = [...Object.values(pages), ...(isAdmin ? Object.values(adminPages) : [])]
    for (const page of wanted) {
      if (stopped) return
      await page.preload()
    }
  }, SETTLE_MS)
  return () => {
    stopped = true
    clearTimeout(timer)
  }
}
