import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import {
  Activity,
  Bell,
  Bot,
  ChevronsUpDown,
  CircleUserRound,
  Eye,
  FileKey,
  Gauge,
  KeyRound,
  Layers,
  LayoutTemplate,
  LogOut,
  Mail,
  Menu,
  Moon,
  Package,
  Palette,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  ScrollText,
  Search,
  Server,
  Shield,
  SlidersHorizontal,
  Sparkles,
  SquareTerminal,
  Sun,
  Timer,
  Users,
  UsersRound,
  X,
} from 'lucide-react'
import { Link, NavLink, useLocation, useNavigate, useNavigationType } from 'react-router'
import type { Cluster, Environment } from '../api/types'
import { useAuth } from '../state/auth-context'
import { useClusters } from '../state/clusters-context'
import { useShellDock } from '../state/shell-dock-context'
import { useInventory } from '../state/inventory-context'
import { useTheme } from '../lib/theme'
import {
  ACCESS_HOME,
  CREDENTIALS_HOME,
  PROFILE_HOME,
  clusterHref,
  clusterIdFromPath,
  clusterSlotHref,
  currentClusterSlot,
  hasTunnel,
  isAdminPath,
  isClusterPath,
} from '../lib/navigation'
import type { ResourceKey } from '../lib/resources'
import { preloadPages } from '../pages/registry'
import { railChip } from '../lib/branding'
import { linkState } from '../lib/status'
import { useVulnCounts } from '../lib/useVulnCounts'
import { vulnRailDot } from '../lib/vulnFindings'
import { ClusterMenu } from './ClusterMenu'
import { ClusterTree } from './ClusterTree'
import { AccountCard } from './AccountCard'
import { ReadOnlySheet } from './ReadOnlySheet'
import { readOnlyLabel } from '../lib/readOnly'
import { useReadOnlyMode } from '../lib/useReadOnlyMode'
import { PAGE_COLUMN, pageWidth } from '../lib/pageWidth'
import { AppFooter } from './AppFooter'
import { CommandPalette } from './CommandPalette'
import { EnvironmentBanner } from './EnvironmentBanner'
import type { CommandTarget } from './CommandPalette'
import { LinkStatus } from './LinkStatus'
import { Lockup, MarkChip } from './Mark'
import { OrganisationIdentity } from './OrganisationIdentity'
import { Button, EnvironmentDot, EnvironmentTag, IconButton, KeyHint } from './primitives'

/**
 * The deck has two levels of navigation because the work has two levels: which
 * cluster you are in (the rail), and what inside it you are looking at (the
 * tree).
 *
 * Both levels used to be about KubeMG rather than about a cluster. The rail read
 * Operate / Activity / Admin, which split on how the console is built: it put
 * registering a cluster — an administrative act nobody performs twice a week —
 * one row below Explore, which a developer opens forty times a day, and it made
 * the resource tree the *third* level, reachable only by clicking a row called
 * Explore. The people this console is for are the ones who never learned
 * kubectl; making them ask twice for the only thing they came for was the wrong
 * default.
 *
 * So:
 *
 *   Level one — the fleet. Clusters, as chips, because "which cluster" is the
 *   axis that actually changes all day in a shop running eleven of them.
 *   Level two — the open cluster, whole: its dashboard and reads as the first
 *   group, then every kind of object in it.
 *
 * Administration is not a third peer. It is one row in the tree's footer that
 * swaps the second level for the platform team's own space, and it is absent
 * entirely for anybody who is not an admin.
 */
type AdminItem = { to: string; label: string; icon: typeof Gauge }
type AdminGroup = { id: string; label: string; items: AdminItem[] }

const ADMIN_GROUPS: readonly AdminGroup[] = [
  {
    id: 'fleet',
    label: 'Fleet',
    items: [
      { to: '/admin/clusters', label: 'Clusters', icon: Server },
      { to: '/admin/clusters/new', label: 'Register a cluster', icon: Plus },
      // The application catalogue: what Explore's "From template" offers,
      // beside the clusters it renders onto rather than under Settings — a
      // template is a thing the fleet is offered, not a knob on the install.
      { to: '/admin/templates', label: 'App templates', icon: LayoutTemplate },
    ],
  },
  {
    id: 'identity',
    label: 'Identity',
    items: [
      { to: '/admin/users', label: 'Users', icon: Users },
      { to: '/admin/groups', label: 'Groups', icon: UsersRound },
      { to: '/admin/machine-accounts', label: 'Machine accounts', icon: Bot },
      // Beside machine accounts rather than under Activity: this is a register
      // of credentials somebody holds, not a record of what they did with them.
      { to: '/admin/credentials', label: 'Issued credentials', icon: FileKey },
      { to: '/admin/permissions', label: 'Permissions', icon: KeyRound },
    ],
  },
  {
    id: 'activity',
    label: 'Activity',
    items: [
      // The queue, as opposed to `/me/access`, which is the same page narrowed
      // to the operator's own requests. Two doors onto one surface: the person
      // asking and the person approving arrive from different places.
      { to: '/admin/access-requests', label: 'Access requests', icon: Timer },
      { to: '/admin/audit', label: 'Audit trail', icon: ScrollText },
      { to: '/admin/recordings', label: 'Session recordings', icon: Activity },
    ],
  },
  {
    id: 'settings',
    label: 'Settings',
    items: [
      { to: '/admin/settings/general', label: 'General', icon: SlidersHorizontal },
      { to: '/admin/settings/agent', label: 'Agent', icon: Server },
      { to: '/admin/settings/audit', label: 'Audit & retention', icon: ScrollText },
      { to: '/admin/settings/guardrails', label: 'Guardrails', icon: Shield },
      { to: '/admin/settings/alerting', label: 'Alerting', icon: Bell },
      // Helm and Branding were reachable only from the settings pages' own tab
      // strip, which is why that strip could be removed rather than merely
      // duplicated: the rail is the navigation, so everything it navigates to
      // has to be in it. See SettingsLayout.
      { to: '/admin/settings/helm', label: 'Helm', icon: Package },
      { to: '/admin/settings/sso', label: 'SSO', icon: KeyRound },
      { to: '/admin/settings/email', label: 'Email', icon: Mail },
      { to: '/admin/settings/ai', label: 'AI model', icon: Sparkles },
      { to: '/admin/settings/branding', label: 'Branding', icon: Palette },
      { to: '/admin/settings/deployment', label: 'Deployment', icon: Server },
    ],
  },
] as const

/* The palette answers to both chords; the hint shows the one this keyboard has. */
const PALETTE_HINT = /mac/i.test(navigator.platform) ? '⌘K' : 'Ctrl\u00a0K'

/**
 * How many clusters the rail carries. Past this the rail would become the fleet
 * list it is meant to shortcut, and the mark, the switcher and ⌘K all reach the
 * rest. The cut is by id — the order the fleet was registered in — because it is
 * stable: a rail whose chips reorder themselves is a rail you cannot build
 * muscle memory against.
 */
const RAIL_CLUSTERS = 8

/**
 * Whether the tree is showing. There is deliberately no icon-width mode: a
 * resource tree at rail width is unreadable, so there was nothing for it to
 * shrink into — the old icon panel showed six glyphs and hid the sixty rows
 * that are the point. Collapsing gives the room to the work surface instead,
 * which is what a wide resource table actually wants, and the rail and ⌘K are
 * the way back.
 */
type PanelMode = 'full' | 'hidden'

/*
 * The sidebar is one card floating 12px in from the window: a 64px rail and,
 * when the tree is showing, a 240px panel beside it. The work surface starts
 * 16px past the card's right edge. `MAIN_INSET` is the same figure in the unit
 * the shell dock reads it in (see `--deck-main-inset`).
 */
const MAIN_OFFSET: Record<PanelMode, string> = {
  full: 'lg:ml-[332px]',
  hidden: 'lg:ml-[92px]',
}

const MAIN_INSET: Record<PanelMode, string> = {
  full: '20.75rem',
  hidden: '5.75rem',
}

/**
 * How strongly the tree's boundary hairline takes the environment's tint. The
 * colour is the same one the `PROD` tag and the cluster card already carry, so
 * it reads as one fact rather than a new mark to learn; only the strength
 * differs, and it stays under half on every deck because this is peripheral
 * vision's job, not the reader's.
 */
const ENVIRONMENT_EDGE: Record<Environment, string> = {
  prod: 'text-danger opacity-70',
  staging: 'text-warn opacity-60',
  dev: 'text-faint opacity-30',
}

const PANEL_COLLAPSED_KEY = 'kubemg_panel_collapsed'

/**
 * The cluster the operator was last in, so Administration can offer the way
 * back to it rather than dumping them on the fleet.
 *
 * Module state, so it survives the few addresses drawn without a deck. It is
 * deliberately not persisted — after a reload the honest answer is that we no
 * longer know, and the footer says "the fleet" instead of guessing.
 */
let lastClusterId: number | null = null

/**
 * Where each sidebar list was scrolled to, by what it is listing.
 *
 * The deck stays mounted from page to page, so a list keeps its own position
 * while it is the same list. This is for the moves that swap it for another one
 * — into Administration and back, from one cluster's tree to the next — and it
 * is keyed by the list's content so each comes back where it was left.
 */
const keptScroll = new Map<string, number>()

/** The room left above or below the current row when it is brought into view. */
const SCROLL_MARGIN = 24

/**
 * A page reached some other way — the palette, a link in the body — can light a
 * row the list is not showing. Bring it in, by the least movement, inside the
 * list only: scrollIntoView would also move the page.
 */
function revealCurrent(list: HTMLElement) {
  const current = list.querySelector<HTMLElement>('[aria-current="page"]')
  if (!current) return
  const box = list.getBoundingClientRect()
  const row = current.getBoundingClientRect()
  if (row.top < box.top) list.scrollTop -= box.top - row.top + SCROLL_MARGIN
  else if (row.bottom > box.bottom) list.scrollTop += row.bottom - box.bottom + SCROLL_MARGIN
}

function useKeptScroll(key: string, pathname: string) {
  const ref = useRef<HTMLDivElement | null>(null)
  // Layout, not a plain effect: restoring after paint would draw the list at
  // the top for a frame and then jump.
  useLayoutEffect(() => {
    const list = ref.current
    if (!list) return
    // Until the reader scrolls it themselves, the position is still ours to
    // place. A cluster tree is not at its full height on the frame it mounts —
    // its sections open from stored state, its counts arrive — so a position
    // set then is clamped short, and was being remembered as the clamp.
    let touched = false

    const place = () => {
      list.scrollTop = keptScroll.get(key) ?? 0
      revealCurrent(list)
    }
    place()

    const grown = new ResizeObserver(() => {
      if (!touched) place()
    })
    for (const child of Array.from(list.children)) grown.observe(child)

    const take = () => {
      touched = true
    }
    const remember = () => {
      if (touched) keptScroll.set(key, list.scrollTop)
    }
    const intents = ['wheel', 'touchstart', 'pointerdown', 'keydown'] as const
    for (const intent of intents) list.addEventListener(intent, take, { passive: true })
    list.addEventListener('scroll', remember, { passive: true })
    return () => {
      grown.disconnect()
      for (const intent of intents) list.removeEventListener(intent, take)
      list.removeEventListener('scroll', remember)
    }
  }, [key])

  useLayoutEffect(() => {
    if (ref.current) revealCurrent(ref.current)
  }, [pathname])
  return ref
}

function storedPanelCollapsed(): boolean {
  try {
    return localStorage.getItem(PANEL_COLLAPSED_KEY) === '1'
  } catch {
    // Storage can be denied outright; the default is still a working deck.
    return false
  }
}

/**
 * Deck is everything around a page: the sidebar, the search bar and the footer.
 *
 * It is mounted once, above the routes' pages, and only what is inside `<main>`
 * changes on a navigation. It used to be drawn by each page, so every click tore
 * the whole console down and built it again — the sidebar, the footer's version
 * read and whatever a reader had folded or scrolled went with it. A page says
 * what it is through `AppShell`, which is its heading and nothing around it.
 */
export function Deck({ children }: { children: ReactNode }) {
  const { user, signOut } = useAuth()
  const { clusters } = useClusters()
  const { categories } = useInventory()
  const { theme, toggle } = useTheme()
  const { pathname } = useLocation()
  const width = pageWidth(pathname)

  const railScroll = useKeptScroll('rail', pathname)
  const panelCluster = clusterIdFromPath(pathname)
  const panelScroll = useKeptScroll(
    isAdminPath(pathname) ? 'admin' : panelCluster !== null ? `cluster:${panelCluster}` : 'fleet',
    pathname,
  )

  const [navOpen, setNavOpen] = useState(false)
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [readOnlyOpen, setReadOnlyOpen] = useState(false)
  const readOnly = useReadOnlyMode()
  const [collapsed, setCollapsed] = useState(storedPanelCollapsed)

  const isAdmin = user?.role === 'admin'
  const inAdmin = isAdminPath(pathname)
  const shellDock = useShellDock()

  // A cluster id that does not resolve — unregistered, or the fleet list has
  // not loaded yet — is `undefined` here, which falls the tree back to the
  // fleet list rather than rendering a tree for a cluster nobody has: the
  // cluster's own page already explains a bad id.
  const openClusterId = clusterIdFromPath(pathname)
  const openCluster =
    openClusterId !== null ? clusters.find((entry) => entry.id === openClusterId) : undefined
  if (openCluster) lastClusterId = openCluster.id
  // Inside Administration there is no cluster in the address, so the way back is
  // the one the operator came from.
  const returnCluster =
    openCluster ?? clusters.find((entry) => entry.id === lastClusterId) ?? undefined

  const slot = openCluster ? currentClusterSlot(pathname, openCluster.id) : null
  const selectedResource: ResourceKey | null =
    slot?.kind === 'resource' ? (slot.key as ResourceKey) : null

  const railClusters = useMemo(() => clusters.slice(0, RAIL_CLUSTERS), [clusters])
  // A rust dot on a cluster with a fixable critical somebody outside can reach
  // — rust only, so the dot keeps meaning something. See lib/vulnFindings.
  const vulnCounts = useVulnCounts(railClusters)

  /** What ⌘K reaches beyond the fleet and each cluster's own views. */
  const pages = useMemo<CommandTarget[]>(() => {
    const targets: CommandTarget[] = [
      { id: 'page-fleet', label: 'All clusters', hint: 'Fleet', to: '/' },
      { id: 'page-profile', label: 'My profile', hint: 'You', to: PROFILE_HOME },
      { id: 'page-access', label: 'My access', hint: 'You', to: ACCESS_HOME },
      { id: 'page-credentials', label: 'My credentials', hint: 'You', to: CREDENTIALS_HOME },
    ]
    if (!isAdmin) return targets
    return targets.concat(
      ADMIN_GROUPS.flatMap((group) =>
        group.items.map((item) => ({
          id: `page-${item.to}`,
          label: item.label,
          hint: `Administration · ${group.label}`,
          to: item.to,
        })),
      ),
    )
  }, [isAdmin])

  // ⌘K anywhere. The listener lives here because the palette is part of the
  // deck, not of any one page.
  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setPaletteOpen((current) => !current)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  useEffect(() => {
    setNavOpen(false)
  }, [pathname])

  // A new page starts at its top; going back leaves the position to the browser.
  const arrived = useNavigationType()
  const lastPath = useRef(pathname)
  useLayoutEffect(() => {
    if (lastPath.current === pathname) return
    lastPath.current = pathname
    if (arrived !== 'POP') window.scrollTo(0, 0)
  }, [pathname, arrived])

  // Every other page is fetched while this one is being read, so the next click
  // has nothing to wait for.
  useEffect(() => preloadPages(isAdmin), [isAdmin])

  const mode: PanelMode = collapsed ? 'hidden' : 'full'

  // The shell dock is drawn outside this component — above the router, so a
  // session is not torn down by navigating — and still has to start where the
  // work surface starts. This is the one fact it needs, published where CSS can
  // read it rather than through a context that would exist for one number.
  useEffect(() => {
    document.documentElement.style.setProperty('--deck-main-inset', MAIN_INSET[mode])
  }, [mode])

  function togglePanel() {
    const next = !collapsed
    setCollapsed(next)
    try {
      localStorage.setItem(PANEL_COLLAPSED_KEY, next ? '1' : '0')
    } catch {
      // The choice still holds for this session.
    }
  }

  return (
    <div className="group/deck min-h-svh bg-bg" data-panel={mode}>
      {/* The sidebar: one floating card holding both levels. It is not
          `overflow-hidden` — the cluster chooser opens out of its right edge —
          so each half rounds its own corners instead. */}
      <div className="fixed top-3 bottom-3 left-3 z-30 hidden rounded-card border border-rail-line bg-rail shadow-deck lg:flex">
        {/* Level one: the fleet. */}
        <nav
          aria-label="Clusters"
          className="flex w-16 shrink-0 flex-col items-center gap-2 rounded-l-card border-r border-rail-line pb-3"
        >
          {/* The mark sits in a slot exactly as tall as the panel's brand row,
              so the two share a centreline. */}
          <Link to="/" title="All clusters" className="grid h-16 w-full shrink-0 place-items-center">
            <span className="grid size-10 place-items-center rounded-control transition-colors duration-300 hover:bg-rail-raised">
              <MarkChip className="size-8" />
            </span>
            <span className="sr-only">All clusters</span>
          </Link>

          {/* Padded wider than the chips so the current one's corner arc,
              which sits outside it, is not clipped by the scroll box. */}
          <div
            ref={railScroll}
            className="flex min-h-0 w-full flex-col items-center gap-2.5 overflow-x-hidden overflow-y-auto px-3 pt-1 pb-2"
          >
            {railClusters.map((cluster) => {
              const active = isClusterPath(pathname, cluster.id)
              return (
                <Link
                  key={cluster.id}
                  to={clusterHref(cluster)}
                  title={cluster.name}
                  aria-current={active ? 'page' : undefined}
                  className={`relative grid size-10 shrink-0 place-items-center rounded-control font-data text-meta font-semibold transition-colors duration-500 ${
                    active
                      ? 'rail-arc bg-rail-raised text-rail-fg'
                      : 'text-rail-muted hover:bg-rail-raised hover:text-accent'
                  }`}
                >
                  {railChip(cluster)}
                  <span className="absolute top-1 right-1">
                    <EnvironmentDot environment={cluster.environment} />
                  </span>
                  {vulnRailDot(vulnCounts.get(cluster.id)) ? (
                    <span
                      aria-hidden="true"
                      className="absolute right-1 bottom-1 size-1.5 rounded-full bg-danger"
                    />
                  ) : null}
                  <span className="sr-only">
                    {cluster.name}
                    {vulnRailDot(vulnCounts.get(cluster.id)) ? ', exposed workloads with a fixable critical' : ''}
                  </span>
                </Link>
              )
            })}

            {/* A plus below a column of clusters reads as "add one to this
                column", so that is what it does. Only an administrator may
                register a cluster, so nobody else is offered it: the rail's
                rule is that every row in it resolves for whoever sees it. */}
            {isAdmin ? (
              <Link
                to="/admin/clusters/new"
                title="Register a cluster"
                className="grid size-10 shrink-0 place-items-center rounded-control border border-dashed border-rail-line text-rail-muted transition-colors duration-500 hover:bg-rail-raised hover:text-accent"
              >
                <Plus aria-hidden="true" className="size-4.5" />
                <span className="sr-only">Register a cluster</span>
              </Link>
            ) : null}
          </div>

          <span className="flex-1" />

          <button
            type="button"
            onClick={signOut}
            title="Sign out"
            className="grid size-10 place-items-center rounded-control text-rail-muted transition-colors duration-500 hover:bg-rail-raised hover:text-danger"
          >
            <LogOut aria-hidden="true" className="size-4.5" />
            <span className="sr-only">Sign out</span>
          </button>
        </nav>

        {/* Level two: what inside it. */}
        {mode === 'full' ? (
          <aside className="flex w-60 shrink-0 flex-col rounded-r-card">
            {/* The organisation sits beside the wordmark, outside the link:
                the link goes to the fleet, and its name is the console's. */}
            <div className="flex h-16 min-w-0 shrink-0 items-center gap-3 px-5">
              <Link to="/" className="shrink-0 text-rail-fg" title="All clusters" aria-label="kubemg - all clusters">
                <Wordmark className="text-[22px]" />
              </Link>
              <OrganisationIdentity tone="rail" />
            </div>

            {inAdmin ? (
              <AdminHeader cluster={returnCluster} />
            ) : (
              <PanelContext cluster={openCluster} clusters={clusters} />
            )}

            <div
              ref={panelScroll}
              className="min-h-0 flex-1 overflow-y-auto px-3 pt-4 pb-3 [scrollbar-color:var(--deck-accent)_transparent]"
            >
              {inAdmin ? (
                <AdminNav />
              ) : openCluster ? (
                <ClusterTree
                  key={openCluster.id}
                  cluster={openCluster}
                  categories={categories}
                  selected={selectedResource}
                />
              ) : (
                <FleetNav clusters={clusters} pathname={pathname} />
              )}
            </div>

            <AccountCard
              userId={user?.id ?? null}
              username={user?.username ?? ''}
              isAdmin={isAdmin}
              inAdmin={inAdmin}
              pathname={pathname}
              back={{
                to: returnCluster ? clusterHref(returnCluster) : '/',
                label: returnCluster ? `Back to ${returnCluster.name}` : 'Back to the fleet',
              }}
              onReadOnly={() => setReadOnlyOpen(true)}
            />
          </aside>
        ) : null}

        {openCluster && !inAdmin ? <EnvironmentEdge environment={openCluster.environment} /> : null}
      </div>

      {navOpen ? (
        <MobileNav
          clusters={clusters}
          pathname={pathname}
          isAdmin={isAdmin}
          theme={theme}
          onToggleTheme={toggle}
          username={user?.username ?? ''}
          role={user?.role ?? ''}
          onSignOut={signOut}
          onReadOnly={() => {
            setNavOpen(false)
            setReadOnlyOpen(true)
          }}
          onClose={() => setNavOpen(false)}
        />
      ) : null}

      <div className={`flex min-w-0 flex-col ${MAIN_OFFSET[mode]}`}>
        <header className="sticky top-0 z-10 bg-bg/85 backdrop-blur">
          {/* Inside the sticky header rather than above it, so the one line
              saying which installation this is does not scroll away from the
              operator who is about to act on it. */}
          <EnvironmentBanner />
          <div className="flex h-16 items-center gap-2.5 border-b border-line-soft px-4 lg:pl-0 xl:pr-6">
            <IconButton
              label="Open navigation"
              onClick={() => setNavOpen(true)}
              className={`${ROUND} lg:hidden`}
            >
              <Menu aria-hidden="true" className="size-4.5" />
            </IconButton>
            <IconButton
              label={mode === 'full' ? 'Hide the tree' : 'Show the tree'}
              onClick={togglePanel}
              className={`${ROUND} max-lg:hidden`}
            >
              {mode === 'full' ? (
                <PanelLeftClose aria-hidden="true" className="size-4.5" />
              ) : (
                <PanelLeftOpen aria-hidden="true" className="size-4.5" />
              )}
            </IconButton>

            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              className="flex h-10 min-w-0 flex-1 items-center gap-2.5 rounded-control border border-line bg-surface px-3 text-body text-faint transition-colors duration-300 hover:border-faint/60 hover:text-muted sm:max-w-sm"
            >
              <Search aria-hidden="true" className="size-4 shrink-0" />
              <span className="min-w-0 flex-1 truncate text-left">
                Search clusters, workloads, pages…
              </span>
              <span className="hidden sm:inline">
                <KeyHint>{PALETTE_HINT}</KeyHint>
              </span>
            </button>

            <span className="hidden flex-1 sm:block" />

            {/* Said on every page while it is on, and the way to end it. */}
            {readOnly.mode ? (
              <Button
                type="button"
                variant="secondary"
                onClick={() => setReadOnlyOpen(true)}
                className="h-10 shrink-0"
              >
                <Eye aria-hidden="true" className="size-4 text-warn" />
                <span className="max-sm:sr-only">{readOnlyLabel(readOnly.mode)}</span>
              </Button>
            ) : null}

            {/* A shell is not a page you browse to — it is a thing you reach
                for mid-question, from whatever page raised the question. So it
                is one control in the header that opens a dock over the page,
                drawn only where there is a cluster to open one on and a tunnel
                to reach it through. */}
            {openCluster && !inAdmin && hasTunnel(openCluster) ? (
              <Button
                type="button"
                variant="secondary"
                aria-pressed={shellDock.open}
                onClick={() => shellDock.toggle(openCluster.id, openCluster.name)}
                className={`h-10 ${shellDock.open ? 'border-faint/60 bg-raised' : ''}`}
              >
                <SquareTerminal aria-hidden="true" className="size-4" />
                <span className="hidden sm:inline">Shell</span>
                <span className="sr-only sm:hidden">Shell</span>
              </Button>
            ) : null}
            <IconButton
              label={theme === 'dark' ? 'Switch to the light deck' : 'Switch to the dark deck'}
              onClick={toggle}
              className={`${ROUND} max-lg:hidden`}
            >
              {theme === 'dark' ? (
                <Sun aria-hidden="true" className="size-4.5" />
              ) : (
                <Moon aria-hidden="true" className="size-4.5" />
              )}
            </IconButton>
          </div>
        </header>

        <main className="min-w-0 flex-1 px-4 pt-5 pb-4 lg:pl-0 xl:pr-6 xl:pb-6">
          <div className={PAGE_COLUMN[width]}>{children}</div>
        </main>

        {/* Below the work rather than beside it, on every page: what release
            this is and where its manual is. See AppFooter. */}
        <AppFooter width={width} />
      </div>

      {readOnlyOpen ? (
        <ReadOnlySheet mode={readOnly.mode} onChange={readOnly.adopt} onClose={() => setReadOnlyOpen(false)} />
      ) : null}

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        pages={pages}
        clusters={clusters}
      />
    </div>
  )
}


/* A row in the panel. `NavLink` sets `aria-current`, which is what lights the
   pill, so the class does not branch on whether the row is current. */
const RAIL_LINK =
  'nav-pill flex h-10 items-center gap-2.5 rounded-control px-3 text-body font-medium text-rail-muted'

/* A top-bar control: round, bordered, the template's shape. */
const ROUND = 'size-10 rounded-full border border-line bg-surface hover:text-accent'

/** The `kubemg` wordmark on its own — the mark already sits in the rail. */
function Wordmark({ className }: { className?: string }) {
  return (
    <span className={`font-brand font-bold tracking-[-0.045em] lowercase ${className ?? ''}`}>
      kubemg
    </span>
  )
}

/**
 * EnvironmentEdge is the environment of the open cluster, drawn down the tree's
 * own edge.
 *
 * The environment used to be a 1.5px dot in the panel, which made the single
 * most consequential fact on screen (that this shell is about to open in
 * production) the smallest mark on it. So it moved to the edge, where it
 * survives the tree collapsing.
 *
 * It adds **nothing to the layout**: it is the hairline that already divides the
 * rail from the tree, taking a tint. It sits *on* the rail's own `border-r`
 * (`left-16 -ml-px`, inside the sidebar card) rather than beside it — a second line one pixel over is
 * what made the earlier versions read as a stripe — and the mask fades it out
 * over the top and bottom fifth so it has no endpoints to notice.
 *
 * It is a sibling of the rail and the tree inside the card rather than a child
 * of either, and drawn last on its own layer: inside the tree, the one pixel
 * that overlaps the rail's border would be painted over and the tint vanish.
 *
 * Two earlier attempts are worth naming so they are not tried again. A 3px slab
 * of solid colour is the loudest thing on the deck, and the chrome is meant to
 * be the quietest. Lighting it — a glow plus a wash bleeding inward — was
 * quieter but still an *object*, and the deck's only moving mark is the breath
 * on a link that is genuinely open. What is
 * wanted here is peripheral vision only. You should not see this line when you
 * look at the tree; you should know the colour of the room.
 */
function EnvironmentEdge({ environment }: { environment: Environment }) {
  return (
    <span
      aria-hidden="true"
      className={`pointer-events-none absolute inset-y-0 left-16 z-10 -ml-px w-px bg-current [mask-image:linear-gradient(to_bottom,transparent,black_20%,black_80%,transparent)] ${ENVIRONMENT_EDGE[environment]}`}
    />
  )
}

/**
 * PanelContext is the tree's top slot, and the answer to "which cluster am I
 * about to act on".
 *
 * It is pinned rather than scrolled with the tree, and it is the *only* cluster
 * switcher in it. The same `ClusterMenu` opens from here and from the header,
 * and switching keeps whichever slot is open — Pods stays Pods.
 *
 * With no cluster open it names the fleet instead, and still opens the same
 * chooser: the top of the tree means the same thing either way.
 */
function PanelContext({
  cluster,
  clusters,
}: {
  cluster: Cluster | undefined
  clusters: Cluster[]
}) {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    function onOutside(event: MouseEvent) {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) setOpen(false)
    }
    window.addEventListener('mousedown', onOutside)
    return () => window.removeEventListener('mousedown', onOutside)
  }, [open])

  useEffect(() => {
    setOpen(false)
  }, [pathname])

  const slot = cluster ? currentClusterSlot(pathname, cluster.id) : null

  return (
    <div ref={rootRef} className="relative mx-3 shrink-0">
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        title="Switch cluster"
        onClick={() => setOpen((current) => !current)}
        className="flex min-h-14 w-full items-center gap-2.5 rounded-control border border-rail-line bg-rail-raised px-3 py-2 text-left transition-colors duration-300 hover:border-accent-line"
      >
        {cluster ? (
          <>
            <span className="min-w-0 flex-1 leading-tight">
              <span className="block truncate font-data text-body font-semibold text-rail-fg">
                {cluster.name}
              </span>
              <span className="mt-1 flex items-center gap-1.5">
                <EnvironmentTag environment={cluster.environment} />
                {cluster.kubernetes_version ? (
                  <span className="truncate font-data text-meta text-rail-faint">
                    {cluster.kubernetes_version}
                  </span>
                ) : null}
              </span>
            </span>
          </>
        ) : (
          <>
            <Layers aria-hidden="true" className="size-4.5 shrink-0 text-accent" />
            <span className="min-w-0 flex-1 leading-tight">
              <span className="block truncate text-body font-semibold text-rail-fg">
                All clusters
              </span>
              <span className="block text-meta text-rail-faint">
                {clusters.length} registered
              </span>
            </span>
          </>
        )}
        <span
          aria-hidden="true"
          className="grid size-7 shrink-0 place-items-center rounded-control border border-rail-line bg-rail text-rail-muted"
        >
          <ChevronsUpDown className="size-3.5" />
        </span>
      </button>

      {open ? (
        <ClusterMenu
          clusters={clusters}
          currentId={cluster?.id}
          onPick={(target) => {
            setOpen(false)
            navigate(slot ? clusterSlotHref(target, slot) : clusterHref(target))
          }}
          onFleet={() => {
            setOpen(false)
            navigate('/')
          }}
          onClose={() => setOpen(false)}
          className="absolute top-2 left-full z-40 ml-2"
        />
      ) : null}
    </div>
  )
}

/** The tree's head inside Administration: what this space is, and the way out. */
function AdminHeader({ cluster }: { cluster: Cluster | undefined }) {
  return (
    <div className="mx-3 flex min-h-14 shrink-0 items-center gap-2.5 rounded-control border border-rail-line bg-rail-raised px-3 py-2">
      <SlidersHorizontal aria-hidden="true" className="size-4.5 shrink-0 text-accent" />
      <span className="min-w-0 flex-1 leading-tight">
        <span className="block truncate text-body font-semibold text-rail-fg">
          Administration
        </span>
        <span className="block truncate text-meta text-rail-faint">
          {cluster ? `from ${cluster.name}` : 'the whole fleet'}
        </span>
      </span>
    </div>
  )
}

/** The platform team's own second level. */
function AdminNav() {
  return (
    <>
      {ADMIN_GROUPS.map((group, index) => (
        <div
          key={group.id}
          className={index === 0 ? '' : 'mt-4 border-t border-rail-line pt-4'}
        >
          <p className="nav-title px-1 pb-2">{group.label}</p>
          <ul className="flex flex-col gap-0.5">
            {group.items.map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.to === '/admin/clusters'}
                  className={RAIL_LINK}
                >
                  <item.icon aria-hidden="true" className="size-4 shrink-0" />
                  <span className="min-w-0 truncate">{item.label}</span>
                </NavLink>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </>
  )
}

/**
 * FleetNav is the tree with no cluster open: the fleet itself, which is the one
 * thing that helps you pick one. Once a cluster is open the switcher above is
 * the faster path and this would only compete with the resource tree for the
 * same column.
 */
function FleetNav({ clusters, pathname }: { clusters: Cluster[]; pathname: string }) {
  return (
    <>
      <ul className="flex flex-col gap-0.5">
        <li>
          <NavLink to="/" end className={RAIL_LINK}>
            <Gauge aria-hidden="true" className="size-4 shrink-0" />
            <span className="min-w-0 truncate">Fleet overview</span>
          </NavLink>
        </li>
      </ul>

      <div className="mt-4 border-t border-rail-line pt-4">
        <p className="nav-title flex items-center justify-between px-1 pb-2">
          <span>Clusters</span>
          <span className="font-data text-meta font-normal text-rail-faint">
            {clusters.length}
          </span>
        </p>

        {clusters.length === 0 ? (
          <p className="px-2 text-meta text-rail-faint">None registered yet.</p>
        ) : (
          <ul className="flex flex-col gap-0.5">
            {clusters.map((cluster) => (
              <li key={cluster.id}>
                <Link
                  to={clusterHref(cluster)}
                  aria-current={isClusterPath(pathname, cluster.id) ? 'page' : undefined}
                  className="nav-pill flex h-10 items-center gap-2.5 rounded-control px-3 text-rail-muted"
                >
                  <EnvironmentDot environment={cluster.environment} />
                  <span className="min-w-0 flex-1 truncate font-data text-body">
                    {cluster.name}
                  </span>
                  <LinkStatus state={linkState(cluster)} variant="glyph" surface="rail" />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </div>
    </>
  )
}

/**
 * Below the two-level breakpoint both levels collapse into one sheet. It lists
 * the fleet rather than a resource tree: a cluster's kinds are picked from the
 * selector at the top of its own page at this width, since a sixty-row tree in
 * a slide-over is not navigation, it is a scroll.
 */
function MobileNav({
  clusters,
  pathname,
  isAdmin,
  theme,
  onToggleTheme,
  username,
  role,
  onSignOut,
  onReadOnly,
  onClose,
}: {
  clusters: Cluster[]
  pathname: string
  isAdmin: boolean
  theme: 'dark' | 'light'
  onToggleTheme: () => void
  username: string
  role: string
  onSignOut: () => void
  onReadOnly: () => void
  onClose: () => void
}) {
  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (event.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div className="fixed inset-0 z-40 flex lg:hidden">
      <button
        type="button"
        aria-label="Close navigation"
        onClick={onClose}
        className="scrim-in absolute inset-0 bg-scrim"
      />

      <div
        role="dialog"
        aria-modal="true"
        aria-label="Navigation"
        className="relative flex h-full w-[19rem] max-w-[85%] flex-col border-r border-rail-line bg-rail"
      >
        <div className="flex h-14 shrink-0 items-center gap-2.5 px-4">
          <Lockup className="shrink-0 text-[15px] text-rail-fg" />
          <OrganisationIdentity tone="rail" />
          <button
            type="button"
            onClick={onClose}
            className="ml-auto grid size-8 place-items-center rounded-control text-rail-muted transition-colors hover:bg-rail-raised hover:text-rail-fg"
          >
            <X aria-hidden="true" className="size-4" />
            <span className="sr-only">Close navigation</span>
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-3 pb-4">
          <FleetNav clusters={clusters} pathname={pathname} />

          <div className="mt-5">
            <p className="nav-title px-1 pb-2">You</p>
            <ul className="flex flex-col gap-0.5">
              <li>
                <NavLink to={PROFILE_HOME} className={RAIL_LINK}>
                  <CircleUserRound aria-hidden="true" className="size-4 shrink-0" />
                  My profile
                </NavLink>
              </li>
              <li>
                <NavLink to={ACCESS_HOME} className={RAIL_LINK}>
                  <Timer aria-hidden="true" className="size-4 shrink-0" />
                  My access
                </NavLink>
              </li>
              <li>
                <NavLink to={CREDENTIALS_HOME} className={RAIL_LINK}>
                  <FileKey aria-hidden="true" className="size-4 shrink-0" />
                  My credentials
                </NavLink>
              </li>
              <li>
                <button type="button" onClick={onReadOnly} className={`${RAIL_LINK} w-full cursor-pointer`}>
                  <Eye aria-hidden="true" className="size-4 shrink-0" />
                  Read-only mode
                </button>
              </li>
            </ul>
          </div>

          {isAdmin
            ? ADMIN_GROUPS.map((group) => (
                <div key={group.id} className="mt-5">
                  <p className="nav-title px-1 pb-2">{group.label}</p>
                  <ul className="flex flex-col gap-0.5">
                    {group.items.map((item) => (
                      <li key={item.to}>
                        <NavLink
                          to={item.to}
                          end={item.to === '/admin/clusters'}
                          className={RAIL_LINK}
                        >
                          <item.icon aria-hidden="true" className="size-4 shrink-0" />
                          {item.label}
                        </NavLink>
                      </li>
                    ))}
                  </ul>
                </div>
              ))
            : null}
        </div>

        <div className="flex shrink-0 items-center gap-2.5 border-t border-rail-line px-3 py-3">
          {/* The name is the door to the account, as on the desktop card. */}
          <Link
            to={PROFILE_HOME}
            title="Your profile"
            className="-m-1 flex min-w-0 flex-1 items-center gap-2.5 rounded-control p-1 transition-colors hover:bg-rail-raised"
          >
            <span className="grid size-8 shrink-0 place-items-center rounded-full bg-rail-raised font-data text-meta font-semibold text-rail-fg">
              {username.slice(0, 2).toUpperCase()}
            </span>
            <span className="min-w-0 flex-1 leading-tight">
              <span className="block truncate text-body text-rail-fg">{username}</span>
              <span className="block text-meta text-rail-faint">{role}</span>
            </span>
          </Link>
          <button
            type="button"
            onClick={onToggleTheme}
            title={theme === 'dark' ? 'Switch to the light deck' : 'Switch to the dark deck'}
            className="grid size-8 shrink-0 place-items-center rounded-control text-rail-muted transition-colors hover:bg-rail-raised hover:text-rail-fg"
          >
            {theme === 'dark' ? (
              <Sun aria-hidden="true" className="size-4" />
            ) : (
              <Moon aria-hidden="true" className="size-4" />
            )}
            <span className="sr-only">Switch deck</span>
          </button>
          <button
            type="button"
            onClick={onSignOut}
            title="Sign out"
            className="grid size-8 shrink-0 place-items-center rounded-control text-rail-muted transition-colors hover:bg-rail-raised hover:text-danger"
          >
            <LogOut aria-hidden="true" className="size-4" />
            <span className="sr-only">Sign out</span>
          </button>
        </div>
      </div>
    </div>
  )
}
