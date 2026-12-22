import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { useLocation } from 'react-router'
import { fetchCRDs } from '../api/client'
import type { CustomResourceDefinition } from '../api/types'
import { clusterIdFromPath, hasTunnel } from '../lib/navigation'
import { discoverCategories, exploreCategories } from '../lib/resources'
import { useClusters } from './clusters-context'
import { InventoryContext } from './inventory-context'
import type { InventoryState } from './inventory-context'

/**
 * InventoryProvider is what the open cluster can browse, read once per cluster
 * rather than once per page.
 *
 * It used to live inside Explore, which was correct while Explore was the only
 * page with a resource tree beside it. The tree is now the console's second
 * level of navigation and is drawn on every one of a cluster's pages, so the
 * inventory has to outlive any one of them — otherwise the same cluster would
 * offer a different tree depending on which of its pages you happened to be on.
 *
 * Answers are cached per cluster for the session. Which CRDs a cluster has
 * changes only when somebody installs an operator, and re-reading them on every
 * move between two of its pages would spend a tunnel round trip to redraw the
 * navigation identically.
 */
export function InventoryProvider({ children }: { children: ReactNode }) {
  const { pathname } = useLocation()
  const { clusters } = useClusters()

  const clusterId = clusterIdFromPath(pathname)
  const cluster = clusterId !== null ? clusters.find((entry) => entry.id === clusterId) : undefined
  // Only a cluster with a tunnel can be asked. One without keeps the fixed
  // inventory, which is also exactly what its tree draws as unreachable.
  const readableId = cluster && hasTunnel(cluster) ? cluster.id : null

  // What each cluster answered, by cluster. One with no entry has not been asked
  // or has not answered, and that is kept apart from "it has none": a page
  // opened on a custom resource waits through the first and leaves on the
  // second. A tunnel that drops takes nothing away from an answer already here.
  const [answers, setAnswers] = useState<ReadonlyMap<number, CustomResourceDefinition[]>>(new Map())
  const crds = clusterId === null ? null : (answers.get(clusterId) ?? null)

  // Also re-runs when refresh() drops an answer, so an administrator who has
  // just changed what the sidebar offers re-reads it.
  useEffect(() => {
    if (readableId === null || answers.has(readableId)) return

    let cancelled = false
    const settle = (result: CustomResourceDefinition[]) => {
      if (!cancelled) setAnswers((previous) => new Map(previous).set(readableId, result))
    }

    fetchCRDs(readableId)
      .then(settle)
      // A namespace-scoped grant cannot list CRDs cluster-wide, and that is a
      // legitimate answer: the tree keeps its fixed inventory. It is cached
      // like any other, so the refusal is not re-asked on every navigation.
      .catch(() => settle([]))

    return () => {
      cancelled = true
    }
  }, [readableId, answers])

  const refresh = useCallback(() => {
    if (readableId === null) return
    setAnswers((previous) => {
      const next = new Map(previous)
      next.delete(readableId)
      return next
    })
  }, [readableId])

  const value = useMemo<InventoryState>(() => {
    // A kind an administrator took off this cluster's list is off it for
    // everybody, themselves included: the panel that curates the list is where
    // one is put back, and a tree that quietly differed by role would make
    // "what does a developer see here" unanswerable from the console. The flag
    // only ever reaches an administrator — everybody else is served the curated
    // list and never learns the row exists.
    const discovered = discoverCategories((crds ?? []).filter((crd) => !crd.hidden))
    return {
      discovered,
      categories: exploreCategories(discovered),
      ready: crds !== null,
      refresh,
    }
  }, [crds, refresh])

  return <InventoryContext.Provider value={value}>{children}</InventoryContext.Provider>
}
