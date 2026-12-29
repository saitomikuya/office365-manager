import { lazyWithRetry } from './lazyWithRetry'

export const loaders = {
  '/login': () => import('../pages/LoginPage').then((m) => ({ default: m.LoginPage })),
  '/dashboard': () => import('../pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
  '/users': () => import('../pages/users/UsersPage').then((m) => ({ default: m.UsersPage })),
  '/tasks': () => import('../pages/tasks/TasksPage').then((m) => ({ default: m.TasksPage })),
  '/tasks/:taskId': () => import('../pages/tasks/TaskDetailPage').then((m) => ({ default: m.TaskDetailPage })),
  '/self-register': () => import('../pages/SelfRegisterPage').then((m) => ({ default: m.SelfRegisterPage })),
  '/r/:slug': () => import('../pages/PublicRegisterPage').then((m) => ({ default: m.PublicRegisterPage })),
  '/orgs': () => import('../pages/OrganizationsPage').then((m) => ({ default: m.OrganizationsPage })),
  '/settings': () => import('../pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
}

export const LoginPage = lazyWithRetry(loaders['/login'])
export const DashboardPage = lazyWithRetry(loaders['/dashboard'])
export const UsersPage = lazyWithRetry(loaders['/users'])
export const TasksPage = lazyWithRetry(loaders['/tasks'])
export const TaskDetailPage = lazyWithRetry(loaders['/tasks/:taskId'])
export const SelfRegisterPage = lazyWithRetry(loaders['/self-register'])
export const PublicRegisterPage = lazyWithRetry(loaders['/r/:slug'])
export const OrganizationsPage = lazyWithRetry(loaders['/orgs'])
export const SettingsPage = lazyWithRetry(loaders['/settings'])

const prefetched = new Set<string>()

export function prefetchRoute(path: string) {
  const loader = (loaders as Record<string, (() => Promise<any>) | undefined>)[path]
  if (!loader || prefetched.has(path)) return
  prefetched.add(path)
  loader().catch(() => prefetched.delete(path))
}

export function prefetchAllRoutes() {
  const run = () => {
    Object.keys(loaders).forEach((p) => {
      if (p !== '/login' && p !== '/r/:slug') prefetchRoute(p)
    })
  }
  if (typeof window === 'undefined') return
  if ('requestIdleCallback' in window) {
    ;(window as any).requestIdleCallback(run, { timeout: 2500 })
  } else {
    globalThis.setTimeout(run, 800)
  }
}
