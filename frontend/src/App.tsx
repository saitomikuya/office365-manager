import React, { Suspense } from 'react'
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { Layout } from './components/Layout'
import { ToastProvider } from './components/Toast'
import { AuthProvider, useAuth } from './context/AuthContext'
import { OrgProvider } from './context/OrgContext'
import { useDelayedFlag } from './lib/hooks'
import {
  DashboardPage,
  LoginPage,
  OrganizationsPage,
  PublicRegisterPage,
  SelfRegisterPage,
  SettingsPage,
  TaskDetailPage,
  TasksPage,
  UsersPage,
} from './lib/routes'
import { CardGridSkeleton, ErrorBoundary, TableSkeleton } from './ui'

function PageFallback() {
  return (
    <div className="space-y-5 animate-fade-in">
      <div className="h-7 w-36 bg-slate-200/70 rounded-lg animate-pulse" />
      <CardGridSkeleton count={3} />
      <div className="bg-white rounded-xl border border-slate-200 overflow-hidden">
        <TableSkeleton rows={5} cols={4} />
      </div>
    </div>
  )
}

function RouteView({ children }: { children: React.ReactNode }) {
  const { pathname } = useLocation()
  return (
    <ErrorBoundary key={pathname}>
      <Suspense fallback={<PageFallback />}>{children}</Suspense>
    </ErrorBoundary>
  )
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth()
  const showSpinner = useDelayedFlag(loading, 200)
  if (loading) {
    if (!showSpinner) return <div className="min-h-screen bg-canvas" />
    return (
      <div className="min-h-screen bg-canvas flex">
        <div className="hidden lg:block w-[var(--sidebar-w)] border-r border-slate-200 bg-white/80 p-5 space-y-4">
          <div className="h-9 w-36 bg-slate-200/70 rounded-lg animate-pulse" />
          <div className="space-y-2.5 pt-6">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-10 w-full bg-slate-100 rounded-xl animate-pulse" />
            ))}
          </div>
        </div>
        <div className="flex-1 flex flex-col">
          <div className="h-[var(--topbar-h)] border-b border-slate-200 bg-white/80 px-6 flex items-center justify-between">
            <div className="h-9 w-48 bg-slate-100 rounded-lg animate-pulse" />
            <div className="h-8 w-24 bg-slate-100 rounded-lg animate-pulse" />
          </div>
          <div className="p-6 max-w-[2000px] w-full mx-auto">
            <PageFallback />
          </div>
        </div>
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace />
  return <>{children}</>
}

export function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <OrgProvider>
          <BrowserRouter>
            <Suspense fallback={<div className="min-h-screen bg-canvas" />}>
              <Routes>
                <Route
                  path="/login"
                  element={
                    <ErrorBoundary>
                      <LoginPage />
                    </ErrorBoundary>
                  }
                />
                <Route
                  path="/r/:slug"
                  element={
                    <ErrorBoundary>
                      <PublicRegisterPage />
                    </ErrorBoundary>
                  }
                />
                <Route
                  element={
                    <ProtectedRoute>
                      <Layout />
                    </ProtectedRoute>
                  }
                >
                  <Route
                    path="/dashboard"
                    element={
                      <RouteView>
                        <DashboardPage />
                      </RouteView>
                    }
                  />
                  <Route
                    path="/users"
                    element={
                      <RouteView>
                        <UsersPage />
                      </RouteView>
                    }
                  />
                  <Route path="/recycle-bin" element={<Navigate to="/users?tab=deleted" replace />} />
                  <Route
                    path="/tasks"
                    element={
                      <RouteView>
                        <TasksPage />
                      </RouteView>
                    }
                  />
                  <Route
                    path="/tasks/:taskId"
                    element={
                      <RouteView>
                        <TaskDetailPage />
                      </RouteView>
                    }
                  />
                  <Route
                    path="/self-register"
                    element={
                      <RouteView>
                        <SelfRegisterPage />
                      </RouteView>
                    }
                  />
                  <Route
                    path="/orgs"
                    element={
                      <RouteView>
                        <OrganizationsPage />
                      </RouteView>
                    }
                  />
                  <Route
                    path="/settings"
                    element={
                      <RouteView>
                        <SettingsPage />
                      </RouteView>
                    }
                  />
                  <Route path="/" element={<Navigate to="/dashboard" replace />} />
                </Route>
                <Route path="*" element={<Navigate to="/dashboard" replace />} />
              </Routes>
            </Suspense>
          </BrowserRouter>
        </OrgProvider>
      </AuthProvider>
    </ToastProvider>
  )
}

export default App
