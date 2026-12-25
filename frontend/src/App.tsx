import { useI18n } from '@/i18n'
import { useState } from 'react'
import { Navigate, Outlet, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { AuthProvider, useAuth } from '@/auth/AuthContext'
import { WorkspaceProvider } from '@/auth/WorkspaceContext'
import { ToastProvider } from '@/components/Toast'
import { AppShell } from '@/components/layout/AppShell'
import { LoginPage } from '@/pages/Login'
import { DashboardPage } from '@/pages/Dashboard'
import { ScannersPage } from '@/pages/Scanners'
import { NewTaskPage } from '@/pages/NewTask'
import { TasksPage } from '@/pages/Tasks'
import { TaskDetailPage } from '@/pages/TaskDetail'
import { FindingsPage } from '@/pages/Findings'
import { SniperPage } from '@/pages/SniperPage'
import { VpnPage } from '@/pages/VpnPage'
import { WorkflowsPage } from '@/pages/Workflows'
import { TargetsPage } from '@/pages/Targets'
import { ReportsPage } from '@/pages/Reports'
import { ReportBuilderPage } from '@/pages/ReportBuilder'
import { EngagementsPage } from '@/pages/Engagements'
import { SchedulesPage } from '@/pages/Schedules'
import { SettingsPage } from '@/pages/Settings'
import { AttackSurfacePage } from '@/pages/AttackSurfacePage'
import { OobHandlersPage } from '@/pages/OobHandlersPage'
import { EmptyState } from '@/components/ui'
import { Link } from 'react-router-dom'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 5_000 },
  },
})

function ProtectedLayout() {
  const { t: tr } = useI18n()
  const { user, ready } = useAuth()
  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-surface-page">
        <div className="flex items-center gap-3 text-sm text-slate-500">
          <span className="h-5 w-5 animate-spin rounded-full border-2 border-slate-300 border-t-brand-600" />
          {tr("Restoring session…")}
        </div>
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace />
  return (
    <WorkspaceProvider>
      <AppShell>
        <Outlet />
      </AppShell>
    </WorkspaceProvider>
  )
}

function NotFound() {
  const { t: tr } = useI18n()
  return (
    <EmptyState
      title={tr("Page not found")}
      description="The page you are looking for does not exist."
      action={
        <Link className="btn-primary" to="/">
          {tr("Back to dashboard")}
        </Link>
      }
    />
  )
}

export default function App() {
  const [ready] = useState(true)
  if (!ready) return null
  return (
    <QueryClientProvider client={queryClient}>
      <AuthProvider>
        <ToastProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<ProtectedLayout />}>
              <Route path="/" element={<DashboardPage />} />
              <Route path="/scanners" element={<ScannersPage />} />
              <Route path="/tasks/new" element={<NewTaskPage />} />
              <Route path="/tasks" element={<TasksPage />} />
              <Route path="/tasks/:id" element={<TaskDetailPage />} />
              <Route path="/findings" element={<FindingsPage />} />
              <Route path="/sniper" element={<SniperPage />} />
              <Route path="/vpn" element={<VpnPage />} />
              <Route path="/targets" element={<TargetsPage />} />
              <Route path="/surface" element={<AttackSurfacePage />} />
              <Route path="/handlers" element={<OobHandlersPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/reports/new" element={<ReportBuilderPage />} />
              <Route path="/engagements" element={<EngagementsPage />} />
              <Route path="/schedules" element={<SchedulesPage />} />
              <Route path="/workflows" element={<WorkflowsPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<NotFound />} />
            </Route>
          </Routes>
        </ToastProvider>
      </AuthProvider>
    </QueryClientProvider>
  )
}
