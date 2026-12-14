import { useEffect } from 'react'
import {
  Link,
  Outlet,
  createFileRoute,
  useNavigate,
  useRouterState,
} from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { FileText, Files, LogOut, Settings } from 'lucide-react'
import { api } from '@/api/client'
import { useTheme } from '@/lib/theme'
import { BrandMark, Button, Card, Spinner, ThemeToggle } from '@/components/ui'

export const Route = createFileRoute('/_app')({
  component: AppShell,
})

function AppShell() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { setBrandColor } = useTheme()
  const pathname = useRouterState({ select: (s) => s.location.pathname })

  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => api.getMe(),
  })

  useEffect(() => {
    if (meQuery.isError) {
      void navigate({ to: '/signin', replace: true })
    }
  }, [meQuery.isError, navigate])

  const brandColor = meQuery.data?.organisation?.brand_color
  useEffect(() => {
    if (brandColor) setBrandColor(brandColor)
    return () => setBrandColor(null)
  }, [brandColor, setBrandColor])

  const logoutMutation = useMutation({
    mutationFn: () => api.logout(),
    onSuccess: () => {
      queryClient.clear()
      void navigate({ to: '/signin', replace: true })
    },
  })

  if (meQuery.isLoading) {
    return (
      <div className="min-h-dvh flex items-center justify-center">
        <Spinner label="Loading workspace…" />
      </div>
    )
  }

  if (!meQuery.data) return null

  const { user, organisation } = meQuery.data

  if (!organisation) {
    return (
      <div className="min-h-dvh flex items-center justify-center p-6">
        <Card className="max-w-md w-full p-8 space-y-4 text-center">
          <BrandMark />
          <h1 className="text-lg font-semibold">No organisation yet</h1>
          <p className="text-sm text-[var(--text-secondary)]">
            You are signed in as {user.email || user.name}, but you are not a member of any
            organisation. Ask an administrator to invite you.
          </p>
          <Button
            variant="secondary"
            loading={logoutMutation.isPending}
            onClick={() => logoutMutation.mutate()}
          >
            <LogOut className="h-4 w-4" />
            Sign out
          </Button>
        </Card>
      </div>
    )
  }

  const isEditorRoute = pathname.endsWith('/edit')

  if (isEditorRoute) {
    return <Outlet />
  }

  const navLinkClass = (active: boolean) =>
    `inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
      active
        ? 'bg-[var(--bg-subtle)] text-[var(--text-primary)]'
        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
    }`

  return (
    <div className="min-h-dvh flex flex-col">
      <header className="sticky top-0 z-30 border-b border-[var(--border-default)] bg-[var(--bg-surface)]/95 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-1 px-2 sm:gap-4 sm:px-6">
          <div className="flex items-center gap-1 sm:gap-6">
            <Link to="/documents" className="focus:outline-none">
              <BrandMark
                name={organisation.name || 'VisiSign'}
                logoDataUrl={organisation.logo_data_url}
              />
            </Link>
            <nav aria-label="Primary" className="flex items-center gap-1">
              <Link
                to="/documents"
                className={navLinkClass(pathname.startsWith('/documents'))}
              >
                <FileText className="h-4 w-4" />
                <span className="sr-only sm:not-sr-only">Documents</span>
              </Link>
              <Link to="/templates" className={navLinkClass(pathname.startsWith('/templates'))}>
                <Files className="h-4 w-4" />
                <span className="sr-only sm:not-sr-only">Templates</span>
              </Link>
              <Link
                to="/settings"
                className={navLinkClass(pathname.startsWith('/settings'))}
              >
                <Settings className="h-4 w-4" />
                <span className="sr-only sm:not-sr-only">Settings</span>
              </Link>
            </nav>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden md:inline text-xs text-[var(--text-muted)] truncate max-w-[180px]">
              {user.name}
            </span>
            <ThemeToggle />
            <Button
              variant="ghost"
              size="sm"
              loading={logoutMutation.isPending}
              onClick={() => logoutMutation.mutate()}
              title="Sign out"
            >
              <LogOut className="h-4 w-4" />
              <span className="hidden sm:inline">Sign out</span>
            </Button>
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-6 sm:py-8">
        <Outlet />
      </main>
    </div>
  )
}
