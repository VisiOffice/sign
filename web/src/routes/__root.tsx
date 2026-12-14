import type { QueryClient } from '@tanstack/react-query'
import {
  Link,
  Outlet,
  createRootRouteWithContext,
} from '@tanstack/react-router'
import { Button, Card } from '@/components/ui'

export interface RouterContext {
  queryClient: QueryClient
}

export const Route = createRootRouteWithContext<RouterContext>()({
  component: RootLayout,
  notFoundComponent: NotFoundPage,
})

function RootLayout() {
  return (
    <div className="min-h-dvh bg-[var(--bg-canvas)] text-[var(--text-primary)]">
      <Outlet />
    </div>
  )
}

function NotFoundPage() {
  return (
    <div className="min-h-dvh flex items-center justify-center p-6">
      <Card className="max-w-md w-full p-8 text-center space-y-4">
        <p className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
          404
        </p>
        <h1 className="text-xl font-semibold">Page not found</h1>
        <p className="text-sm text-[var(--text-secondary)]">
          The page you requested does not exist or may have moved.
        </p>
        <div className="pt-2">
          <Link to="/documents">
            <Button variant="primary">Go to documents</Button>
          </Link>
        </div>
      </Card>
    </div>
  )
}
