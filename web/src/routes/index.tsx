import { useEffect } from 'react'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import { Spinner } from '@/components/ui'

export const Route = createFileRoute('/')({
  component: IndexRedirect,
})

function IndexRedirect() {
  const navigate = useNavigate()
  const optionsQuery = useQuery({
    queryKey: ['auth', 'options'],
    queryFn: () => api.getAuthOptions(),
  })

  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => api.getMe(),
    enabled: optionsQuery.isSuccess && !optionsQuery.data.setup_required,
  })

  useEffect(() => {
    if (optionsQuery.isSuccess && optionsQuery.data.setup_required) {
      void navigate({ to: '/setup', replace: true })
      return
    }
    if (meQuery.isSuccess) {
      void navigate({ to: '/documents', replace: true })
    } else if (meQuery.isError) {
      void navigate({ to: '/signin', replace: true })
    }
  }, [optionsQuery.isSuccess, optionsQuery.data, meQuery.isSuccess, meQuery.isError, navigate])

  return (
    <div className="min-h-dvh flex items-center justify-center">
      <Spinner label="Starting VisiSign…" />
    </div>
  )
}
