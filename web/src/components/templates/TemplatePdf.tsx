import type { ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import type { Template } from '@/api/types'
import { Button, Spinner } from '@/components/ui'

export function TemplatePdf({ template, children }: {
  template: Template
  children: (bytes: Uint8Array) => ReactNode
}) {
  const pdf = useQuery({
    queryKey: ['template-pdf', template.id, template.document_sha256],
    staleTime: Infinity,
    queryFn: () => api.getTemplatePdf(template.id),
  })
  if (pdf.data) return children(pdf.data)
  if (pdf.isLoading) return <Spinner label="Loading template PDF…" />
  return <div role="alert" className="space-y-3 rounded-xl bg-[var(--bg-surface)] p-5 text-sm">
    <p>{pdf.error?.message ?? 'The template PDF could not be loaded.'}</p>
    <Button size="sm" onClick={() => void pdf.refetch()}>Retry</Button>
  </div>
}
