import { useState } from 'react'
import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Archive, ArrowLeft, Pencil, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import type { Template } from '@/api/types'
import { PdfDocumentViewer } from '@/components/pdf/PdfDocumentViewer'
import { TemplatePdf } from '@/components/templates/TemplatePdf'
import { UseTemplateDialog } from '@/components/templates/UseTemplateDialog'
import { Button, Card, Dialog, Spinner } from '@/components/ui'
import { formatDateTime, getSignerColor } from '@/lib/format'

export const Route = createFileRoute('/_app/templates/$id/')({ component: TemplateDetailPage })

function TemplateDetailPage() {
  const { id } = Route.useParams()
  const query = useQuery({ queryKey: ['template', id], queryFn: () => api.getTemplate(id) })
  return <div className="space-y-4">
    <Link to="/templates" className="inline-flex items-center gap-2 text-sm text-[var(--text-secondary)] hover:underline"><ArrowLeft size={15} />Templates</Link>
    {query.isLoading && <Spinner label="Loading template…" />}
    {query.error && <p role="alert">{query.error.message} <Button onClick={() => void query.refetch()}>Retry</Button></p>}
    {query.data && <TemplateDetail key={id} template={query.data.template} />}
  </div>
}

function TemplateDetail({ template }: { template: Template }) {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [dialog, setDialog] = useState<'use' | 'delete' | 'archive' | null>(null)
  const change = useMutation({
    mutationFn: async (action: 'delete' | 'archive') => {
      if (action === 'delete') await api.deleteTemplate(template.id)
      else return api.archiveTemplate(template.id)
    },
    onSuccess: result => {
      void client.invalidateQueries({ queryKey: ['templates'] })
      setDialog(null)
      if (result) client.setQueryData(['template', template.id], result)
      else {
        void client.invalidateQueries({ queryKey: ['template', template.id] })
        void navigate({ to: '/templates' })
      }
    },
  })
  return <>
    <header className="flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="break-words text-2xl font-semibold tracking-tight">{template.name}</h1>
        <p className="mt-1 text-xs text-[var(--text-muted)]">{template.archived_at && 'Archived · '}Updated {formatDateTime(template.updated_at)}</p>
      </div>
      {!template.archived_at && <div className="flex flex-wrap items-center gap-2">
        <Button variant="ghost" size="sm" onClick={() => { change.reset(); setDialog('archive') }}><Archive size={14} />Archive</Button>
        <Button variant="ghost" size="sm" onClick={() => { change.reset(); setDialog('delete') }}><Trash2 size={14} />Delete</Button>
        <Link to="/templates/$id/edit" params={{ id: template.id }} className="inline-flex h-9 items-center gap-2 rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] px-3 text-sm font-medium">
          <Pencil size={14} />Edit</Link>
        <Button variant="primary" onClick={() => setDialog('use')}>Use template</Button>
      </div>}
    </header>
    {template.description && <p className="text-sm">{template.description}</p>}
    <div className="grid items-start gap-5 md:grid-cols-[14rem_minmax(0,1fr)]">
      <Card className="space-y-3 p-4">
        <h2 className="text-sm font-semibold">Roles</h2>
        <p className="text-xs text-[var(--text-muted)]">{template.signing_order === 'sequential' ? 'Sign one at a time' : 'Sign at the same time'}</p>
        {template.roles.length ? <ol className="space-y-2">{template.roles.map((r, i) => <li key={r.id} className="flex items-center gap-2 text-sm">
          <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: getSignerColor(i).dot }} />
          {template.signing_order === 'sequential' && `${i + 1}. `}{r.name}
        </li>)}</ol> : <p className="text-sm">No roles defined</p>}
        <p className="border-t border-[var(--border-default)] pt-3 text-xs text-[var(--text-muted)]">
          {template.page_count} {template.page_count === 1 ? 'page' : 'pages'} · {template.fields.length} {template.fields.length === 1 ? 'field' : 'fields'}
        </p>
      </Card>
      <section aria-label="Template preview" className="min-w-0 overflow-x-auto">
        <TemplatePdf template={template}>{bytes => <PdfDocumentViewer pdfBytes={bytes} renderPageOverlay={({ pageNumber }) =>
          template.fields.filter(f => f.page === pageNumber).map(field => {
            const color = getSignerColor(template.roles.findIndex(r => r.id === field.role_id))
            return <div key={field.id} title={`${field.role} · ${field.label || field.type}`}
              className="absolute flex items-center justify-center overflow-hidden rounded border px-1 text-xs font-medium"
              style={{ left: `${field.x * 100}%`, top: `${field.y * 100}%`, width: `${field.width * 100}%`, height: `${field.height * 100}%`,
                borderColor: color.border, backgroundColor: color.bg, color: color.text }}>
              <span className="truncate">{field.label || field.type}{field.required && ' *'}</span>
            </div>
          })
        } />}</TemplatePdf>
      </section>
    </div>
    {dialog === 'use' && <UseTemplateDialog template={template} onClose={() => setDialog(null)} />}
    {(dialog === 'delete' || dialog === 'archive') && <Dialog open title={dialog === 'delete' ? 'Delete template?' : 'Archive template?'}
      description={`“${template.name}” will move to the archive. Existing documents keep their fields and recipients.`}
      onClose={() => { if (!change.isPending) setDialog(null) }}>
      {change.error && <p role="alert" className="mb-3 text-sm text-[var(--danger-text)]">{change.error.message}</p>}
      <div className="flex justify-end gap-2"><Button autoFocus disabled={change.isPending} onClick={() => setDialog(null)}>Cancel</Button>
        <Button variant={dialog === 'delete' ? 'danger' : 'primary'} loading={change.isPending} onClick={() => change.mutate(dialog)}>
          {dialog === 'delete' ? 'Delete template' : 'Archive template'}</Button></div>
    </Dialog>}
  </>
}
