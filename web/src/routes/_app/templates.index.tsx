import { useRef, useState } from 'react'
import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useInfiniteQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Files, Plus } from 'lucide-react'
import { api } from '@/api/client'
import { Button, Card, Dialog, FieldLabel, Input, Spinner } from '@/components/ui'
import { formatDateShort } from '@/lib/format'

export const Route = createFileRoute('/_app/templates/')({ component: TemplatesPage })

function TemplatesPage() {
  const [includeArchived, setIncludeArchived] = useState(false)
  const [creating, setCreating] = useState(false)
  const list = useInfiniteQuery({
    queryKey: ['templates', includeArchived],
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) => api.listTemplates(includeArchived, pageParam),
    getNextPageParam: page => page.next_cursor ?? undefined,
  })
  const rows = list.data?.pages.flatMap(page => page.templates)
  return <div className="space-y-5">
    <header className="flex items-center justify-between gap-3">
      <h1 className="text-2xl font-semibold tracking-tight">Templates</h1>
      <Button variant="primary" onClick={() => setCreating(true)}><Plus size={16} />New template</Button>
    </header>
    <label className="inline-flex items-center gap-2 text-sm">
      <input type="checkbox" checked={includeArchived} onChange={e => setIncludeArchived(e.target.checked)} />Include archived
    </label>
    {list.isLoading && <Spinner label="Loading templates…" />}
    {list.error && <p role="alert">{list.error.message} <Button onClick={() => void list.refetch()}>Retry</Button></p>}
    {rows && (rows.length ? <Card className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="bg-[var(--bg-subtle)] text-xs text-[var(--text-secondary)]">
          <tr>{['Name', 'Roles', 'Updated'].map(title => <th key={title} className="px-4 py-3">{title}</th>)}</tr>
        </thead>
        <tbody>{rows.map(template => <tr key={template.id} className="border-t border-[var(--border-default)]">
          <td className="p-4"><Link to="/templates/$id" params={{ id: template.id }} className="font-medium text-[var(--brand)] hover:underline">{template.name}</Link>
            {template.archived_at && <span className="ml-2 rounded bg-[var(--bg-subtle)] px-2 py-1 text-xs">Archived</span>}
          </td>
          <td className="p-4">{template.roles.map(r => r.name).join(', ') || '—'}</td>
          <td className="whitespace-nowrap p-4">{formatDateShort(template.updated_at)}</td>
        </tr>)}</tbody>
      </table>
    </Card> : <Card className="space-y-2 p-10 text-center">
      <Files className="mx-auto h-7 w-7 text-[var(--text-muted)]" />
      <h2 className="font-semibold">No {includeArchived ? '' : 'active '}templates yet</h2>
      <p className="text-sm text-[var(--text-muted)]">Upload a PDF to reuse its roles and fields across documents.</p>
    </Card>)}
    {list.hasNextPage && <Button loading={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>Load more</Button>}
    {creating && <CreateTemplate onClose={() => setCreating(false)} />}
  </div>
}

function CreateTemplate({ onClose }: { onClose: () => void }) {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [name, setName] = useState('')
  const [file, setFile] = useState<File>()
  // If template creation fails after upload, retry with the same draft.
  const draft = useRef<{ file: File; id: string } | undefined>(undefined)
  const create = useMutation({
    mutationFn: async () => {
      if (!file || !name.trim()) throw new Error('Choose a PDF and enter a template name.')
      if (file.size > 25 * 1024 * 1024) throw new Error('Choose a PDF no larger than 25 MB.')
      if (await file.slice(0, 5).text() !== '%PDF-') throw new Error('Choose a PDF file.')
      if (draft.current?.file !== file) {
        const result = await api.createEnvelope(file)
        draft.current = { file, id: result.envelope.id }
        void client.invalidateQueries({ queryKey: ['envelopes'] })
      }
      return api.createTemplate(draft.current.id, name.trim())
    },
    onSuccess: result => {
      client.setQueryData(['template', result.template.id], result)
      void client.invalidateQueries({ queryKey: ['templates'] })
      void navigate({ to: '/templates/$id/edit', params: { id: result.template.id } })
    },
  })
  return <Dialog open onClose={() => { if (!create.isPending) onClose() }} title="New template" description="The source PDF is saved as a draft in Documents.">
    <form className="space-y-4" onSubmit={e => { e.preventDefault(); create.mutate() }}>
      <div><FieldLabel htmlFor="template-file">PDF file</FieldLabel>
        <input id="template-file" type="file" accept=".pdf,application/pdf" required disabled={create.isPending}
          onChange={e => {
            const next = e.target.files?.[0]
            setFile(next)
            if (next && !name.trim()) setName(next.name.replace(/\.pdf$/i, ''))
          }} /></div>
      <div><FieldLabel htmlFor="template-name">Template name</FieldLabel>
        <Input id="template-name" required value={name} disabled={create.isPending} onChange={e => setName(e.target.value)} /></div>
      {create.error && <p role="alert" className="text-sm text-[var(--danger-text)]">{create.error.message}</p>}
      <div className="flex justify-end gap-2"><Button disabled={create.isPending} onClick={onClose}>Cancel</Button>
        <Button variant="primary" type="submit" loading={create.isPending}>Create template</Button></div>
    </form>
  </Dialog>
}
