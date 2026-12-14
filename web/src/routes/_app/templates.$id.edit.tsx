import { useState } from 'react'
import { Link, createFileRoute, useNavigate } from '@tanstack/react-router'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowDown, ArrowLeft, ArrowUp, Plus, Save, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import type { FieldType, SigningOrder, Template, TemplateField, TemplateRole } from '@/api/types'
import { FieldPlacementCanvas, FieldPalette } from '@/components/pdf/FieldPlacementCanvas'
import { TemplatePdf } from '@/components/templates/TemplatePdf'
import { Button, FieldLabel, Input, Select, Spinner } from '@/components/ui'
import { FIELD_TYPES, clampFieldRect, getFieldTypeMeta, getSignerColor, newFieldPlacement } from '@/lib/format'

export const Route = createFileRoute('/_app/templates/$id/edit')({ component: TemplateEditorPage })

function TemplateEditorPage() {
  const { id } = Route.useParams()
  const query = useQuery({ queryKey: ['template', id], queryFn: () => api.getTemplate(id) })
  if (query.isLoading) return <Spinner label="Loading template…" />
  if (!query.data || query.data.template.archived_at) return <div className="space-y-3 p-6">
    <p role="alert">{query.error?.message ?? 'Archived templates are read-only.'}</p>
    <Link to="/templates" className="text-[var(--brand)]">Back to templates</Link>
  </div>
  return <TemplateEditor key={id} template={query.data.template} />
}

function localId() {
  return Array.from(crypto.getRandomValues(new Uint32Array(4)), n => n.toString(16)).join('-')
}

function newRole(order: number): TemplateRole {
  return { id: localId(), name: `Signer ${order}`, order }
}

function TemplateEditor({ template }: { template: Template }) {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [name, setName] = useState(template.name)
  const [order, setOrder] = useState<SigningOrder>(template.signing_order)
  const [roles, setRoles] = useState(() => template.roles.length ? template.roles : [newRole(1)])
  const [active, setActive] = useState(roles[0]!.id)
  const [fields, setFields] = useState(template.fields)
  const [pending, setPending] = useState<FieldType | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const field = fields.find(f => f.id === selected)

  const save = useMutation({
    mutationFn: () => {
      const names = roles.map(r => r.name.trim().toLowerCase())
      if (!name.trim()) throw new Error('Enter a template name.')
      if (names.includes('') || new Set(names).size !== names.length) throw new Error('Give each role a unique name.')
      return api.updateTemplate(template.id, {
        name: name.trim(), signing_order: order,
        roles: roles.map((r, i) => ({
          ...r, id: template.roles.some(saved => saved.id === r.id) ? r.id : undefined,
          name: r.name.trim(), order: i + 1,
        })),
        fields: fields.map(f => ({
          id: f.id, type: f.type, page: f.page, ...clampFieldRect(f),
          role: roles.find(r => r.id === f.role_id)!.name.trim(),
          label: f.label, required: f.required, validation_pattern: f.validation_pattern,
          default_value: f.default_value || null, mapping_key: f.mapping_key || undefined,
        })),
      })
    },
    onSuccess: result => {
      client.setQueryData(['template', template.id], result)
      void client.invalidateQueries({ queryKey: ['templates'] })
      void navigate({ to: '/templates/$id', params: { id: template.id } })
    },
  })
  function moveRole(index: number, delta: number) {
    const next = [...roles]
    next.splice(index + delta, 0, next.splice(index, 1)[0]!)
    setRoles(next)
  }
  function patchField(id: string, patch: Partial<TemplateField>) {
    setFields(prev => prev.map(f => f.id === id ? { ...f, ...patch } : f))
  }
  function removeField(id: string) {
    setFields(prev => prev.filter(f => f.id !== id))
    setSelected(null)
  }
  function place(type: FieldType, page: number, x: number, y: number) {
    const role = roles.find(r => r.id === active)!
    const created = {
      ...newFieldPlacement(type, page, x, y), id: localId(), role_id: role.id,
      role: role.name, validation_pattern: '', default_value: null,
    }
    setFields(prev => [...prev, created])
    setSelected(created.id)
    setPending(null)
  }

  return <div className="flex min-h-dvh flex-col lg:h-dvh">
    <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-[var(--border-default)] bg-[var(--bg-surface)] px-4 py-3">
      <Link aria-label="Back to template" to="/templates/$id" params={{ id: template.id }}><ArrowLeft size={18} /></Link>
      <h1 className="shrink-0 text-sm font-semibold">Edit template</h1>
      <Input aria-label="Template name" value={name} onChange={e => setName(e.target.value)} className="max-w-sm" />
      <Button className="ml-auto" variant="primary" loading={save.isPending} onClick={() => save.mutate()}><Save size={15} />Save</Button>
    </header>
    {save.error && <p role="alert" className="bg-[var(--danger-soft)] px-4 py-2 text-sm text-[var(--danger-text)]">{save.error.message}</p>}
    <fieldset disabled={save.isPending} className="grid min-h-0 min-w-0 flex-1 lg:grid-cols-[16rem_minmax(0,1fr)_16rem]">
      <aside className="space-y-5 border-r border-[var(--border-default)] bg-[var(--bg-surface)] p-4 lg:overflow-y-auto">
        <section className="space-y-3">
          <div className="flex items-center justify-between"><h2 className="text-sm font-semibold">Roles</h2>
            <Button size="sm" onClick={() => {
              const added = newRole(roles.length + 1)
              setRoles([...roles, added])
              setActive(added.id)
            }}><Plus size={14} />Add role</Button></div>
          <div><FieldLabel htmlFor="signing-order">Signing order</FieldLabel>
            <Select id="signing-order" value={order} onChange={e => setOrder(e.target.value as SigningOrder)}>
              <option value="parallel">Everyone at once</option><option value="sequential">One at a time</option>
            </Select></div>
          {roles.map((role, i) => <div key={role.id} className="space-y-1.5 rounded-lg border border-[var(--border-default)] p-2.5">
            <div className="flex items-center gap-1">
              <label htmlFor={role.id} className="mr-auto flex items-center gap-2 text-xs font-medium">
                <span className="h-2 w-2 rounded-full" style={{ background: getSignerColor(i).dot }} />Role {i + 1}
              </label>
              <Button size="sm" variant="ghost" className="px-1" aria-label={`Move role ${i + 1} up`} disabled={i === 0} onClick={() => moveRole(i, -1)}><ArrowUp size={14} /></Button>
              <Button size="sm" variant="ghost" className="px-1" aria-label={`Move role ${i + 1} down`} disabled={i === roles.length - 1} onClick={() => moveRole(i, 1)}><ArrowDown size={14} /></Button>
              <Button size="sm" variant="ghost" className="px-1" aria-label={`Remove role ${i + 1}`} disabled={roles.length < 2 || fields.some(f => f.role_id === role.id)}
                title="Remove role after reassigning its fields" onClick={() => {
                  const remaining = roles.filter(r => r.id !== role.id)
                  setRoles(remaining)
                  if (active === role.id) setActive(remaining[0]!.id)
                }}><Trash2 size={14} /></Button>
            </div>
            <Input id={role.id} value={role.name} onChange={e => setRoles(roles.map(r => r.id === role.id ? { ...r, name: e.target.value } : r))} />
          </div>)}
        </section>
        <section className="space-y-3 border-t border-[var(--border-default)] pt-4">
          <h2 className="text-sm font-semibold">Place fields</h2>
          <div><FieldLabel htmlFor="active-role">Assign new fields to</FieldLabel>
            <Select id="active-role" value={active} onChange={e => setActive(e.target.value)}>
              {roles.map((r, i) => <option key={r.id} value={r.id}>{r.name || `Role ${i + 1}`}</option>)}
            </Select></div>
          <FieldPalette pendingPlaceType={pending} onChoose={setPending} />
          <p className="text-xs text-[var(--text-muted)]">Drag a field onto the PDF or choose a field and click a page.</p>
        </section>
      </aside>
      <main className="min-w-0 overflow-x-auto p-3 lg:overflow-y-auto lg:p-5">
        {pending && <p role="status" className="mb-3 text-center text-sm">Place <strong>{pending}</strong> on a page. <button onClick={() => setPending(null)} className="text-[var(--brand)] underline">Cancel</button></p>}
        <TemplatePdf template={template}>{bytes => <FieldPlacementCanvas pdfBytes={bytes} fields={fields}
          owner={f => {
            const index = roles.findIndex(r => r.id === f.role_id)
            return { name: roles[index]?.name || `Role ${index + 1}`, index }
          }}
          selectedId={selected} pendingType={pending} onPlace={place} onChange={patchField} onDelete={removeField} onSelect={setSelected} />}
        </TemplatePdf>
      </main>
      <aside className="space-y-4 border-l border-[var(--border-default)] bg-[var(--bg-surface)] p-4 lg:overflow-y-auto">
        <h2 className="text-sm font-semibold">Field properties</h2>
        {field ? <>
          <p className="text-xs font-medium">Page {field.page}</p>
          <div><FieldLabel htmlFor="field-type">Field type</FieldLabel>
            <Select id="field-type" value={field.type} onChange={e => {
              const type = e.target.value as FieldType
              patchField(field.id, {
                type, default_value: null,
                label: field.label === getFieldTypeMeta(field.type).label ? getFieldTypeMeta(type).label : field.label,
              })
            }}>
              {FIELD_TYPES.map(f => <option key={f.type} value={f.type}>{f.label}</option>)}
            </Select></div>
          <div><FieldLabel htmlFor="assigned-role">Assigned role</FieldLabel>
            <Select id="assigned-role" value={field.role_id} onChange={e => patchField(field.id, { role_id: e.target.value })}>
              {roles.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
            </Select></div>
          <div><FieldLabel htmlFor="field-label">Label</FieldLabel>
            <Input id="field-label" value={field.label} onChange={e => patchField(field.id, { label: e.target.value })} /></div>
          <div><FieldLabel htmlFor="field-mapping-key">Mapping key (optional)</FieldLabel>
            <Input id="field-mapping-key" value={field.mapping_key ?? ''} maxLength={64}
              aria-describedby="mapping-key-hint" onChange={e => patchField(field.id, { mapping_key: e.target.value })} />
            <p id="mapping-key-hint" className="mt-1 text-xs text-[var(--text-muted)]">Use lowercase letters, digits, or underscores.</p></div>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={field.required}
            onChange={e => patchField(field.id, { required: e.target.checked })} />Required field</label>
          {!['signature', 'initials'].includes(field.type) && <div><FieldLabel htmlFor="field-default">Default value</FieldLabel>
            {field.type === 'checkbox' ? <Select id="field-default" value={field.default_value ?? ''} onChange={e => patchField(field.id, { default_value: e.target.value })}>
              <option value="">No default</option><option value="true">Checked</option><option value="false">Unchecked</option>
            </Select> : <Input id="field-default" type={field.type === 'phone' ? 'tel' : field.type} value={field.default_value ?? ''}
              onChange={e => patchField(field.id, { default_value: e.target.value })} />}</div>}
          <p className="text-xs text-[var(--text-muted)]">Focus a field on the PDF and use arrow keys to move it. Hold Alt to resize.</p>
          <Button size="sm" variant="danger" onClick={() => removeField(field.id)}><Trash2 size={14} />Remove field</Button>
        </> : <p className="text-sm text-[var(--text-muted)]">Select a field on the PDF to edit its properties.</p>}
      </aside>
    </fieldset>
  </div>
}
