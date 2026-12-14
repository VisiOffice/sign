import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { Plus, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import type { Template } from '@/api/types'
import { Button, Dialog, FieldLabel, Input, Textarea } from '@/components/ui'

export function UseTemplateDialog({ template, onClose }: { template: Template; onClose: () => void }) {
  const client = useQueryClient()
  const navigate = useNavigate()
  const [roles, setRoles] = useState(() => template.roles.map(r => ({
    role: r.name, name: r.default_name ?? '', email: r.default_email ?? '',
  })))
  const [copies, setCopies] = useState<Array<{ key: number; name: string; email: string }>>([])
  const [message, setMessage] = useState('')
  const create = useMutation({
    mutationFn: () => {
      const cc = copies.map(copy => ({ name: copy.name.trim(), email: copy.email.trim() }))
      const recipients = [...roles, ...cc]
      if (recipients.some(r => !r.name.trim())) throw new Error('Enter a name for every recipient.')
      const ccEmails = [...cc, ...roles.filter(r => r.role.toLowerCase() === 'cc')].map(r => r.email.trim().toLowerCase())
      if (new Set(ccEmails).size < ccEmails.length) throw new Error('Each CC recipient needs a different email address.')
      return api.useTemplate(template.id, { roles, message, cc })
    },
    onSuccess: result => {
      client.setQueryData(['envelope', result.envelope.id], result)
      void client.invalidateQueries({ queryKey: ['envelopes'] })
      void client.invalidateQueries({ queryKey: ['template', template.id] })
      void navigate({ to: '/documents/$id', params: { id: result.envelope.id } })
    },
  })
  return <Dialog open title="Use template" description={template.name} onClose={() => { if (!create.isPending) onClose() }}>
    <form onSubmit={e => { e.preventDefault(); create.mutate() }}>
      <fieldset disabled={create.isPending} className="space-y-4">
        {roles.map((role, i) => <fieldset key={role.role} className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <legend className="mb-2 text-sm font-semibold">{role.role}</legend>
          {(['name', 'email'] as const).map(key => <div key={key}>
            <FieldLabel htmlFor={`role-${i}-${key}`}>{key === 'email' ? 'Email' : 'Full name'}</FieldLabel>
            <Input id={`role-${i}-${key}`} aria-label={`${role.role} ${key}`} type={key === 'email' ? 'email' : 'text'} required
              value={role[key]} onChange={e => setRoles(roles.map((r, j) => i === j ? { ...r, [key]: e.target.value } : r))} />
          </div>)}
        </fieldset>)}
        <section className="space-y-2 border-t border-[var(--border-default)] pt-3">
          <div className="flex items-center justify-between"><h3 className="text-sm font-semibold">CC recipients</h3>
            <Button size="sm" onClick={() => setCopies([...copies, { key: (copies.at(-1)?.key ?? 0) + 1, name: '', email: '' }])}>
              <Plus size={14} />Add CC</Button></div>
          {copies.map((copy, i) => <div key={copy.key} className="flex items-end gap-2">
            {(['name', 'email'] as const).map(key => <div key={key} className="min-w-0 flex-1">
              <FieldLabel htmlFor={`cc-${i}-${key}`}>CC {i + 1} {key}</FieldLabel>
              <Input id={`cc-${i}-${key}`} required type={key === 'email' ? 'email' : 'text'} value={copy[key]}
                onChange={e => setCopies(copies.map(c => c.key === copy.key ? { ...c, [key]: e.target.value } : c))} />
            </div>)}
            <Button variant="ghost" aria-label={`Remove CC ${i + 1}`} onClick={() => setCopies(copies.filter(c => c.key !== copy.key))}><Trash2 size={15} /></Button>
          </div>)}
        </section>
        <div><FieldLabel htmlFor="template-message">Message to signers (optional)</FieldLabel>
          <Textarea id="template-message" rows={3} value={message} onChange={e => setMessage(e.target.value)} /></div>
        {create.error && <p role="alert" className="text-sm text-[var(--danger-text)]">{create.error.message}</p>}
        <div className="flex justify-end gap-2"><Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" loading={create.isPending}>Create draft</Button></div>
      </fieldset>
    </form>
  </Dialog>
}
