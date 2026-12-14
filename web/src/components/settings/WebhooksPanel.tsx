import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Plus, Webhook } from 'lucide-react'
import { api } from '@/api/client'
import type { WebhookEndpoint } from '@/api/types'
import { Badge, Button, Card, Dialog, FieldLabel, Input, Spinner, useToast } from '@/components/ui'
import { formatDateTime } from '@/lib/format'
import { CopyField } from './CopyField'

const listKey = (orgId: string) => ['settings', orgId, 'webhooks'] as const
const eventLabel = (event: string) => event.replace(/^signature_request\./, '')

interface EditorProps {
  endpoint?: WebhookEndpoint
  eventTypes: string[]
  onClose: () => void
  onSaved: () => void
}

function WebhookEditor({ endpoint, eventTypes, onClose, onSaved }: EditorProps) {
  const [url, setUrl] = useState(endpoint?.url ?? '')
  // null represents the API's wildcard. An empty selection in the form cannot be saved.
  const [events, setEvents] = useState<string[] | null>(endpoint?.events.length ? endpoint.events : null)
  const [secret, setSecret] = useState('')
  const save = useMutation({
    mutationFn: async () => {
      if (endpoint) {
        await api.updateWebhook(endpoint.id, { events: events ?? [] })
      } else {
        const created = await api.createWebhook({ url: url.trim(), events: events ?? [] })
        setSecret(created.signing_secret)
      }
    },
    onSuccess: () => {
      onSaved()
      if (endpoint) onClose()
    },
  })
  const close = () => { if (!save.isPending) onClose() }
  const title = secret ? 'Copy your signing secret' : endpoint ? 'Edit events' : 'Add webhook'
  return (
    <Dialog open title={title} onClose={close} description={secret ? 'Save this secret now to verify incoming webhooks. It is shown once.' : endpoint?.url}>
      {secret ? (
        <div className="space-y-4">
          <CopyField value={secret} label="Signing secret" />
          <div className="flex justify-end"><Button variant="primary" onClick={close}>Done</Button></div>
        </div>
      ) : (
        <form className="space-y-5" onSubmit={(e) => { e.preventDefault(); save.mutate() }}>
          {!endpoint && (
            <div>
              <FieldLabel htmlFor="webhook-url">Endpoint URL</FieldLabel>
              <Input id="webhook-url" type="url" required placeholder="https://example.com/webhooks"
                value={url} onChange={(e) => setUrl(e.target.value)} />
            </div>
          )}
          <fieldset className="space-y-2 text-sm">
            <legend className="mb-2 font-medium">Signature request events</legend>
            <label className="flex items-center gap-2">
              <input type="checkbox" className="accent-[var(--brand)]" checked={events === null}
                onChange={(e) => setEvents(e.target.checked ? null : [])} />
              All events, including future events
            </label>
            <div className="grid grid-cols-2 gap-2 border-t border-[var(--border-default)] pt-3">
              {eventTypes.map((event) => (
                <label key={event} className="flex items-center gap-2 capitalize">
                  <input type="checkbox" className="accent-[var(--brand)]" checked={events === null || events.includes(event)}
                    onChange={(e) => {
                      const current = events ?? eventTypes
                      setEvents(e.target.checked ? [...current, event] : current.filter((item) => item !== event))
                    }} />
                  {eventLabel(event)}
                </label>
              ))}
            </div>
          </fieldset>
          {save.isError && <p role="alert" className="text-sm text-[var(--danger-text)]">{save.error.message}</p>}
          <div className="flex justify-end gap-2">
            <Button onClick={close} disabled={save.isPending}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={events?.length === 0} loading={save.isPending}>
              {endpoint ? 'Save events' : 'Create webhook'}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  )
}

function DeliveryHistory({ orgId, endpoint, onClose }: { orgId: string; endpoint: WebhookEndpoint; onClose: () => void }) {
  const history = useQuery({
    queryKey: [...listKey(orgId), endpoint.id],
    queryFn: () => api.getWebhook(endpoint.id),
  })
  return (
    <Dialog open onClose={onClose} title="Recent deliveries" description={endpoint.url} maxWidthClass="max-w-2xl">
      {history.isLoading && <Spinner label="Loading deliveries…" />}
      {history.isError && <p role="alert" className="text-sm text-[var(--danger-text)]">{history.error.message}</p>}
      {history.data && (history.data.deliveries.length === 0
        ? <p className="text-sm text-[var(--text-muted)]">No deliveries yet.</p>
        : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[var(--text-muted)]">
                <tr>{['Event', 'Status', 'Attempts', 'HTTP', 'Latest activity'].map((label) => <th key={label} className="p-2">{label}</th>)}</tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-default)]">
                {history.data.deliveries.map((delivery) => (
                  <tr key={delivery.id}>
                    <td className="p-2 capitalize">{eventLabel(delivery.event_type)}</td>
                    <td className="p-2 capitalize">{delivery.status.replace('_', ' ')}</td>
                    <td className="p-2">{delivery.attempts}</td>
                    <td className="p-2">{delivery.response_code ?? '—'}</td>
                    <td className="p-2">{formatDateTime(delivery.attempted_at ?? delivery.occurred_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
      <div className="mt-4 flex justify-end">
        <Button size="sm" loading={history.isFetching} onClick={() => void history.refetch()}>Refresh deliveries</Button>
      </div>
    </Dialog>
  )
}

function EndpointRow({ orgId, endpoint, eventTypes }: { orgId: string; endpoint: WebhookEndpoint; eventTypes: string[] }) {
  const [dialog, setDialog] = useState<'edit' | 'delete' | 'history' | null>(null)
  const { notify } = useToast()
  const queryClient = useQueryClient()
  const refresh = () => void queryClient.invalidateQueries({ queryKey: listKey(orgId) })
  const action = useMutation({
    mutationFn: async (operation: 'toggle' | 'test' | 'delete') => {
      switch (operation) {
        case 'toggle':
          await api.updateWebhook(endpoint.id, { enabled: !endpoint.enabled })
          break
        case 'test':
          await api.testWebhook(endpoint.id)
          break
        case 'delete':
          await api.deleteWebhook(endpoint.id)
          break
      }
    },
    onSuccess: (_, operation) => {
      setDialog(null)
      if (operation === 'test') notify('Test webhook queued', 'success')
      return queryClient.invalidateQueries({ queryKey: listKey(orgId) })
    },
    onError: (err) => notify(err.message, 'error'),
  })
  const close = () => { if (!action.isPending) setDialog(null) }
  return (
    <li className="space-y-3 px-5 py-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="break-all text-sm font-medium">{endpoint.url}</p>
          <p className="mt-1 text-xs text-[var(--text-muted)]">
            {endpoint.events.length ? endpoint.events.map(eventLabel).join(', ') : 'All events'}
          </p>
        </div>
        <Badge tone={endpoint.enabled ? 'success' : 'neutral'}>{endpoint.enabled ? 'Enabled' : 'Disabled'}</Badge>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" disabled={action.isPending} onClick={() => setDialog('edit')}>Edit events</Button>
        <Button size="sm" disabled={action.isPending} onClick={() => action.mutate('toggle')}>{endpoint.enabled ? 'Disable' : 'Enable'}</Button>
        <Button size="sm" disabled={!endpoint.enabled || action.isPending} onClick={() => action.mutate('test')}>Send test</Button>
        <Button size="sm" disabled={action.isPending} onClick={() => setDialog('history')}>Recent deliveries</Button>
        <Button size="sm" variant="ghost" disabled={action.isPending} onClick={() => setDialog('delete')}>Delete</Button>
      </div>
      {dialog === 'edit' && <WebhookEditor endpoint={endpoint} eventTypes={eventTypes} onClose={close} onSaved={refresh} />}
      {dialog === 'history' && <DeliveryHistory orgId={orgId} endpoint={endpoint} onClose={close} />}
      {dialog === 'delete' && (
        <Dialog open onClose={close} title="Delete webhook?" description={endpoint.url}>
          <p className="text-sm">This removes the endpoint and its delivery history. Pending deliveries will stop.</p>
          <div className="mt-4 flex justify-end gap-2">
            <Button onClick={close} disabled={action.isPending}>Cancel</Button>
            <Button variant="danger" loading={action.isPending} onClick={() => action.mutate('delete')}>Delete webhook</Button>
          </div>
        </Dialog>
      )}
    </li>
  )
}

export function WebhooksPanel({ orgId }: { orgId: string }) {
  const [creating, setCreating] = useState(false)
  const queryClient = useQueryClient()
  const list = useQuery({ queryKey: listKey(orgId), queryFn: () => api.listWebhooks() })
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between gap-4 border-b border-[var(--border-default)] px-5 py-4">
        <div>
          <h2 className="text-base font-semibold">Webhooks</h2>
          <p className="text-xs text-[var(--text-muted)]">Send signed event notifications to your HTTPS endpoints.</p>
        </div>
        <Button variant="primary" size="sm" disabled={!list.data} onClick={() => setCreating(true)}>
          <Plus className="h-4 w-4" /> Add webhook
        </Button>
      </div>
      {list.isLoading && <Spinner label="Loading webhooks…" />}
      {list.isError && <p role="alert" className="px-5 py-4 text-sm text-[var(--danger-text)]">{list.error.message}</p>}
      {list.data && (list.data.webhook_endpoints.length === 0 ? (
        <div className="flex flex-col items-center gap-2 px-5 py-10 text-sm text-[var(--text-muted)]">
          <Webhook className="h-6 w-6" /> No webhooks yet.
        </div>
      ) : (
        <ul className="divide-y divide-[var(--border-default)]">
          {list.data.webhook_endpoints.map((endpoint) => (
            <EndpointRow key={endpoint.id} orgId={orgId} endpoint={endpoint} eventTypes={list.data.event_types} />
          ))}
        </ul>
      ))}
      {creating && list.data && (
        <WebhookEditor eventTypes={list.data.event_types} onClose={() => setCreating(false)}
          onSaved={() => void queryClient.invalidateQueries({ queryKey: listKey(orgId) })} />
      )}
    </Card>
  )
}
