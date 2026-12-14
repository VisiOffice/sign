import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRound, Plus, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import type { ApiKey, CreateApiKeyResponse } from '@/api/types'
import { formatDateShort } from '@/lib/format'
import { Badge, Button, Card, Dialog, FieldLabel, Input, Spinner, useToast } from '@/components/ui'
import { CopyField } from './CopyField'

function keyStatus(key: ApiKey): { label: string; tone: 'success' | 'neutral' | 'danger' } {
  if (key.revoked_at) return { label: 'Revoked', tone: 'neutral' }
  if (key.expires_at && new Date(key.expires_at).getTime() <= Date.now()) {
    return { label: 'Expired', tone: 'danger' }
  }
  return { label: 'Active', tone: 'success' }
}

/** API keys for the public API (/v1): list, create (the key is shown once), revoke. */
export function ApiKeysPanel() {
  const queryClient = useQueryClient()
  const { notify } = useToast()
  const [createOpen, setCreateOpen] = useState(false)
  const [name, setName] = useState('')
  const [created, setCreated] = useState<CreateApiKeyResponse | null>(null)
  const [revoking, setRevoking] = useState<ApiKey | null>(null)

  const keysQuery = useQuery({
    queryKey: ['settings', 'api-keys'],
    queryFn: () => api.listApiKeys(),
  })

  const createMutation = useMutation({
    mutationFn: () => api.createApiKey({ name: name.trim() }),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['settings', 'api-keys'] })
      setCreated(res)
      setName('')
    },
    onError: (err) => {
      notify(err instanceof Error ? err.message : 'Could not create the key.', 'error')
    },
  })

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.revokeApiKey(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['settings', 'api-keys'] })
      setRevoking(null)
      notify('API key revoked', 'info')
    },
    onError: (err) => {
      notify(err instanceof Error ? err.message : 'Could not revoke the key.', 'error')
    },
  })

  const closeCreate = () => {
    setCreateOpen(false)
    setCreated(null)
    setName('')
  }

  const keys = keysQuery.data?.api_keys ?? []

  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between gap-4 border-b border-[var(--border-default)] px-5 py-4">
        <div>
          <h2 className="text-base font-semibold">API keys</h2>
          <p className="text-xs text-[var(--text-muted)]">
            Programs use these to call the VisiSign API as your organisation:{' '}
            <code className="font-mono">Authorization: Bearer vsk_…</code>
          </p>
        </div>
        <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
          <Plus className="h-4 w-4" />
          Create key
        </Button>
      </div>

      {keysQuery.isLoading ? (
        <Spinner label="Loading API keys…" />
      ) : keysQuery.isError ? (
        <p className="px-5 py-6 text-sm text-[var(--danger-text)]">
          {keysQuery.error instanceof Error ? keysQuery.error.message : 'Could not load API keys.'}
        </p>
      ) : keys.length === 0 ? (
        <div className="flex flex-col items-center gap-2 px-5 py-10 text-center">
          <KeyRound className="h-6 w-6 text-[var(--text-muted)]" />
          <p className="text-sm text-[var(--text-secondary)]">No API keys yet.</p>
        </div>
      ) : (
        <ul className="divide-y divide-[var(--border-default)]">
          {keys.map((key) => {
            const status = keyStatus(key)
            return (
              <li
                key={key.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5"
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium truncate">{key.name}</span>
                    <Badge tone={status.tone}>{status.label}</Badge>
                  </div>
                  <p className="font-mono text-xs text-[var(--text-muted)]">
                    {key.prefix}…{key.last4}
                  </p>
                  <p className="text-xs text-[var(--text-muted)]">
                    Created {formatDateShort(key.created_at)} · Last used{' '}
                    {key.last_used_at ? formatDateShort(key.last_used_at) : 'never'}
                    {key.expires_at && ` · Expires ${formatDateShort(key.expires_at)}`}
                  </p>
                </div>
                {!key.revoked_at && (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setRevoking(key)}
                    aria-label={`Revoke ${key.name}`}
                  >
                    <Trash2 className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                    Revoke
                  </Button>
                )}
              </li>
            )
          })}
        </ul>
      )}

      <Dialog
        open={createOpen}
        onClose={closeCreate}
        title={created ? 'Copy your new API key' : 'Create API key'}
        description={
          created
            ? 'This is the only time the key is shown. Store it somewhere safe.'
            : 'Name the key after the program that will use it.'
        }
      >
        {created ? (
          <div className="space-y-4">
            <CopyField value={created.key} label="API key" />
            <div className="flex justify-end pt-2 border-t border-[var(--border-default)]">
              <Button variant="primary" onClick={closeCreate}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              createMutation.mutate()
            }}
            className="space-y-4"
          >
            <div>
              <FieldLabel htmlFor="api-key-name">Name</FieldLabel>
              <Input
                id="api-key-name"
                required
                placeholder="CRM integration"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
              <Button variant="secondary" onClick={closeCreate}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" loading={createMutation.isPending}>
                Create key
              </Button>
            </div>
          </form>
        )}
      </Dialog>

      <Dialog
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        title="Revoke API key"
        description={
          revoking
            ? `Programs using “${revoking.name}” will stop working at once. This cannot be undone.`
            : undefined
        }
      >
        <div className="flex items-center justify-end gap-2">
          <Button variant="secondary" onClick={() => setRevoking(null)}>
            Cancel
          </Button>
          <Button
            variant="danger"
            loading={revokeMutation.isPending}
            onClick={() => revoking && revokeMutation.mutate(revoking.id)}
          >
            Revoke key
          </Button>
        </div>
      </Dialog>
    </Card>
  )
}
