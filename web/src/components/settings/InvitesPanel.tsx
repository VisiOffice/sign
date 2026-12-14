import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Mail, Plus, Trash2 } from 'lucide-react'
import { api } from '@/api/client'
import type { InviteRole } from '@/api/types'
import { formatDateShort } from '@/lib/format'
import {
  Badge,
  Button,
  Card,
  Dialog,
  FieldLabel,
  Input,
  Select,
  Spinner,
  useToast,
} from '@/components/ui'
import { CopyField } from './CopyField'

/** Pending invitations: invite someone, see who has not accepted yet, revoke. */
export function InvitesPanel({ isOwner }: { isOwner: boolean }) {
  const queryClient = useQueryClient()
  const { notify } = useToast()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<InviteRole>('member')
  const [inviteUrl, setInviteUrl] = useState<string | null>(null)

  const invitesQuery = useQuery({
    queryKey: ['settings', 'invites'],
    queryFn: () => api.listInvites(),
  })

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['settings', 'invites'] })
    void queryClient.invalidateQueries({ queryKey: ['settings', 'members'] })
  }

  const close = () => {
    setOpen(false)
    setInviteUrl(null)
    setName('')
    setEmail('')
    setRole('member')
  }

  const inviteMutation = useMutation({
    mutationFn: () => api.inviteMember({ name: name.trim(), email: email.trim(), role }),
    onSuccess: (res) => {
      refresh()
      if (!res.emailed && res.invite_url) {
        // Mail is not configured: the admin passes the link on.
        setInviteUrl(res.invite_url)
        return
      }
      close()
      notify(`Invitation sent to ${res.member.email}`, 'success')
    },
    onError: (err) => {
      notify(err instanceof Error ? err.message : 'Could not send the invitation.', 'error')
    },
  })

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.revokeInvite(id),
    onSuccess: () => {
      refresh()
      notify('Invitation revoked', 'info')
    },
    onError: (err) => {
      notify(err instanceof Error ? err.message : 'Could not revoke the invitation.', 'error')
    },
  })

  const invites = invitesQuery.data?.invites ?? []

  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between gap-4 border-b border-[var(--border-default)] px-5 py-4">
        <div>
          <h2 className="text-base font-semibold">Invitations</h2>
          <p className="text-xs text-[var(--text-muted)]">
            Invite people to upload documents and send envelopes. Links last 7 days.
          </p>
        </div>
        <Button variant="primary" size="sm" onClick={() => setOpen(true)}>
          <Plus className="h-4 w-4" />
          Invite member
        </Button>
      </div>

      {invitesQuery.isLoading ? (
        <Spinner label="Loading invitations…" />
      ) : invitesQuery.isError ? (
        <p className="px-5 py-6 text-sm text-[var(--danger-text)]">
          {invitesQuery.error instanceof Error
            ? invitesQuery.error.message
            : 'Could not load invitations.'}
        </p>
      ) : invites.length === 0 ? (
        <div className="flex flex-col items-center gap-2 px-5 py-10 text-center">
          <Mail className="h-6 w-6 text-[var(--text-muted)]" />
          <p className="text-sm text-[var(--text-secondary)]">No pending invitations.</p>
        </div>
      ) : (
        <ul className="divide-y divide-[var(--border-default)]">
          {invites.map((invite) => (
            <li
              key={invite.id}
              className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium truncate">
                    {invite.name || invite.email}
                  </span>
                  <Badge tone={invite.status === 'expired' ? 'danger' : 'warning'}>
                    {invite.status === 'expired' ? 'Expired' : 'Pending'}
                  </Badge>
                  <Badge>{invite.role === 'admin' ? 'Admin' : 'Member'}</Badge>
                </div>
                <p className="text-xs text-[var(--text-muted)] truncate">
                  {invite.email} · Invited {formatDateShort(invite.created_at)} · Expires{' '}
                  {formatDateShort(invite.expires_at)}
                </p>
              </div>
              <Button
                size="sm"
                variant="ghost"
                disabled={revokeMutation.isPending}
                onClick={() => revokeMutation.mutate(invite.id)}
                aria-label={`Revoke invitation for ${invite.email}`}
              >
                <Trash2 className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                Revoke
              </Button>
            </li>
          ))}
        </ul>
      )}

      <Dialog
        open={open}
        onClose={close}
        title={inviteUrl ? 'Share the invitation link' : 'Invite member'}
        description={
          inviteUrl
            ? 'Email is not set up on this server, so no invitation was sent. Send this link to them yourself; it works once and lasts 7 days.'
            : 'They will receive an email link to join your organisation.'
        }
      >
        {inviteUrl ? (
          <div className="space-y-4">
            <CopyField value={inviteUrl} label="Invitation link" />
            <div className="flex justify-end pt-2 border-t border-[var(--border-default)]">
              <Button variant="primary" onClick={close}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              inviteMutation.mutate()
            }}
            className="space-y-4"
          >
            <div>
              <FieldLabel htmlFor="invite-name">Full name</FieldLabel>
              <Input
                id="invite-name"
                placeholder="Alex Rivera"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <FieldLabel htmlFor="invite-email">Email address</FieldLabel>
              <Input
                id="invite-email"
                type="email"
                required
                placeholder="alex@company.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div>
              <FieldLabel htmlFor="invite-role">Role</FieldLabel>
              <Select
                id="invite-role"
                value={role}
                onChange={(e) => setRole(e.target.value as InviteRole)}
              >
                <option value="member">Member</option>
                {isOwner && <option value="admin">Admin</option>}
              </Select>
            </div>
            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
              <Button variant="secondary" onClick={close}>
                Cancel
              </Button>
              <Button type="submit" variant="primary" loading={inviteMutation.isPending}>
                Send invite
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </Card>
  )
}
