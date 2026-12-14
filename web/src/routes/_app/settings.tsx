import { useEffect, useRef, useState, type FormEvent } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRightLeft, Building2, KeyRound, Code2, Webhook, Trash2, Upload, User, Users } from 'lucide-react'
import { api, apiFeatures } from '@/api/client'
import { ApiError, type InviteRole } from '@/api/types'
import { formatDateShort } from '@/lib/format'
import { useTheme } from '@/lib/theme'
import { passkeysSupported } from '@/lib/webauthn'
import { ApiKeysPanel } from '@/components/settings/ApiKeysPanel'
import { WebhooksPanel } from '@/components/settings/WebhooksPanel'
import { InvitesPanel } from '@/components/settings/InvitesPanel'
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

export const Route = createFileRoute('/_app/settings')({
  component: SettingsPage,
})

type SettingsTab = 'profile' | 'organisation' | 'members' | 'api-keys' | 'webhooks'

const COLOR_PRESETS = ['#1e40af', '#0f766e', '#4338ca', '#b45309', '#be123c', '#334155']

function SettingsPage() {
  const queryClient = useQueryClient()
  const { notify } = useToast()
  const { setBrandColor } = useTheme()

  const [tab, setTab] = useState<SettingsTab>('profile')

  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => api.getMe(),
  })

  const optionsQuery = useQuery({
    queryKey: ['auth', 'options'],
    queryFn: () => api.getAuthOptions(),
  })
  const canAddPasskey = Boolean(optionsQuery.data?.passkey_enabled) && passkeysSupported()

  const orgQuery = useQuery({
    queryKey: ['settings', 'organisation'],
    queryFn: () => api.getOrganisation(),
    enabled: Boolean(meQuery.data?.organisation) && apiFeatures.organisationEdit,
  })

  const membersQuery = useQuery({
    queryKey: ['settings', 'members'],
    queryFn: () => api.listMembers(),
    enabled:
      (tab === 'members' ||
        (tab === 'organisation' && meQuery.data?.user.role === 'owner')) &&
      apiFeatures.members,
  })

  // Profile form state
  const [profileName, setProfileName] = useState('')
  // Organisation form state
  const [orgName, setOrgName] = useState('')
  const [orgColor, setOrgColor] = useState('#1e40af')
  const [orgLogo, setOrgLogo] = useState<string | null>(null)
  const logoInputRef = useRef<HTMLInputElement | null>(null)
  // Ownership transfer state
  const [transferTargetId, setTransferTargetId] = useState('')
  const [transferConfirmOpen, setTransferConfirmOpen] = useState(false)
  const [transferConfirmed, setTransferConfirmed] = useState(false)

  useEffect(() => {
    if (!meQuery.data) return
    setProfileName(meQuery.data.user.name)
    const org = orgQuery.data?.organisation ?? meQuery.data.organisation
    if (org) {
      setOrgName(org.name)
      setOrgColor(org.brand_color || '#1e40af')
      setOrgLogo(org.logo_data_url)
      if (org.brand_color) {
        setBrandColor(org.brand_color)
      }
    }
  }, [meQuery.data, orgQuery.data, setBrandColor])

  const profileMutation = useMutation({
    mutationFn: () => api.updateProfile({ name: profileName }),
    onSuccess: (res) => {
      queryClient.setQueryData(['auth', 'me'], (old: typeof meQuery.data) =>
        old ? { ...old, user: res.user } : old,
      )
      notify('Profile updated', 'success')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Failed to update profile.', 'error')
    },
  })

  const passkeyMutation = useMutation({
    mutationFn: () => api.registerPasskey(),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['auth', 'me'] })
      notify('Passkey added to your account', 'success')
    },
    onError: (err) => {
      notify(err instanceof Error ? err.message : 'Could not add the passkey.', 'error')
    },
  })

  const orgMutation = useMutation({
    mutationFn: () =>
      api.updateOrganisation({
        name: orgName,
        brand_color: orgColor,
        logo_data_url: orgLogo,
      }),
    onSuccess: (res) => {
      queryClient.setQueryData(['settings', 'organisation'], res)
      queryClient.setQueryData(['auth', 'me'], (old: typeof meQuery.data) =>
        old ? { ...old, organisation: res.organisation } : old,
      )
      setBrandColor(res.organisation.brand_color)
      notify('Organisation settings saved', 'success')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Could not save organisation.', 'error')
    },
  })

  const updateMemberMutation = useMutation({
    mutationFn: ({ id, role }: { id: string; role: InviteRole }) =>
      api.updateMember(id, { role }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['settings', 'members'] })
      notify('Member role updated', 'success')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Could not update role.', 'error')
    },
  })

  const removeMemberMutation = useMutation({
    mutationFn: (id: string) => api.removeMember(id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['settings', 'members'] })
      notify('Member removed', 'info')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Could not remove member.', 'error')
    },
  })

  const transferOwnershipMutation = useMutation({
    mutationFn: (memberId: string) => api.transferOwnership({ member_id: memberId }),
    onSuccess: (res) => {
      queryClient.setQueryData(['auth', 'me'], (old: typeof meQuery.data) =>
        old ? { ...old, user: { ...old.user, role: 'admin' as const } } : old,
      )
      void queryClient.invalidateQueries({ queryKey: ['auth', 'me'] })
      void queryClient.invalidateQueries({ queryKey: ['settings', 'members'] })
      setTransferConfirmOpen(false)
      setTransferConfirmed(false)
      setTransferTargetId('')
      notify(
        `Ownership transferred to ${res.member.name || res.member.email}`,
        'success',
      )
    },
    onError: (err) => {
      notify(
        err instanceof ApiError ? err.message : 'Could not transfer ownership.',
        'error',
      )
    },
  })

  const handleLogoUpload = (file: File | undefined) => {
    if (!file) return
    if (file.type !== 'image/png' && file.type !== 'image/jpeg') {
      notify('Select a PNG or JPEG image.', 'error')
      return
    }
    if (file.size > 200 * 1024) {
      notify('Logo must be at most 200 KB.', 'error')
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      if (typeof reader.result === 'string') setOrgLogo(reader.result)
    }
    reader.readAsDataURL(file)
  }

  if (meQuery.isLoading || !meQuery.data) {
    return <Spinner label="Loading settings…" />
  }

  const { user } = meQuery.data
  const isOwner = user.role === 'owner'
  const canManage = isOwner || user.role === 'admin'
  const eligibleTransferMembers = (membersQuery.data?.members ?? []).filter(
    (m) => m.status === 'active' && m.id !== user.id && m.role !== 'owner',
  )
  const selectedTransferMember =
    eligibleTransferMembers.find((m) => m.id === transferTargetId) ?? null

  const handleOrgSubmit = (e: FormEvent) => {
    e.preventDefault()
    orgMutation.mutate()
  }

  const tabBtn = (id: SettingsTab, label: string, icon: React.ReactNode) => {
    const active = tab === id
    return (
      <button
        type="button"
        onClick={() => setTab(id)}
        className={`inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors cursor-pointer ${
          active
            ? 'bg-[var(--brand-soft)] text-[var(--brand)]'
            : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
        }`}
      >
        {icon}
        {label}
      </button>
    )
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Settings</h1>
        <p className="mt-0.5 text-sm text-[var(--text-secondary)]">
          Manage your profile, organisation, members, API keys and webhooks.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-6 items-start">
        <nav className="flex md:flex-col gap-1 overflow-x-auto">
          {tabBtn('profile', 'Profile', <User className="h-4 w-4" />)}
          {tabBtn('organisation', 'Organisation', <Building2 className="h-4 w-4" />)}
          {(canManage || apiFeatures.members) &&
            tabBtn('members', 'Members', <Users className="h-4 w-4" />)}
          {canManage && tabBtn('api-keys', 'API keys', <Code2 className="h-4 w-4" />)}
          {canManage && tabBtn('webhooks', 'Webhooks', <Webhook className="h-4 w-4" />)}
        </nav>

        <div className="md:col-span-3 space-y-6">
          {tab === 'profile' && (
            <>
              <Card className="p-6 space-y-5">
                <div>
                  <h2 className="text-base font-semibold">Profile</h2>
                  <p className="text-xs text-[var(--text-muted)]">
                    Your name appears on signing requests and completion certificates.
                  </p>
                </div>

                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    profileMutation.mutate()
                  }}
                  className="space-y-4 max-w-md"
                >
                  <div>
                    <FieldLabel htmlFor="profile-name">Full name</FieldLabel>
                    <Input
                      id="profile-name"
                      value={profileName}
                      onChange={(e) => setProfileName(e.target.value)}
                      disabled={!apiFeatures.profileEdit}
                      required
                    />
                  </div>
                  <div>
                    <FieldLabel htmlFor="profile-email">Email address</FieldLabel>
                    <Input id="profile-email" value={user.email} disabled />
                  </div>
                  <div className="rounded-lg bg-[var(--bg-subtle)] px-3 py-2.5 text-xs text-[var(--text-muted)] space-y-0.5">
                    <p className="font-medium text-[var(--text-secondary)]">
                      Account identity
                    </p>
                    <p className="font-mono break-all">
                      {user.issuer} · {user.subject}
                    </p>
                  </div>
                  {apiFeatures.profileEdit ? (
                    <Button
                      type="submit"
                      variant="primary"
                      loading={profileMutation.isPending}
                    >
                      Save profile
                    </Button>
                  ) : (
                    <p className="text-xs text-[var(--text-muted)]">
                      Changing your name is not available yet.
                    </p>
                  )}
                </form>
              </Card>

              {user.issuer === 'visisign' && (
                <Card className="p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <h2 className="text-sm font-semibold">Passkeys</h2>
                      <Badge tone={user.has_passkey ? 'success' : 'neutral'}>
                        {user.has_passkey ? 'Configured' : 'Not set up'}
                      </Badge>
                    </div>
                    <p className="text-xs text-[var(--text-secondary)]">
                      Sign in securely without passwords using your device biometrics or a security key.
                    </p>
                  </div>
                  {canAddPasskey ? (
                    <Button
                      variant="secondary"
                      loading={passkeyMutation.isPending}
                      onClick={() => passkeyMutation.mutate()}
                    >
                      <KeyRound className="h-4 w-4" />
                      Add passkey
                    </Button>
                  ) : (
                    <p className="text-xs text-[var(--text-muted)] sm:max-w-[12rem] sm:text-right">
                      {optionsQuery.data && !optionsQuery.data.passkey_enabled
                        ? 'Passkeys are not enabled on this server.'
                        : 'This browser does not support passkeys.'}
                    </p>
                  )}
                </Card>
              )}
            </>
          )}

          {tab === 'organisation' && (
            <Card className="p-6 space-y-5">
              <div>
                <h2 className="text-base font-semibold">Organisation</h2>
                <p className="text-xs text-[var(--text-muted)]">
                  Shown on signing pages and outgoing signature invitations.
                </p>
              </div>

              {!apiFeatures.organisationEdit || !canManage ? (
                <div className="space-y-3 max-w-lg">
                  <div>
                    <FieldLabel htmlFor="org-name-ro">Organisation name</FieldLabel>
                    <Input id="org-name-ro" value={orgName} disabled />
                  </div>
                  <p className="text-xs text-[var(--text-muted)]">
                    {!apiFeatures.organisationEdit
                      ? 'Renaming the organisation and branding are not available yet.'
                      : 'Only owners and admins can edit organisation settings.'}
                  </p>
                </div>
              ) : (
              <form onSubmit={handleOrgSubmit} className="space-y-5 max-w-lg">
                <div>
                  <FieldLabel htmlFor="org-name">Organisation name</FieldLabel>
                  <Input
                    id="org-name"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    required
                  />
                </div>

                <div>
                  <FieldLabel htmlFor="org-color">Branding colour</FieldLabel>
                  <div className="flex flex-wrap items-center gap-2.5">
                    <input
                      id="org-color"
                      type="color"
                      value={orgColor}
                      onChange={(e) => {
                        setOrgColor(e.target.value)
                        setBrandColor(e.target.value)
                      }}
                      className="h-9 w-11 cursor-pointer rounded-lg border border-[var(--border-default)] bg-[var(--bg-surface)] p-1"
                    />
                    <Input
                      value={orgColor}
                      onChange={(e) => {
                        setOrgColor(e.target.value)
                        if (/^#[0-9a-fA-F]{6}$/.test(e.target.value)) {
                          setBrandColor(e.target.value)
                        }
                      }}
                      className="w-32 font-mono"
                      aria-label="Branding colour hex code"
                    />
                    <div className="flex items-center gap-1.5">
                      {COLOR_PRESETS.map((hex) => (
                        <button
                          key={hex}
                          type="button"
                          aria-label={`Select colour ${hex}`}
                          onClick={() => {
                            setOrgColor(hex)
                            setBrandColor(hex)
                          }}
                          style={{ backgroundColor: hex }}
                          className={`h-6 w-6 rounded-full cursor-pointer border-2 ${
                            orgColor.toLowerCase() === hex
                              ? 'border-[var(--text-primary)] scale-110'
                              : 'border-transparent'
                          }`}
                        />
                      ))}
                    </div>
                  </div>
                </div>

                <div>
                  <FieldLabel>Logo</FieldLabel>
                  <div className="flex items-center gap-4">
                    <div className="flex h-16 w-16 items-center justify-center rounded-xl border border-[var(--border-default)] bg-[var(--bg-subtle)] overflow-hidden">
                      {orgLogo ? (
                        <img
                          src={orgLogo}
                          alt="Organisation logo"
                          className="h-full w-full object-contain bg-white"
                        />
                      ) : (
                        <Building2 className="h-6 w-6 text-[var(--text-muted)]" />
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        ref={logoInputRef}
                        type="file"
                        accept="image/png,image/jpeg"
                        className="hidden"
                        onChange={(e) => handleLogoUpload(e.target.files?.[0])}
                      />
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => logoInputRef.current?.click()}
                      >
                        <Upload className="h-3.5 w-3.5" />
                        Upload logo
                      </Button>
                      {orgLogo && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setOrgLogo(null)}
                        >
                          Remove
                        </Button>
                      )}
                    </div>
                  </div>
                </div>

                <Button type="submit" variant="primary" loading={orgMutation.isPending}>
                  Save organisation
                </Button>
              </form>
              )}
            </Card>
          )}

          {tab === 'organisation' && isOwner && apiFeatures.organisationEdit && (
            <Card className="p-6 space-y-4">
              <div>
                <h2 className="text-base font-semibold">Transfer ownership</h2>
                <p className="text-xs text-[var(--text-muted)]">
                  Hand over organisation ownership to another active member. Your role will change
                  from Owner to Admin.
                </p>
              </div>

              {membersQuery.isLoading ? (
                <Spinner label="Loading members…" />
              ) : eligibleTransferMembers.length === 0 ? (
                <p className="text-xs text-[var(--text-muted)]">
                  There are no other active members to transfer ownership to. Invite a member and
                  wait for them to join first.
                </p>
              ) : (
                <div className="space-y-4 max-w-lg">
                  <div>
                    <FieldLabel htmlFor="transfer-owner-member">New owner</FieldLabel>
                    <Select
                      id="transfer-owner-member"
                      value={transferTargetId}
                      onChange={(e) => setTransferTargetId(e.target.value)}
                    >
                      <option value="">Select an active member…</option>
                      {eligibleTransferMembers.map((member) => (
                        <option key={member.id} value={member.id}>
                          {member.name ? `${member.name} (${member.email})` : member.email}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <Button
                    variant="danger"
                    disabled={!selectedTransferMember}
                    onClick={() => {
                      setTransferConfirmed(false)
                      setTransferConfirmOpen(true)
                    }}
                  >
                    <ArrowRightLeft className="h-4 w-4" />
                    Transfer ownership
                  </Button>
                </div>
              )}
            </Card>
          )}

          {tab === 'members' && (
            <>
              {apiFeatures.members && (
                <Card className="overflow-hidden">
                  <div className="border-b border-[var(--border-default)] px-5 py-4">
                    <h2 className="text-base font-semibold">Members</h2>
                    <p className="text-xs text-[var(--text-muted)]">
                      People who can upload documents and send envelopes.
                    </p>
                  </div>

                  {membersQuery.isLoading ? (
                    <Spinner label="Loading members…" />
                  ) : (
                    <ul className="divide-y divide-[var(--border-default)]">
                      {(membersQuery.data?.members ?? []).map((member) => {
                        const isSelf = member.id === user.id
                        const isInvited = member.status === 'invited'
                        const canChangeRole =
                          !isSelf &&
                          !isInvited &&
                          canManage &&
                          (user.role === 'owner' || member.role === 'admin')
                        return (
                          <li
                            key={member.id}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5"
                          >
                            <div className="min-w-0">
                              <div className="flex items-center gap-2">
                                <span className="text-sm font-medium truncate">
                                  {member.name || member.email}
                                </span>
                                {isSelf && <Badge tone="brand">You</Badge>}
                                {isInvited && <Badge tone="warning">Invited</Badge>}
                              </div>
                              <p className="text-xs text-[var(--text-muted)] truncate">
                                {member.email} · {isInvited ? 'Invited' : 'Joined'}{' '}
                                {formatDateShort(member.joined_at)}
                              </p>
                            </div>

                            <div className="flex items-center gap-2 shrink-0">
                              {member.role === 'owner' ? (
                                <Badge>Owner</Badge>
                              ) : isInvited ? (
                                <Badge>{member.role === 'admin' ? 'Admin' : 'Member'}</Badge>
                              ) : (
                                <Select
                                  aria-label={`Role for ${member.name || member.email}`}
                                  value={member.role}
                                  disabled={!canChangeRole || updateMemberMutation.isPending}
                                  onChange={(e) =>
                                    updateMemberMutation.mutate({
                                      id: member.id,
                                      role: e.target.value as InviteRole,
                                    })
                                  }
                                  className="w-28 h-8 text-xs"
                                >
                                  <option value="admin">Admin</option>
                                  <option value="member">Member</option>
                                </Select>
                              )}
                              {!isInvited && (
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  disabled={
                                    isSelf ||
                                    !canManage ||
                                    member.role === 'owner' ||
                                    removeMemberMutation.isPending
                                  }
                                  onClick={() => removeMemberMutation.mutate(member.id)}
                                  aria-label={`Remove ${member.name || member.email}`}
                                >
                                  <Trash2 className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                                </Button>
                              )}
                            </div>
                          </li>
                        )
                      })}
                    </ul>
                  )}
                </Card>
              )}
              {canManage && <InvitesPanel isOwner={isOwner} />}
            </>
          )}

          {tab === 'api-keys' && canManage && <ApiKeysPanel />}
          {tab === 'webhooks' && canManage && meQuery.data.organisation && (
            <WebhooksPanel key={meQuery.data.organisation.id} orgId={meQuery.data.organisation.id} />
          )}
        </div>
      </div>

      <Dialog
        open={transferConfirmOpen && Boolean(selectedTransferMember)}
        onClose={() => {
          setTransferConfirmOpen(false)
          setTransferConfirmed(false)
        }}
        title="Transfer organisation ownership?"
        description="This immediately makes the selected member the organisation owner."
      >
        {selectedTransferMember && (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (!transferConfirmed) return
              transferOwnershipMutation.mutate(selectedTransferMember.id)
            }}
            className="space-y-4"
          >
            <p className="text-sm text-[var(--text-secondary)]">
              You are about to transfer ownership of{' '}
              <strong className="text-[var(--text-primary)]">{orgName || 'this organisation'}</strong>{' '}
              to{' '}
              <strong className="text-[var(--text-primary)]">
                {selectedTransferMember.name || selectedTransferMember.email}
              </strong>{' '}
              ({selectedTransferMember.email}). Your role will immediately change from{' '}
              <strong className="text-[var(--text-primary)]">Owner</strong> to{' '}
              <strong className="text-[var(--text-primary)]">Admin</strong>, and only the new owner
              will be able to transfer ownership back.
            </p>

            <label className="flex items-start gap-2.5 text-sm cursor-pointer select-none">
              <input
                type="checkbox"
                checked={transferConfirmed}
                onChange={(e) => setTransferConfirmed(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded accent-[var(--brand)]"
              />
              <span>I understand I will become an Admin and give up Owner permissions.</span>
            </label>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
              <Button
                variant="secondary"
                onClick={() => {
                  setTransferConfirmOpen(false)
                  setTransferConfirmed(false)
                }}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="danger"
                disabled={!transferConfirmed}
                loading={transferOwnershipMutation.isPending}
              >
                <ArrowRightLeft className="h-4 w-4" />
                Transfer ownership
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </div>
  )
}
