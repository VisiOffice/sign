import { useEffect, useRef, useState, type FormEvent } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Building2,
  KeyRound,
  Plus,
  Trash2,
  Upload,
  User,
  Users,
} from 'lucide-react'
import { api } from '@/api/client'
import { ApiError, type MemberRole } from '@/api/types'
import { formatDateShort } from '@/lib/format'
import { useTheme } from '@/lib/theme'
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

type SettingsTab = 'profile' | 'organisation' | 'members'

const COLOR_PRESETS = ['#1e40af', '#0f766e', '#4338ca', '#b45309', '#be123c', '#334155']

function SettingsPage() {
  const queryClient = useQueryClient()
  const { notify } = useToast()
  const { setBrandColor } = useTheme()

  const [tab, setTab] = useState<SettingsTab>('profile')
  const [inviteOpen, setInviteOpen] = useState(false)

  const meQuery = useQuery({
    queryKey: ['auth', 'me'],
    queryFn: () => api.getMe(),
  })

  const membersQuery = useQuery({
    queryKey: ['settings', 'members'],
    queryFn: () => api.listMembers(),
    enabled: tab === 'members',
  })

  // Profile form state
  const [profileName, setProfileName] = useState('')
  // Organisation form state
  const [orgName, setOrgName] = useState('')
  const [orgColor, setOrgColor] = useState('#1e40af')
  const [orgLogo, setOrgLogo] = useState<string | null>(null)
  const logoInputRef = useRef<HTMLInputElement | null>(null)
  // Invite member form state
  const [inviteName, setInviteName] = useState('')
  const [inviteEmail, setInviteEmail] = useState('')
  const [inviteRole, setInviteRole] = useState<MemberRole>('member')

  useEffect(() => {
    if (!meQuery.data) return
    setProfileName(meQuery.data.user.name)
    setOrgName(meQuery.data.organisation.name)
    setOrgColor(meQuery.data.organisation.brand_color)
    setOrgLogo(meQuery.data.organisation.logo_data_url)
  }, [meQuery.data])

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
    mutationFn: async () => {
      const challenge = await api.beginPasskeyRegistration()
      return api.finishPasskeyRegistration({ credential_id: `cred_${challenge.challenge}` })
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['auth', 'me'] })
      notify('Passkey added to your account', 'success')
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

  const inviteMutation = useMutation({
    mutationFn: () =>
      api.inviteMember({
        name: inviteName,
        email: inviteEmail,
        role: inviteRole,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['settings', 'members'] })
      setInviteOpen(false)
      setInviteName('')
      setInviteEmail('')
      setInviteRole('member')
      notify('Invitation sent', 'success')
    },
    onError: (err) => {
      notify(err instanceof ApiError ? err.message : 'Could not invite member.', 'error')
    },
  })

  const updateMemberMutation = useMutation({
    mutationFn: ({ id, role }: { id: string; role: MemberRole }) =>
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

  const handleLogoUpload = (file: File | undefined) => {
    if (!file) return
    if (!file.type.startsWith('image/')) {
      notify('Select a PNG, JPG, or SVG image.', 'error')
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
          Manage your profile, organisation branding, and workspace members.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-6 items-start">
        <nav className="flex md:flex-col gap-1 overflow-x-auto">
          {tabBtn('profile', 'Profile', <User className="h-4 w-4" />)}
          {tabBtn('organisation', 'Organisation', <Building2 className="h-4 w-4" />)}
          {tabBtn('members', 'Members', <Users className="h-4 w-4" />)}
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
                  <Button
                    type="submit"
                    variant="primary"
                    loading={profileMutation.isPending}
                  >
                    Save profile
                  </Button>
                </form>
              </Card>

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
                <Button
                  variant="secondary"
                  loading={passkeyMutation.isPending}
                  onClick={() => passkeyMutation.mutate()}
                >
                  <KeyRound className="h-4 w-4" />
                  Add passkey
                </Button>
              </Card>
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
                        accept="image/*"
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
            </Card>
          )}

          {tab === 'members' && (
            <Card className="overflow-hidden">
              <div className="flex items-center justify-between gap-4 border-b border-[var(--border-default)] px-5 py-4">
                <div>
                  <h2 className="text-base font-semibold">Members</h2>
                  <p className="text-xs text-[var(--text-muted)]">
                    People who can upload documents and send envelopes.
                  </p>
                </div>
                <Button variant="primary" size="sm" onClick={() => setInviteOpen(true)}>
                  <Plus className="h-4 w-4" />
                  Invite member
                </Button>
              </div>

              {membersQuery.isLoading ? (
                <Spinner label="Loading members…" />
              ) : (
                <ul className="divide-y divide-[var(--border-default)]">
                  {(membersQuery.data?.members ?? []).map((member) => {
                    const isSelf = member.id === user.id
                    return (
                      <li
                        key={member.id}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-5 py-3.5"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2">
                            <span className="text-sm font-medium truncate">
                              {member.name}
                            </span>
                            {isSelf && <Badge tone="brand">You</Badge>}
                            {member.status === 'invited' && (
                              <Badge tone="warning">Invited</Badge>
                            )}
                          </div>
                          <p className="text-xs text-[var(--text-muted)] truncate">
                            {member.email} · Joined {formatDateShort(member.joined_at)}
                          </p>
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          <Select
                            aria-label={`Role for ${member.name}`}
                            value={member.role}
                            disabled={isSelf || updateMemberMutation.isPending}
                            onChange={(e) =>
                              updateMemberMutation.mutate({
                                id: member.id,
                                role: e.target.value as MemberRole,
                              })
                            }
                            className="w-28 h-8 text-xs"
                          >
                            <option value="admin">Admin</option>
                            <option value="member">Member</option>
                          </Select>
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={isSelf || removeMemberMutation.isPending}
                            onClick={() => removeMemberMutation.mutate(member.id)}
                            aria-label={`Remove ${member.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                          </Button>
                        </div>
                      </li>
                    )
                  })}
                </ul>
              )}
            </Card>
          )}
        </div>
      </div>

      <Dialog
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title="Invite member"
        description="They will receive an email link to set up their VisiSign account."
      >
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
              required
              placeholder="Alex Rivera"
              value={inviteName}
              onChange={(e) => setInviteName(e.target.value)}
            />
          </div>
          <div>
            <FieldLabel htmlFor="invite-email">Email address</FieldLabel>
            <Input
              id="invite-email"
              type="email"
              required
              placeholder="alex@company.com"
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
            />
          </div>
          <div>
            <FieldLabel htmlFor="invite-role">Role</FieldLabel>
            <Select
              id="invite-role"
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as MemberRole)}
            >
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </Select>
          </div>
          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[var(--border-default)]">
            <Button variant="secondary" onClick={() => setInviteOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" loading={inviteMutation.isPending}>
              Send invite
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}
