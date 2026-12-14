import type { CreateWebhook, UpdateWebhook, WebhookDetail, WebhookEndpoint, WebhookList } from './types'
import type { Template, TemplateList, TemplateUpdate, UseTemplateRequest } from './types'
import { mockStore } from './mock'
import { createPasskey, getPasskey } from '@/lib/webauthn'
import {
  ApiError,
  type AcceptConsentRequest,
  type ApiErrorPayload,
  type AuthOptionsResponse,
  type CompleteSigningRequest,
  type CreateApiKeyRequest,
  type CreateApiKeyResponse,
  type DeclineSigningRequest,
  type DocumentTab,
  type EmailCodeSendResponse,
  type EmailLinkRequest,
  type EmailLinkResponse,
  type CorrectEnvelopeRequest,
  type EnvelopeResponse,
  type ExchangeSignTokenRequest,
  type InviteMemberRequest,
  type InviteMemberResponse,
  type ListApiKeysResponse,
  type ListEnvelopesResponse,
  type ListInvitesResponse,
  type ListMembersResponse,
  type MemberResponse,
  type MeResponse,
  type PasskeyCreationOptionsResponse,
  type PasskeyRegisterFinishResponse,
  type PasskeyRequestOptionsResponse,
  type RemindEnvelopeRequest,
  type RemindEnvelopeResponse,
  type SendEnvelopeRequest,
  type SetupRequest,
  type SetupResponse,
  type SignerLinkResponse,
  type SigningSessionResponse,
  type TransferOwnershipRequest,
  type UpdateEnvelopeRequest,
  type UpdateMemberRequest,
  type UpdateOrganisationRequest,
  type UpdateOrganisationResponse,
  type UpdateProfileRequest,
  type UpdateProfileResponse,
  type VerifyAccessCodeRequest,
  type VerifyEmailCodeRequest,
  type VoidEnvelopeRequest,
} from './types'

export const isMockApi = import.meta.env.VITE_MOCK_API === '1'

/**
 * Features gated on server support. Features not yet served work against the mock API only;
 * the screens hide or disable them otherwise.
 */
export const apiFeatures = {
  /** POST /api/envelopes/:id/remind */
  remind: true,
  /** PATCH /api/settings/profile */
  profileEdit: true,
  /** GET/PATCH /api/settings/organisation */
  organisationEdit: true,
  /** GET/PATCH/DELETE /api/settings/members */
  members: true,
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  if (init.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(path, {
    ...init,
    credentials: 'include',
    headers,
  })

  if (!res.ok) {
    let code = 'request_failed'
    let message = `Request failed (${res.status})`
    try {
      const payload = (await res.json()) as Partial<ApiErrorPayload>
      if (payload.error?.code) code = payload.error.code
      if (payload.error?.message) message = payload.error.message
    } catch {
      // Non-JSON error body
    }
    throw new ApiError(res.status, code, message)
  }

  if (res.status === 204) {
    return undefined as T
  }
  return (await res.json()) as T
}

async function requestBytes(path: string, headers?: Record<string, string>): Promise<Uint8Array> {
  const res = await fetch(path, {
    credentials: 'include',
    headers: { Accept: 'application/pdf', ...headers },
  })
  if (!res.ok) {
    throw new ApiError(res.status, 'download_failed', `Failed to load PDF (${res.status})`)
  }
  return new Uint8Array(await res.arrayBuffer())
}

type SigningTarget = Pick<SigningSessionResponse['session'], 'envelope_id' | 'signer'>

function signingHeaders(target: SigningTarget) {
  return { 'X-Envelope-ID': target.envelope_id, 'X-Signer-ID': target.signer.id }
}

export const api = {
  // --- Auth & Setup ---
  getAuthOptions(): Promise<AuthOptionsResponse> {
    if (isMockApi) return mockStore.getAuthOptions()
    return requestJson('/api/auth/options')
  },

  getMe(): Promise<MeResponse> {
    if (isMockApi) return mockStore.getMe()
    return requestJson('/api/auth/me')
  },

  completeSetup(req: SetupRequest): Promise<SetupResponse> {
    if (isMockApi) return mockStore.completeSetup(req)
    return requestJson('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  /** Creates a passkey on this device for the signed-in user. */
  async registerPasskey(name?: string): Promise<PasskeyRegisterFinishResponse> {
    if (isMockApi) return mockStore.registerPasskey(name)
    const options = await requestJson<PasskeyCreationOptionsResponse>(
      '/api/auth/passkey/register/begin',
      { method: 'POST' },
    )
    const credential = await createPasskey(options.publicKey)
    return requestJson('/api/auth/passkey/register/finish', {
      method: 'POST',
      body: JSON.stringify({ credential, name }),
    })
  },

  async loginWithPasskey(): Promise<MeResponse> {
    if (isMockApi) return mockStore.loginWithPasskey()
    const options = await requestJson<PasskeyRequestOptionsResponse>(
      '/api/auth/passkey/login/begin',
      { method: 'POST' },
    )
    const credential = await getPasskey(options.publicKey)
    return requestJson('/api/auth/passkey/login/finish', {
      method: 'POST',
      body: JSON.stringify({ credential }),
    })
  },

  sendEmailSignInLink(req: EmailLinkRequest): Promise<EmailLinkResponse> {
    if (isMockApi) return mockStore.sendEmailSignInLink(req)
    return requestJson('/api/auth/email-link', {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  async startOidcLogin(providerId: string): Promise<MeResponse | null> {
    if (isMockApi) return mockStore.loginWithOidc(providerId)
    window.location.assign(`/api/auth/oidc/${encodeURIComponent(providerId)}/start`)
    return null
  },

  logout(): Promise<void> {
    if (isMockApi) return mockStore.logout()
    return requestJson('/api/auth/logout', { method: 'POST' })
  },

  // --- Envelopes ---
  listEnvelopes(tab: DocumentTab, q: string): Promise<ListEnvelopesResponse> {
    if (isMockApi) return mockStore.listEnvelopes(tab, q)
    const params = new URLSearchParams({ tab })
    if (q.trim()) params.set('q', q.trim())
    return requestJson(`/api/envelopes?${params.toString()}`)
  },

  createEnvelope(file: File, title?: string): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.createEnvelope(file, title)
    const form = new FormData()
    form.set('file', file)
    if (title?.trim()) form.set('title', title.trim())
    return requestJson('/api/envelopes', {
      method: 'POST',
      body: form,
    })
  },

  getEnvelope(id: string): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.getEnvelope(id)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}`)
  },

  updateEnvelope(id: string, req: UpdateEnvelopeRequest): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.updateEnvelope(id, req)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(req),
    })
  },

  correctEnvelope(id: string, req: CorrectEnvelopeRequest): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.correctEnvelope(id, req)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}/correct`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  sendEnvelope(id: string, req: SendEnvelopeRequest): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.sendEnvelope(id, req)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}/send`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  remindEnvelope(id: string, req: RemindEnvelopeRequest = {}): Promise<RemindEnvelopeResponse> {
    if (isMockApi) return mockStore.remindEnvelope(id, req)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}/remind`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  createSignerLink(id: string, signerId: string): Promise<SignerLinkResponse> {
    if (isMockApi) return mockStore.createSignerLink(id, signerId)
    return requestJson(
      `/api/envelopes/${encodeURIComponent(id)}/signers/${encodeURIComponent(signerId)}/link`,
      { method: 'POST' },
    )
  },

  voidEnvelope(id: string, req: VoidEnvelopeRequest): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.voidEnvelope(id, req)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}/void`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  deleteEnvelope(id: string): Promise<void> {
    if (isMockApi) return mockStore.deleteEnvelope(id)
    return requestJson(`/api/envelopes/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  getEnvelopePdf(
    id: string,
    variant: 'original' | 'signed' | 'certificate' = 'original',
  ): Promise<Uint8Array> {
    if (isMockApi) return mockStore.getEnvelopePdf(id, variant)
    const encodedId = encodeURIComponent(id)
    if (variant === 'signed') {
      return requestBytes(`/api/envelopes/${encodedId}/signed.pdf`)
    }
    if (variant === 'certificate') {
      return requestBytes(`/api/envelopes/${encodedId}/certificate.pdf`)
    }
    return requestBytes(`/api/envelopes/${encodedId}/document`)
  },

  // --- Templates (session API) ---
  listTemplates(includeArchived: boolean, cursor?: string): Promise<TemplateList> {
    if (isMockApi) return mockStore.listTemplates(includeArchived, cursor)
    const params = new URLSearchParams({ include_archived: String(includeArchived) })
    if (cursor) params.set('cursor', cursor)
    return requestJson(`/api/templates?${params}`)
  },

  createTemplate(file: File, name: string): Promise<{ template: Template }> {
    if (isMockApi) return mockStore.createTemplate(file, name)
    const body = new FormData()
    body.set('file', file)
    body.set('name', name)
    return requestJson('/api/templates', { method: 'POST', body })
  },

  getTemplate(id: string): Promise<{ template: Template }> {
    if (isMockApi) return mockStore.getTemplate(id)
    return requestJson(`/api/templates/${encodeURIComponent(id)}`)
  },

  getTemplatePdf(id: string): Promise<Uint8Array> {
    if (isMockApi) return mockStore.getTemplatePdf(id)
    return requestBytes(`/api/templates/${encodeURIComponent(id)}/document`)
  },

  updateTemplate(id: string, payload: TemplateUpdate): Promise<{ template: Template }> {
    if (isMockApi) return mockStore.updateTemplate(id, payload)
    return requestJson(`/api/templates/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) })
  },

  archiveTemplate(id: string): Promise<{ template: Template }> {
    if (isMockApi) return mockStore.archiveTemplate(id)
    return requestJson(`/api/templates/${encodeURIComponent(id)}/archive`, { method: 'POST' })
  },

  async deleteTemplate(id: string): Promise<void> {
    if (isMockApi) { await mockStore.archiveTemplate(id); return }
    return requestJson(`/api/templates/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  useTemplate(id: string, payload: UseTemplateRequest): Promise<EnvelopeResponse> {
    if (isMockApi) return mockStore.useTemplate(id, payload)
    return requestJson(`/api/templates/${encodeURIComponent(id)}/envelopes`, { method: 'POST', body: JSON.stringify(payload) })
  },

  // --- Signing Flow ---
  // The server swaps /sign/<token> for a signer session cookie and redirects to /sign, so the
  // real client never sees a token. Only the mock exchanges one.
  exchangeSignToken(req: ExchangeSignTokenRequest): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.exchangeSignToken(req)
    return Promise.reject(
      new ApiError(404, 'not_found', 'This signing link is invalid or has expired.'),
    )
  },

  getSigningSession(): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.getSigningSession()
    return requestJson('/api/sign/session')
  },

  getSigningDocumentPdf(target: SigningTarget): Promise<Uint8Array> {
    if (isMockApi) return mockStore.getSigningDocumentPdf()
    return requestBytes('/api/sign/document', signingHeaders(target))
  },

  verifyAccessCode(target: SigningTarget, req: VerifyAccessCodeRequest): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.verifyAccessCode(req)
    return requestJson('/api/sign/verify-access-code', {
      method: 'POST',
      headers: signingHeaders(target),
      body: JSON.stringify(req),
    })
  },

  requestEmailCode(target: SigningTarget): Promise<EmailCodeSendResponse> {
    if (isMockApi) return mockStore.requestEmailCode()
    return requestJson('/api/sign/email-code', { method: 'POST', headers: signingHeaders(target) })
  },

  verifyEmailCode(target: SigningTarget, req: VerifyEmailCodeRequest): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.verifyEmailCode(req)
    return requestJson('/api/sign/email-code', {
      method: 'POST',
      headers: signingHeaders(target),
      body: JSON.stringify(req),
    })
  },

  acceptConsent(target: SigningTarget, req: AcceptConsentRequest): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.acceptConsent(req)
    return requestJson('/api/sign/consent', {
      method: 'POST',
      headers: signingHeaders(target),
      body: JSON.stringify(req),
    })
  },

  completeSigning(target: SigningTarget, req: CompleteSigningRequest): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.completeSigning(req)
    return requestJson('/api/sign/complete', {
      method: 'POST',
      headers: signingHeaders(target),
      body: JSON.stringify(req),
    })
  },

  declineSigning(target: SigningTarget, req: DeclineSigningRequest): Promise<SigningSessionResponse> {
    if (isMockApi) return mockStore.declineSigning(req)
    return requestJson('/api/sign/decline', {
      method: 'POST',
      headers: signingHeaders(target),
      body: JSON.stringify(req),
    })
  },

  async downloadSigningPdf(
    variant: 'signed' | 'certificate',
    url?: string,
  ): Promise<Uint8Array> {
    if (isMockApi) {
      const envId = mockStore.getActiveSigningEnvelopeId()
      if (!envId) throw new ApiError(404, 'not_found', 'Document not found.')
      return mockStore.getEnvelopePdf(envId, variant)
    }
    if (!url) {
      throw new ApiError(404, 'not_found', 'Download is not available for this session.')
    }
    return requestBytes(url)
  },

  // --- Settings ---
  updateProfile(req: UpdateProfileRequest): Promise<UpdateProfileResponse> {
    if (isMockApi) return mockStore.updateProfile(req)
    return requestJson('/api/settings/profile', {
      method: 'PATCH',
      body: JSON.stringify(req),
    })
  },

  getOrganisation(): Promise<UpdateOrganisationResponse> {
    if (isMockApi) return mockStore.getOrganisation()
    return requestJson('/api/settings/organisation')
  },

  updateOrganisation(req: UpdateOrganisationRequest): Promise<UpdateOrganisationResponse> {
    if (isMockApi) return mockStore.updateOrganisation(req)
    return requestJson('/api/settings/organisation', {
      method: 'PATCH',
      body: JSON.stringify(req),
    })
  },

  transferOwnership(req: TransferOwnershipRequest): Promise<MemberResponse> {
    if (isMockApi) return mockStore.transferOwnership(req)
    return requestJson('/api/settings/organisation/transfer', {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  listMembers(): Promise<ListMembersResponse> {
    if (isMockApi) return mockStore.listMembers()
    return requestJson('/api/settings/members')
  },

  inviteMember(req: InviteMemberRequest): Promise<InviteMemberResponse> {
    if (isMockApi) return mockStore.inviteMember(req)
    return requestJson('/api/settings/members/invite', {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  listInvites(): Promise<ListInvitesResponse> {
    if (isMockApi) return mockStore.listInvites()
    return requestJson('/api/settings/invites')
  },

  revokeInvite(id: string): Promise<void> {
    if (isMockApi) return mockStore.revokeInvite(id)
    return requestJson(`/api/settings/invites/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  // --- Webhook settings ---
  listWebhooks(): Promise<WebhookList> {
    if (isMockApi) return mockStore.listWebhooks()
    return requestJson('/api/webhooks')
  },

  createWebhook(req: CreateWebhook): Promise<{ webhook_endpoint: WebhookEndpoint; signing_secret: string }> {
    if (isMockApi) return mockStore.createWebhook(req)
    return requestJson('/api/webhooks', { method: 'POST', body: JSON.stringify(req) })
  },

  getWebhook(id: number): Promise<WebhookDetail> {
    if (isMockApi) return mockStore.getWebhook(id)
    return requestJson(`/api/webhooks/${id}`)
  },

  updateWebhook(id: number, req: UpdateWebhook): Promise<{ webhook_endpoint: WebhookEndpoint }> {
    if (isMockApi) return mockStore.updateWebhook(id, req)
    return requestJson(`/api/webhooks/${id}`, { method: 'PATCH', body: JSON.stringify(req) })
  },

  testWebhook(id: number): Promise<{ delivery_id: number }> {
    if (isMockApi) return mockStore.testWebhook(id)
    return requestJson(`/api/webhooks/${id}/test`, { method: 'POST' })
  },

  deleteWebhook(id: number): Promise<void> {
    if (isMockApi) return mockStore.deleteWebhook(id)
    return requestJson(`/api/webhooks/${id}`, { method: 'DELETE' })
  },

  // --- API keys ---
  listApiKeys(): Promise<ListApiKeysResponse> {
    if (isMockApi) return mockStore.listApiKeys()
    return requestJson('/api/api-keys')
  },

  createApiKey(req: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
    if (isMockApi) return mockStore.createApiKey(req)
    return requestJson('/api/api-keys', {
      method: 'POST',
      body: JSON.stringify(req),
    })
  },

  revokeApiKey(id: string): Promise<void> {
    if (isMockApi) return mockStore.revokeApiKey(id)
    return requestJson(`/api/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },

  updateMember(id: string, req: UpdateMemberRequest): Promise<MemberResponse> {
    if (isMockApi) return mockStore.updateMember(id, req)
    return requestJson(`/api/settings/members/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(req),
    })
  },

  removeMember(id: string): Promise<void> {
    if (isMockApi) return mockStore.removeMember(id)
    return requestJson(`/api/settings/members/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    })
  },
}
