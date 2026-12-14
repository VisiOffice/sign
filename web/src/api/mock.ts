import type { CreateWebhook, UpdateWebhook, WebhookDelivery, WebhookEndpoint } from './types'
import type { Template, TemplateList, TemplateUpdate, UseTemplateRequest } from './types'
import { generateCertificatePdf, generateSamplePdf } from './samplePdf'
import {
  ApiError,
  type AcceptConsentRequest,
  type ApiKey,
  type AuditEvent,
  type AuthOptionsResponse,
  type CompleteSigningRequest,
  type CreateApiKeyRequest,
  type CreateApiKeyResponse,
  type DeclineSigningRequest,
  type DocumentTab,
  type EmailCodeSendResponse,
  type EmailLinkRequest,
  type EmailLinkResponse,
  type EnvelopeDetail,
  type EnvelopeField,
  type CorrectEnvelopeRequest,
  type EnvelopeResponse,
  type EnvelopeSummary,
  type ExchangeSignTokenRequest,
  type Invite,
  type InviteMemberRequest,
  type InviteMemberResponse,
  type ListApiKeysResponse,
  type ListEnvelopesResponse,
  type ListInvitesResponse,
  type ListMembersResponse,
  type Member,
  type MemberResponse,
  type MeResponse,
  type Organisation,
  type PasskeyRegisterFinishResponse,
  type RemindEnvelopeRequest,
  type RemindEnvelopeResponse,
  type SendEnvelopeRequest,
  type SetupRequest,
  type SetupResponse,
  type Signer,
  type SignerLinkResponse,
  type SigningSession,
  type SigningSessionResponse,
  type TransferOwnershipRequest,
  type UpdateEnvelopeRequest,
  type UpdateMemberRequest,
  type UpdateOrganisationRequest,
  type UpdateOrganisationResponse,
  type UpdateProfileRequest,
  type UpdateProfileResponse,
  type User,
  type VerifyAccessCodeRequest,
  type VerifyEmailCodeRequest,
  type VoidEnvelopeRequest,
} from './types'

const CONSENT_TEXT =
  'By selecting "Agree and continue", you consent to conduct business electronically and agree that your electronic signature on this document is legally binding and carries the same effect as a handwritten signature. You may decline to sign at any time before completion.'

function delay(ms = 120): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function makeHash(seed: string): string {
  // Deterministic mock SHA-256-shaped hex string for display in mock mode
  let h1 = 0x811c9dc5
  let h2 = 0x12345678
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0
    h2 = Math.imul(h2 ^ (ch + i), 0x27d4eb2d) >>> 0
  }
  const parts: string[] = []
  for (let round = 0; round < 8; round++) {
    h1 = Math.imul(h1 ^ (round + 17), 0x85ebca6b) >>> 0
    h2 = Math.imul(h2 ^ (h1 >>> 13), 0xc2b2ae35) >>> 0
    parts.push((h1 ^ h2).toString(16).padStart(8, '0'))
  }
  return parts.join('')
}

function randomId(prefix: string): string {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`
}

interface MockSigningState {
  token: string
  envelopeId: string
  signerId: string
  accessCode: string | null
  accessCodeVerified: boolean
  accessFailures: number
  requiresEmailCode: boolean
  emailCodeVerified: boolean
  emailCode: string | null
  emailCodeExpiresAt: number | null
  emailCodeSentAt: number | null
  emailFailures: number
  consentedAt: string | null
}

class MockStore {
  setupRequired = false
  authenticated = true

  user: User = {
    id: 'usr_claire',
    issuer: 'https://sign.example.local',
    subject: 'sub_01j9adminclaire',
    name: 'Claire Bennett',
    email: 'claire@northstar.studio',
    role: 'owner',
    has_passkey: true,
    created_at: '2026-09-14T10:15:00Z',
  }

  organisation: Organisation = {
    id: 'org_northstar',
    name: 'Northstar Studio',
    brand_color: '#1e40af',
    logo_data_url: null,
  }

  members: Member[] = [
    {
      id: 'usr_claire',
      name: 'Claire Bennett',
      email: 'claire@northstar.studio',
      role: 'owner',
      status: 'active',
      joined_at: '2026-09-14T10:15:00Z',
    },
    {
      id: 'usr_marcus',
      name: 'Marcus Reid',
      email: 'marcus@northstar.studio',
      role: 'member',
      status: 'active',
      joined_at: '2026-10-02T14:30:00Z',
    },
    {
      id: 'usr_priya',
      name: 'Priya Nair',
      email: 'priya@northstar.studio',
      role: 'member',
      status: 'invited',
      joined_at: '2026-12-08T09:05:00Z',
    },
  ]

  envelopes: Map<string, EnvelopeDetail> = new Map()
  pdfs: Map<string, Uint8Array> = new Map()
  signingStates: Map<string, MockSigningState> = new Map()
  activeSignerToken: string | null = 'demo-sign-token-elena'

  constructor() {
    this.seed()
  }

  private seed() {
    // 1. Waiting for others (active signing link demo-sign-token-elena)
    const msaPdf = generateSamplePdf({
      title: 'Master Services Agreement',
      subtitle: 'Prepared by Northstar Studio for Cascade Labs Inc.',
      reference: 'MSA-2026-041',
      parties: 'Northstar Studio ("Provider") and Cascade Labs Inc. ("Client")',
      bodyParagraphs: [
        '1. Scope of Services. Provider agrees to perform design, architecture, and software delivery services as outlined in mutually executed Statements of Work referencing this Master Services Agreement.',
        '2. Fees and Payment. Invoices are issued monthly in arrears and are payable within thirty (30) calendar days of receipt. Disputed amounts must be raised in writing within ten (10) business days.',
        '3. Confidentiality. Each party shall protect confidential information received from the other party using at least the same degree of care it uses to protect its own confidential material, and in no event less than reasonable care.',
        '4. Intellectual Property. Upon full payment of applicable fees, Client receives all right, title, and interest in deliverables created specifically for Client, excluding Provider pre-existing tooling and open-source components.',
      ],
      footerNote: 'Northstar Studio - Master Services Agreement MSA-2026-041',
    })
    const msaHash = makeHash('msa-2026-041')
    const msaEvent1Hash = makeHash('env_msa_1')
    const msaEvent2Hash = makeHash(`${msaEvent1Hash}:env_msa_2`)
    const msaEvent3Hash = makeHash(`${msaEvent2Hash}:env_msa_3`)

    const msaEnv: EnvelopeDetail = {
      id: 'env_msa_041',
      title: 'Master Services Agreement — Cascade Labs',
      status: 'waiting',
      signing_order: 'sequential',
      page_count: 2,
      document_sha256: msaHash,
      signed_document_sha256: null,
      certificate_sha256: null,
      created_at: '2026-12-10T16:20:00Z',
      updated_at: '2026-12-11T09:12:00Z',
      sent_at: '2026-12-10T16:35:00Z',
      completed_at: null,
      expires_at: '2026-12-24T16:35:00Z',
      message: 'Hi Elena, please review and sign our updated MSA for Q1 engagement.',
      has_access_code: false,
      void_reason: null,
      signers: [
        {
          id: 'sgn_elena',
          name: 'Elena Vance',
          email: 'elena@cascadelabs.io',
          order: 1,
          is_me: false,
          status: 'waiting',
          signed_at: null,
          declined_at: null,
          decline_reason: null,
          mock_sign_token: 'demo-sign-token-elena',
        },
        {
          id: 'sgn_claire_1',
          name: 'Claire Bennett',
          email: 'claire@northstar.studio',
          order: 2,
          is_me: true,
          status: 'pending',
          signed_at: null,
          declined_at: null,
          decline_reason: null,
          mock_sign_token: 'demo-sign-token-claire',
        },
      ],
      fields: [
        {
          id: 'fld_elena_sig',
          signer_id: 'sgn_elena',
          type: 'signature',
          page: 2,
          x: 0.115,
          y: 0.455,
          width: 0.36,
          height: 0.058,
          required: true,
          label: 'Client Signature',
          value: null,
        },
        {
          id: 'fld_elena_date',
          signer_id: 'sgn_elena',
          type: 'date',
          page: 2,
          x: 0.588,
          y: 0.468,
          width: 0.24,
          height: 0.042,
          required: true,
          label: 'Date Signed',
          value: null,
        },
        {
          id: 'fld_elena_name',
          signer_id: 'sgn_elena',
          type: 'text',
          page: 2,
          x: 0.115,
          y: 0.542,
          width: 0.36,
          height: 0.04,
          required: true,
          label: 'Printed Name & Title',
          value: null,
        },
        {
          id: 'fld_elena_init',
          signer_id: 'sgn_elena',
          type: 'initials',
          page: 2,
          x: 0.588,
          y: 0.542,
          width: 0.15,
          height: 0.042,
          required: true,
          label: 'Initials',
          value: null,
        },
        {
          id: 'fld_elena_ack',
          signer_id: 'sgn_elena',
          type: 'checkbox',
          page: 1,
          x: 0.09,
          y: 0.855,
          width: 0.036,
          height: 0.028,
          required: false,
          label: 'Confirm receipt of Exhibit A',
          value: null,
        },
        {
          id: 'fld_claire_sig',
          signer_id: 'sgn_claire_1',
          type: 'signature',
          page: 2,
          x: 0.115,
          y: 0.695,
          width: 0.36,
          height: 0.058,
          required: true,
          label: 'Provider Signature',
          value: null,
        },
        {
          id: 'fld_claire_date',
          signer_id: 'sgn_claire_1',
          type: 'date',
          page: 2,
          x: 0.588,
          y: 0.708,
          width: 0.24,
          height: 0.042,
          required: true,
          label: 'Date Signed',
          value: null,
        },
      ],
      audit_events: [
        {
          id: 'aud_1',
          envelope_id: 'env_msa_041',
          event_type: 'envelope.created',
          actor_name: 'Claire Bennett',
          actor_email: 'claire@northstar.studio',
          summary: 'Uploaded PDF (2 pages) and created draft envelope',
          ip_address: '198.51.100.24',
          created_at: '2026-12-10T16:20:00Z',
          prev_hash: null,
          event_hash: msaEvent1Hash,
        },
        {
          id: 'aud_2',
          envelope_id: 'env_msa_041',
          event_type: 'envelope.sent',
          actor_name: 'Claire Bennett',
          actor_email: 'claire@northstar.studio',
          summary: 'Sent signing invitation to Elena Vance (step 1 of 2)',
          ip_address: '198.51.100.24',
          created_at: '2026-12-10T16:35:00Z',
          prev_hash: msaEvent1Hash,
          event_hash: msaEvent2Hash,
        },
        {
          id: 'aud_3',
          envelope_id: 'env_msa_041',
          event_type: 'signer.viewed',
          actor_name: 'Elena Vance',
          actor_email: 'elena@cascadelabs.io',
          summary: 'Opened signing link',
          ip_address: '203.0.113.88',
          created_at: '2026-12-11T09:12:00Z',
          prev_hash: msaEvent2Hash,
          event_hash: msaEvent3Hash,
        },
      ],
    }

    this.envelopes.set(msaEnv.id, msaEnv)
    this.pdfs.set(msaEnv.id, msaPdf)
    this.signingStates.set('demo-sign-token-elena', {
      token: 'demo-sign-token-elena',
      envelopeId: msaEnv.id,
      signerId: 'sgn_elena',
      accessCode: null,
      accessCodeVerified: true,
      accessFailures: 0,
      requiresEmailCode: false,
      emailCodeVerified: true,
      emailCode: null,
      emailCodeExpiresAt: null,
      emailCodeSentAt: null,
      emailFailures: 0,
      consentedAt: null,
    })
    this.signingStates.set('demo-sign-token-email-code', {
      token: 'demo-sign-token-email-code',
      envelopeId: msaEnv.id,
      signerId: 'sgn_elena',
      accessCode: null,
      accessCodeVerified: true,
      accessFailures: 0,
      requiresEmailCode: true,
      emailCodeVerified: false,
      emailCode: null,
      emailCodeExpiresAt: null,
      emailCodeSentAt: null,
      emailFailures: 0,
      consentedAt: null,
    })
    this.signingStates.set('demo-sign-token-claire', {
      token: 'demo-sign-token-claire',
      envelopeId: msaEnv.id,
      signerId: 'sgn_claire_1',
      accessCode: null,
      accessCodeVerified: true,
      accessFailures: 0,
      requiresEmailCode: false,
      emailCodeVerified: true,
      emailCode: null,
      emailCodeExpiresAt: null,
      emailCodeSentAt: null,
      emailFailures: 0,
      consentedAt: null,
    })

    // 2. Draft document ready to edit
    const ndaPdf = generateSamplePdf({
      title: 'Mutual Non-Disclosure Agreement',
      subtitle: 'Standard Bilateral Confidentiality Terms',
      reference: 'NDA-2026-118',
      parties: 'Northstar Studio and Harborview Health Systems',
      bodyParagraphs: [
        '1. Purpose. The parties wish to explore a potential commercial partnership and may exchange proprietary technical, financial, and product information.',
        '2. Non-Disclosure Obligations. Neither party shall disclose the other party confidential information to any third party except employees and advisors bound by equivalent confidentiality obligations.',
        '3. Term. Confidentiality obligations under this Agreement remain in effect for three (3) years from the date of disclosure.',
      ],
      footerNote: 'Northstar Studio - Mutual NDA-2026-118',
    })
    const ndaHash = makeHash('nda-2026-118')
    const ndaEnv: EnvelopeDetail = {
      id: 'env_nda_118',
      title: 'Mutual NDA — Harborview Health',
      status: 'draft',
      signing_order: 'parallel',
      page_count: 2,
      document_sha256: ndaHash,
      signed_document_sha256: null,
      certificate_sha256: null,
      created_at: '2026-12-12T11:05:00Z',
      updated_at: '2026-12-13T08:40:00Z',
      sent_at: null,
      completed_at: null,
      expires_at: null,
      message: '',
      has_access_code: false,
      void_reason: null,
      signers: [
        {
          id: 'sgn_david',
          name: 'David Morales',
          email: 'dmorales@harborview.org',
          order: 1,
          is_me: false,
          status: 'pending',
          signed_at: null,
          declined_at: null,
          decline_reason: null,
        },
        {
          id: 'sgn_claire_2',
          name: 'Claire Bennett',
          email: 'claire@northstar.studio',
          order: 2,
          is_me: true,
          status: 'pending',
          signed_at: null,
          declined_at: null,
          decline_reason: null,
        },
      ],
      fields: [
        {
          id: 'fld_nda_1',
          signer_id: 'sgn_david',
          type: 'signature',
          page: 2,
          x: 0.115,
          y: 0.455,
          width: 0.34,
          height: 0.056,
          required: true,
          label: 'Counterparty Signature',
          value: null,
        },
        {
          id: 'fld_nda_2',
          signer_id: 'sgn_david',
          type: 'date',
          page: 2,
          x: 0.588,
          y: 0.468,
          width: 0.22,
          height: 0.04,
          required: true,
          label: 'Date',
          value: null,
        },
      ],
      audit_events: [
        {
          id: 'aud_nda_1',
          envelope_id: 'env_nda_118',
          event_type: 'envelope.created',
          actor_name: 'Claire Bennett',
          actor_email: 'claire@northstar.studio',
          summary: 'Uploaded PDF (2 pages) and created draft envelope',
          ip_address: '198.51.100.24',
          created_at: '2026-12-12T11:05:00Z',
          prev_hash: null,
          event_hash: makeHash('aud_nda_1'),
        },
      ],
    }
    this.envelopes.set(ndaEnv.id, ndaEnv)
    this.pdfs.set(ndaEnv.id, ndaPdf)

    // 3. Completed document with full hash-chained audit trail
    const sowPdf = generateSamplePdf({
      title: 'Statement of Work #04',
      subtitle: 'Design System Audit & Accessibility Remediation',
      reference: 'SOW-2026-004',
      parties: 'Northstar Studio and Meridian Logistics Ltd.',
      bodyParagraphs: [
        '1. Deliverables. Provider shall deliver a complete component accessibility audit, WCAG 2.2 AA remediation patches, and token documentation.',
        '2. Schedule. Work commences November 18, 2026 and concludes December 4, 2026 across two weekly review milestones.',
        '3. Compensation. Fixed engagement fee of $18,500 payable upon acceptance of final deliverables.',
      ],
      footerNote: 'Northstar Studio - SOW-2026-004 (Completed)',
    })
    const sowHash = makeHash('sow-2026-004')
    const h1 = makeHash('sow_aud_1')
    const h2 = makeHash(`${h1}:sow_aud_2`)
    const h3 = makeHash(`${h2}:sow_aud_3`)
    const h4 = makeHash(`${h3}:sow_aud_4`)
    const h5 = makeHash(`${h4}:sow_aud_5`)

    const sowEnv: EnvelopeDetail = {
      id: 'env_sow_004',
      title: 'Statement of Work #04 — Meridian Logistics',
      status: 'completed',
      signing_order: 'parallel',
      page_count: 2,
      document_sha256: sowHash,
      signed_document_sha256: makeHash('sow-2026-004-signed'),
      certificate_sha256: makeHash('sow-2026-004-cert'),
      created_at: '2026-11-15T13:00:00Z',
      updated_at: '2026-11-17T17:42:00Z',
      sent_at: '2026-11-15T13:10:00Z',
      completed_at: '2026-11-17T17:42:00Z',
      expires_at: '2026-11-29T13:10:00Z',
      message: 'Please sign SOW #04 so we can kick off Monday.',
      has_access_code: false,
      void_reason: null,
      signers: [
        {
          id: 'sgn_jonas',
          name: 'Jonas Lindholm',
          email: 'jonas@meridianlogistics.eu',
          order: 1,
          is_me: false,
          status: 'signed',
          signed_at: '2026-11-16T10:18:00Z',
          declined_at: null,
          decline_reason: null,
        },
        {
          id: 'sgn_claire_3',
          name: 'Claire Bennett',
          email: 'claire@northstar.studio',
          order: 2,
          is_me: true,
          status: 'signed',
          signed_at: '2026-11-17T17:41:00Z',
          declined_at: null,
          decline_reason: null,
        },
      ],
      fields: [
        {
          id: 'fld_sow_1',
          signer_id: 'sgn_jonas',
          type: 'signature',
          page: 2,
          x: 0.115,
          y: 0.455,
          width: 0.34,
          height: 0.056,
          required: true,
          label: 'Client Signature',
          value: 'Jonas Lindholm',
        },
        {
          id: 'fld_sow_2',
          signer_id: 'sgn_jonas',
          type: 'date',
          page: 2,
          x: 0.588,
          y: 0.468,
          width: 0.22,
          height: 0.04,
          required: true,
          label: 'Date',
          value: '2026-11-16',
        },
        {
          id: 'fld_sow_3',
          signer_id: 'sgn_claire_3',
          type: 'signature',
          page: 2,
          x: 0.115,
          y: 0.695,
          width: 0.34,
          height: 0.056,
          required: true,
          label: 'Provider Signature',
          value: 'Claire Bennett',
        },
      ],
      audit_events: [
        {
          id: 'aud_sow_1',
          envelope_id: 'env_sow_004',
          event_type: 'envelope.created',
          actor_name: 'Claire Bennett',
          actor_email: 'claire@northstar.studio',
          summary: 'Uploaded PDF (2 pages) and created envelope',
          ip_address: '198.51.100.24',
          created_at: '2026-11-15T13:00:00Z',
          prev_hash: null,
          event_hash: h1,
        },
        {
          id: 'aud_sow_2',
          envelope_id: 'env_sow_004',
          event_type: 'envelope.sent',
          actor_name: 'Claire Bennett',
          actor_email: 'claire@northstar.studio',
          summary: 'Sent invitations to 2 signers (parallel order)',
          ip_address: '198.51.100.24',
          created_at: '2026-11-15T13:10:00Z',
          prev_hash: h1,
          event_hash: h2,
        },
        {
          id: 'aud_sow_3',
          envelope_id: 'env_sow_004',
          event_type: 'signer.signed',
          actor_name: 'Jonas Lindholm',
          actor_email: 'jonas@meridianlogistics.eu',
          summary: 'Accepted electronic consent and signed 2 fields',
          ip_address: '192.0.2.44',
          created_at: '2026-11-16T10:18:00Z',
          prev_hash: h2,
          event_hash: h3,
        },
        {
          id: 'aud_sow_4',
          envelope_id: 'env_sow_004',
          event_type: 'signer.signed',
          actor_name: 'Claire Bennett',
          actor_email: 'claire@northstar.studio',
          summary: 'Accepted electronic consent and signed 1 field',
          ip_address: '198.51.100.24',
          created_at: '2026-11-17T17:41:00Z',
          prev_hash: h3,
          event_hash: h4,
        },
        {
          id: 'aud_sow_5',
          envelope_id: 'env_sow_004',
          event_type: 'envelope.completed',
          actor_name: 'VisiSign System',
          actor_email: null,
          summary: 'Stamped incremental PDF update and sealed completion certificate',
          ip_address: null,
          created_at: '2026-11-17T17:42:00Z',
          prev_hash: h4,
          event_hash: h5,
        },
      ],
    }
    this.envelopes.set(sowEnv.id, sowEnv)
    this.pdfs.set(sowEnv.id, sowPdf)
  }

  private appendAudit(
    env: EnvelopeDetail,
    event_type: string,
    actor_name: string,
    actor_email: string | null,
    summary: string,
  ): AuditEvent {
    const prev = env.audit_events[env.audit_events.length - 1]
    const prev_hash = prev ? prev.event_hash : null
    const created_at = new Date().toISOString()
    const event: AuditEvent = {
      id: randomId('aud'),
      envelope_id: env.id,
      event_type,
      actor_name,
      actor_email,
      summary,
      ip_address: '198.51.100.24',
      created_at,
      prev_hash,
      event_hash: makeHash(`${prev_hash ?? 'genesis'}:${event_type}:${created_at}:${summary}`),
    }
    env.audit_events.push(event)
    env.updated_at = created_at
    return event
  }

  private toSummary(env: EnvelopeDetail): EnvelopeSummary {
    return {
      id: env.id,
      title: env.title,
      status: env.status,
      signing_order: env.signing_order,
      page_count: env.page_count,
      document_sha256: env.document_sha256,
      created_at: env.created_at,
      updated_at: env.updated_at,
      sent_at: env.sent_at,
      completed_at: env.completed_at,
      expires_at: env.expires_at,
      signers: structuredClone(env.signers),
    }
  }

  private requireAuth() {
    if (!this.authenticated) {
      throw new ApiError(401, 'unauthorized', 'Sign in to continue.')
    }
  }

  private buildSigningSession(state: MockSigningState): SigningSession {
    const env = this.envelopes.get(state.envelopeId)
    if (!env) {
      throw new ApiError(404, 'not_found', 'Signing link is invalid or expired.')
    }
    const signer = env.signers.find((s) => s.id === state.signerId)
    if (!signer) {
      throw new ApiError(404, 'not_found', 'Signer record not found.')
    }

    const requiresAccess = Boolean(state.accessCode)
    const accessVerified = !requiresAccess || state.accessCodeVerified
    const requiresEmail = state.requiresEmailCode
    const emailVerified = !requiresEmail || state.emailCodeVerified
    const verified = accessVerified && emailVerified

    let status: SigningSession['status'] = 'active'
    if (env.status === 'voided') status = 'voided'
    else if (env.status === 'expired') status = 'expired'
    else if (signer.status === 'declined' || env.status === 'declined') status = 'declined'
    else if (signer.status === 'signed' || env.status === 'completed') status = 'completed'
    else if (signer.status === 'pending') status = 'waiting_turn'
    else if (!verified) status = 'verification_required'

    const ownFields = verified ? env.fields.filter((f) => f.signer_id === signer.id) : []
    const readonlyFields = verified
      ? env.fields.filter(
          (f) => f.signer_id !== signer.id && (f.value !== null || f.signature_data_url),
        )
      : []

    return {
      envelope_id: env.id,
      envelope_title: env.title,
      sender_name: this.user.name,
      sender_email: this.user.email,
      organisation_name: this.organisation.name,
      organisation_brand_color: this.organisation.brand_color,
      signer: structuredClone(signer),
      status,
      page_count: verified ? env.page_count : 0,
      requires_access_code: requiresAccess,
      access_code_verified: accessVerified,
      requires_email_code: requiresEmail,
      email_code_verified: emailVerified,
      consent_text: CONSENT_TEXT,
      consented_at: state.consentedAt,
      completed_at: signer.signed_at,
      declined_at: signer.declined_at,
      decline_reason: signer.decline_reason,
      expires_at: env.expires_at,
      fields: structuredClone(ownFields),
      readonly_fields: structuredClone(readonlyFields),
      download_url:
        env.status === 'completed' ? `/api/envelopes/${env.id}/signed.pdf` : null,
      certificate_url:
        env.status === 'completed'
          ? `/api/envelopes/${env.id}/certificate.pdf`
          : null,
    }
  }

  // --- Auth & Setup ---

  async getAuthOptions(): Promise<AuthOptionsResponse> {
    await delay(80)
    return {
      setup_required: this.setupRequired,
      passkey_enabled: true,
      email_link_enabled: true,
      oidc_providers: [
        { id: 'visioffice', name: 'Visi Accounts' },
        { id: 'keycloak', name: 'Company SSO' },
      ],
    }
  }

  async getMe(): Promise<MeResponse> {
    await delay(60)
    this.requireAuth()
    return {
      user: structuredClone(this.user),
      organisation: structuredClone(this.organisation),
    }
  }

  async completeSetup(req: SetupRequest): Promise<SetupResponse> {
    await delay(180)
    if (!req.name.trim() || !req.email.trim()) {
      throw new ApiError(400, 'invalid_input', 'Name and email are required.')
    }
    this.user = {
      ...this.user,
      name: req.name.trim(),
      email: req.email.trim(),
      has_passkey: false,
      created_at: new Date().toISOString(),
    }
    const existingAdmin = this.members.find((m) => m.id === this.user.id)
    if (existingAdmin) {
      existingAdmin.name = this.user.name
      existingAdmin.email = this.user.email
    }
    this.setupRequired = false
    this.authenticated = true
    return {
      user: structuredClone(this.user),
      organisation: structuredClone(this.organisation),
    }
  }

  async registerPasskey(name?: string): Promise<PasskeyRegisterFinishResponse> {
    await delay(250)
    this.requireAuth()
    this.user.has_passkey = true
    return {
      ok: true,
      passkey: {
        id: randomId('pk'),
        name: name?.trim() || 'Passkey',
        created_at: new Date().toISOString(),
      },
    }
  }

  async loginWithPasskey(): Promise<MeResponse> {
    await delay(180)
    this.authenticated = true
    return {
      user: structuredClone(this.user),
      organisation: structuredClone(this.organisation),
    }
  }

  async sendEmailSignInLink(req: EmailLinkRequest): Promise<EmailLinkResponse> {
    await delay(150)
    if (!req.email.includes('@')) {
      throw new ApiError(400, 'invalid_email', 'Enter a valid email address.')
    }
    return { sent: true }
  }

  async loginWithOidc(providerId: string): Promise<MeResponse> {
    await delay(180)
    if (!providerId) {
      throw new ApiError(400, 'invalid_provider', 'Missing OIDC provider.')
    }
    this.authenticated = true
    return {
      user: structuredClone(this.user),
      organisation: structuredClone(this.organisation),
    }
  }

  async logout(): Promise<void> {
    await delay(60)
    this.authenticated = false
  }

  // --- Envelopes ---

  async listEnvelopes(tab: DocumentTab, query: string): Promise<ListEnvelopesResponse> {
    await delay(90)
    this.requireAuth()
    const all = Array.from(this.envelopes.values()).sort((a, b) =>
      b.updated_at.localeCompare(a.updated_at),
    )

    const counts = {
      draft: all.filter((e) => e.status === 'draft').length,
      waiting: all.filter((e) => e.status === 'waiting').length,
      completed: all.filter((e) =>
        ['completed', 'declined', 'voided', 'expired'].includes(e.status),
      ).length,
    }

    const q = query.trim().toLowerCase()
    const filtered = all.filter((e) => {
      const matchesTab =
        tab === 'draft'
          ? e.status === 'draft'
          : tab === 'waiting'
            ? e.status === 'waiting'
            : ['completed', 'declined', 'voided', 'expired'].includes(e.status)
      if (!matchesTab) return false
      if (!q) return true
      if (e.title.toLowerCase().includes(q)) return true
      return e.signers.some(
        (s) => s.name.toLowerCase().includes(q) || s.email.toLowerCase().includes(q),
      )
    })

    return {
      envelopes: filtered.map((e) => this.toSummary(e)),
      counts,
    }
  }

  async createEnvelope(file: File, title?: string): Promise<EnvelopeResponse> {
    await delay(180)
    this.requireAuth()
    const bytes = new Uint8Array(await file.arrayBuffer())
    const id = randomId('env')
    const cleanTitle =
      title?.trim() || file.name.replace(/\.pdf$/i, '') || 'Untitled Document'
    const now = new Date().toISOString()
    const hash = makeHash(`${id}:${file.name}:${bytes.length}:${now}`)

    const detail: EnvelopeDetail = {
      id,
      title: cleanTitle,
      status: 'draft',
      signing_order: 'parallel',
      page_count: 1,
      document_sha256: hash,
      signed_document_sha256: null,
      certificate_sha256: null,
      created_at: now,
      updated_at: now,
      sent_at: null,
      completed_at: null,
      expires_at: null,
      message: '',
      has_access_code: false,
      void_reason: null,
      signers: [
        {
          id: randomId('sgn'),
          name: '',
          email: '',
          order: 1,
          is_me: false,
          status: 'pending',
          signed_at: null,
          declined_at: null,
          decline_reason: null,
        },
      ],
      fields: [],
      audit_events: [
        {
          id: randomId('aud'),
          envelope_id: id,
          event_type: 'envelope.created',
          actor_name: this.user.name,
          actor_email: this.user.email,
          summary: `Uploaded ${file.name} and created draft envelope`,
          ip_address: '198.51.100.24',
          created_at: now,
          prev_hash: null,
          event_hash: makeHash(`${id}:created:${now}`),
        },
      ],
    }

    this.envelopes.set(id, detail)
    this.pdfs.set(id, bytes)
    return { envelope: structuredClone(detail) }
  }

  async getEnvelope(id: string): Promise<EnvelopeResponse> {
    await delay(70)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) {
      throw new ApiError(404, 'not_found', 'Document not found.')
    }
    return { envelope: { ...structuredClone(env), can_correct: env.status === 'waiting' } }
  }

  async updateEnvelope(id: string, req: UpdateEnvelopeRequest): Promise<EnvelopeResponse> {
    await delay(100)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) {
      throw new ApiError(404, 'not_found', 'Document not found.')
    }
    if (env.status !== 'draft') {
      throw new ApiError(409, 'not_editable', 'Only draft documents can be edited.')
    }

    if (req.title !== undefined) env.title = req.title.trim() || env.title
    if (req.signing_order !== undefined) env.signing_order = req.signing_order
    if (req.signers !== undefined) {
      env.signers = req.signers.map((s) => ({
        id: s.id,
        name: s.name,
        email: s.email,
        order: s.order,
        is_me: s.is_me,
        role: s.role,
        status: 'pending',
        signed_at: null,
        declined_at: null,
        decline_reason: null,
      }))
    }
    if (req.fields !== undefined) {
      for (const f of req.fields) {
        if (
          !(
            f.x >= 0 &&
            f.y >= 0 &&
            f.width > 0 &&
            f.height > 0 &&
            f.x + f.width <= 1 &&
            f.y + f.height <= 1
          )
        ) {
          throw new ApiError(400, 'validation_error', 'invalid field type, page or rectangle')
        }
      }
      env.fields = req.fields.map((f) => ({
        ...f,
        value: null,
        signature_data_url: null,
      }))
    }
    env.updated_at = new Date().toISOString()
    return { envelope: structuredClone(env) }
  }

  async sendEnvelope(id: string, req: SendEnvelopeRequest): Promise<EnvelopeResponse> {
    await delay(200)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) {
      throw new ApiError(404, 'not_found', 'Document not found.')
    }
    const validSigners = env.signers.filter((s) => s.email.trim() && s.name.trim() && s.role?.toLowerCase() !== 'cc')
    if (validSigners.length === 0) {
      throw new ApiError(400, 'missing_signers', 'Add at least one signer with name and email.')
    }
    if (env.fields.length === 0) {
      throw new ApiError(400, 'missing_fields', 'Place at least one field before sending.')
    }

    const now = new Date()
    const expires = new Date(now.getTime() + req.expires_in_days * 86_400_000)
    env.status = 'waiting'
    env.can_correct = true
    env.sent_at = now.toISOString()
    env.expires_at = expires.toISOString()
    env.message = req.message.trim()
    env.has_access_code = Boolean(req.access_code?.trim())

    const sorted = [...env.signers].sort((a, b) => a.order - b.order)
    sorted.filter((s) => s.role?.toLowerCase() !== 'cc').forEach((signer, idx) => {
      signer.status =
        env.signing_order === 'parallel' || idx === 0 ? 'waiting' : 'pending'
      const token = `mock-${env.id}-${signer.id}`
      signer.mock_sign_token = token
      this.signingStates.set(token, {
        token,
        envelopeId: env.id,
        signerId: signer.id,
        accessCode: req.access_code?.trim() || null,
        accessCodeVerified: !req.access_code?.trim(),
        accessFailures: 0,
        requiresEmailCode: false,
        emailCodeVerified: true,
        emailCode: null,
        emailCodeExpiresAt: null,
        emailCodeSentAt: null,
        emailFailures: 0,
        consentedAt: null,
      })
    })
    env.signers = sorted

    this.appendAudit(
      env,
      'envelope.sent',
      this.user.name,
      this.user.email,
      `Sent to ${env.signers.length} signer${env.signers.length === 1 ? '' : 's'} (${env.signing_order === 'sequential' ? 'one at a time' : 'everyone at once'})`,
    )

    return { envelope: structuredClone(env) }
  }

  async remindEnvelope(id: string, req: RemindEnvelopeRequest): Promise<RemindEnvelopeResponse> {
    await delay(140)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) throw new ApiError(404, 'not_found', 'Document not found.')
    if (env.status !== 'waiting') {
      throw new ApiError(409, 'inactive', 'The envelope is no longer available for signing.')
    }
    const targets = req.signer_id
      ? env.signers.filter(
          (s) =>
            s.id === req.signer_id &&
            s.status === 'waiting' &&
            s.role?.toLowerCase() !== 'cc',
        )
      : env.signers.filter((s) => s.status === 'waiting' && s.role?.toLowerCase() !== 'cc')
    if (targets.length === 0) {
      throw new ApiError(409, 'waiting_turn', 'This recipient cannot sign now.')
    }
    this.appendAudit(
      env,
      'signer.reminded',
      this.user.name,
      this.user.email,
      `Sent reminder email to ${targets.map((t) => t.name).join(', ')}`,
    )
    return { sent: targets.length }
  }

  async createSignerLink(id: string, signerId: string): Promise<SignerLinkResponse> {
    await delay(140)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) throw new ApiError(404, 'not_found', 'Document not found.')
    if (env.status !== 'waiting') {
      throw new ApiError(409, 'inactive', 'The envelope is no longer available for signing.')
    }
    const signer = env.signers.find(
      (s) => s.id === signerId && s.status === 'waiting' && s.role?.toLowerCase() !== 'cc',
    )
    if (!signer) {
      throw new ApiError(409, 'waiting_turn', 'This recipient cannot sign now.')
    }

    const token = this.rotateMockLink(env, signer)
    this.appendAudit(
      env,
      'signer.reminded',
      this.user.name,
      this.user.email,
      `Issued fresh signing link for ${signer.name} (previous link revoked)`,
    )

    const origin =
      typeof window !== 'undefined' && window.location?.origin
        ? window.location.origin
        : 'http://localhost:5173'
    return { url: `${origin}/sign/${token}` }
  }

  private rotateMockLink(env: EnvelopeDetail, signer: Signer) {
    let previous: MockSigningState | undefined
    for (const [tok, st] of this.signingStates.entries()) {
      if (st.envelopeId === env.id && st.signerId === signer.id) {
        previous = st
        this.signingStates.delete(tok)
        if (this.activeSignerToken === tok) {
          this.activeSignerToken = null
        }
      }
    }

    const token = randomId(`mock-${env.id}-${signer.id}`)
    signer.mock_sign_token = token
    this.signingStates.set(token, {
      token,
      envelopeId: env.id,
      signerId: signer.id,
      accessCode: previous?.accessCode ?? null,
      accessCodeVerified: !previous?.accessCode,
      accessFailures: 0,
      requiresEmailCode: previous?.requiresEmailCode ?? false,
      emailCodeVerified: !(previous?.requiresEmailCode ?? false),
      emailCode: null,
      emailCodeExpiresAt: null,
      emailCodeSentAt: null,
      emailFailures: 0,
      consentedAt: null,
    })

    return token
  }

  async correctEnvelope(id: string, req: CorrectEnvelopeRequest): Promise<EnvelopeResponse> {
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env || env.status !== 'waiting') throw new ApiError(409, 'invalid_state', 'The document is no longer active.')
    const signer = env.signers.find((s) => s.id === req.signer?.id)
    if (req.signer && (!signer || signer.role?.toLowerCase() === 'cc' || !['waiting', 'pending'].includes(signer.status))) {
      throw new ApiError(409, 'invalid_state', 'Only unsigned signers can be corrected.')
    }
    if (req.expires_at && (Date.parse(req.expires_at) <= Date.now() || (env.expires_at && Date.parse(req.expires_at) < Date.parse(env.expires_at)))) {
      throw new ApiError(400, 'validation_error', 'Choose a later expiry.')
    }
    if (req.add_cc?.some((p) => !p.name || !p.email)) throw new ApiError(400, 'validation_error', 'Enter a CC name and email.')
    if (!Object.keys(req).length) throw new ApiError(400, 'validation_error', 'Provide a change to apply.')
    if (signer && req.signer) {
      if (req.signer.name) signer.name = req.signer.name
      if (req.signer.email && req.signer.email !== signer.email) {
        signer.email = req.signer.email
        signer.is_me = false
        this.rotateMockLink(env, signer)
      }
    }
    if (req.expires_at) env.expires_at = req.expires_at
    if (req.message !== undefined) env.message = req.message
    for (const p of req.add_cc ?? []) {
      env.signers.push({ ...p, id: randomId('cc'), role: 'cc', order: env.signers.length + 1,
        is_me: false, status: 'pending', signed_at: null, declined_at: null, decline_reason: null })
    }
    env.updated_at = new Date().toISOString()
    env.can_correct = true
    this.appendAudit(env, 'envelope.corrected', this.user.name, this.user.email, 'Corrected ' + Object.keys(req).join(', '))
    return { envelope: structuredClone(env) }
  }

  async voidEnvelope(id: string, req: VoidEnvelopeRequest): Promise<EnvelopeResponse> {
    await delay(160)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) throw new ApiError(404, 'not_found', 'Document not found.')
    if (env.status !== 'waiting') {
      throw new ApiError(409, 'cannot_void', 'Only in-progress documents can be voided.')
    }
    env.status = 'voided'
    env.void_reason = req.reason.trim() || 'Voided by sender'
    this.appendAudit(
      env,
      'envelope.voided',
      this.user.name,
      this.user.email,
      `Voided envelope: ${env.void_reason}`,
    )
    return { envelope: structuredClone(env) }
  }

  async deleteEnvelope(id: string): Promise<void> {
    await delay(100)
    this.requireAuth()
    const env = this.envelopes.get(id)
    if (!env) throw new ApiError(404, 'not_found', 'Document not found.')
    if (env.status !== 'draft') {
      throw new ApiError(409, 'cannot_delete', 'Only drafts can be deleted.')
    }
    this.envelopes.delete(id)
    this.pdfs.delete(id)
  }

  async getEnvelopePdf(
    id: string,
    variant: 'original' | 'signed' | 'certificate' = 'original',
  ): Promise<Uint8Array> {
    await delay(60)
    const env = this.envelopes.get(id)
    if (!env) throw new ApiError(404, 'not_found', 'Document PDF not found.')
    if (variant === 'certificate') {
      return generateCertificatePdf(
        env.title,
        env.signed_document_sha256 ?? env.document_sha256,
        env.audit_events.map(
          (ev) => `${ev.created_at} - ${ev.actor_name}: ${ev.summary} [${ev.event_hash.slice(0, 12)}]`,
        ),
      )
    }
    const bytes = this.pdfs.get(id)
    if (!bytes) throw new ApiError(404, 'not_found', 'Document bytes missing.')
    return bytes.slice()
  }

  // --- Templates (session API) ---
  private templates = new Map<string, Template>()
  private templatePdfs = new Map<string, Uint8Array>()
  private templateSources = new Map<string, string[]>()

  async listTemplates(includeArchived: boolean, cursor?: string): Promise<TemplateList> {
    this.requireAuth()
    const all = [...this.templates.values()].reverse().filter(t => includeArchived || !t.archived_at)
    const start = cursor ? all.findIndex(t => t.id === cursor) + 1 : 0
    const page = all.slice(start, start + 50)
    return { templates: structuredClone(page), next_cursor: start + page.length < all.length ? page[page.length - 1]!.id : null }
  }

  async createTemplate(envelopeId: string, name: string) {
    const { envelope } = await this.getEnvelope(envelopeId)
    const bytes = await this.getEnvelopePdf(envelopeId)
    const { getDocument, GlobalWorkerOptions } = await import('pdfjs-dist')
    GlobalWorkerOptions.workerSrc = (await import('pdfjs-dist/build/pdf.worker.min.mjs?url')).default
    const task = getDocument({ data: bytes.slice() })
    let pageCount: number
    try {
      pageCount = (await task.promise).numPages
    } catch {
      throw new ApiError(400, 'validation_error', 'Choose a readable, unencrypted PDF.')
    } finally {
      await task.destroy()
    }
    const now = new Date().toISOString()
    const template: Template = {
      id: randomId('tmpl'), name, description: '', roles: [], fields: [],
      document_id: randomId('doc'), document_version_id: randomId('version'), source_kind: 'pdf',
      page_count: pageCount, document_sha256: envelope.document_sha256,
      signing_order: envelope.signing_order, created_by: this.user.id,
      created_at: now, updated_at: now, archived_at: null,
    }
    if (crypto.subtle) {
      const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(bytes))
      template.document_sha256 = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('')
    }
    this.templates.set(template.id, template)
    this.templateSources.set(template.id, [envelopeId])
    this.templatePdfs.set(template.id, bytes)
    return { template: structuredClone(template) }
  }

  private templateRecord(id: string, active = false) {
    this.requireAuth()
    const template = this.templates.get(id)
    if (!template) throw new ApiError(404, 'not_found', 'Template not found.')
    if (active && template.archived_at) throw new ApiError(409, 'invalid_state', 'Template is archived.')
    return template
  }

  async getTemplate(id: string) {
    return { template: structuredClone(this.templateRecord(id)) }
  }

  async getTemplatePdf(id: string) {
    this.templateRecord(id)
    const source = this.templateSources.get(id)?.find(source => this.envelopes.has(source))
    if (!source) throw new ApiError(404, 'not_found', 'Original PDF unavailable.')
    return this.getEnvelopePdf(source)
  }

  async updateTemplate(id: string, payload: TemplateUpdate) {
    const template = this.templateRecord(id, true)
    const roles = payload.roles.map(r => ({ ...r, name: r.name.trim(), id: r.id ?? randomId('role') }))
    const fields = payload.fields.map(field => {
      const role = roles.find(r => r.name === field.role)
      if (!role) throw new ApiError(400, 'validation_error', 'Choose a role for each field.')
      return { ...field, role_id: role.id }
    })
    Object.assign(template, { ...payload, roles, fields, updated_at: new Date().toISOString() })
    return { template: structuredClone(template) }
  }

  async archiveTemplate(id: string) {
    const template = this.templateRecord(id, true)
    template.archived_at = template.updated_at = new Date().toISOString()
    return { template: structuredClone(template) }
  }

  async useTemplate(id: string, payload: UseTemplateRequest): Promise<EnvelopeResponse> {
    const template = this.templateRecord(id, true)
    const signers = template.roles.map(role => {
      const mapping = payload.roles.find(r => r.role === role.name)
      if (!mapping) throw new ApiError(400, 'validation_error', 'Assign every role.')
      return { ...mapping, id: randomId('sgn'), order: role.order, is_me: false }
    })
    const fields = template.fields.map(f => ({
      ...f, id: randomId('fld'), signer_id: signers.find(s => s.role === f.role)!.id,
      default_value: f.default_value ?? undefined,
    }))
    const bytes = this.templatePdfs.get(id)!
    const { envelope } = await this.createEnvelope(new File([new Uint8Array(bytes)], template.name + '.pdf'), template.name)
    const stored = this.envelopes.get(envelope.id)!
    stored.document_sha256 = template.document_sha256
    stored.page_count = template.page_count
    stored.message = payload.message
    this.templateSources.get(id)!.push(stored.id)
    return this.updateEnvelope(envelope.id, {
      signing_order: template.signing_order, message: payload.message, fields,
      signers: [...signers, ...payload.cc.map((cc, index) => ({
        ...cc, id: randomId('cc'), role: 'cc', order: signers.length + index + 1, is_me: false,
      }))],
    })
  }

  // --- Signing Flow ---

  private requireSigningState(): MockSigningState {
    const token = this.activeSignerToken
    if (!token) {
      throw new ApiError(401, 'no_signing_session', 'Open your signing link to continue.')
    }
    const state = this.signingStates.get(token)
    if (!state) {
      throw new ApiError(404, 'invalid_token', 'This signing link is invalid or has expired.')
    }
    return state
  }

  async exchangeSignToken(req: ExchangeSignTokenRequest): Promise<SigningSessionResponse> {
    await delay(140)
    const state = this.signingStates.get(req.token)
    if (!state) {
      throw new ApiError(404, 'invalid_token', 'This signing link is invalid or has expired.')
    }
    this.activeSignerToken = req.token
    return { session: this.buildSigningSession(state) }
  }

  async getSigningSession(): Promise<SigningSessionResponse> {
    await delay(80)
    const state = this.requireSigningState()
    return { session: this.buildSigningSession(state) }
  }

  async getSigningDocumentPdf(): Promise<Uint8Array> {
    await delay(60)
    const state = this.requireSigningState()
    return this.getEnvelopePdf(state.envelopeId, 'original')
  }

  async verifyAccessCode(req: VerifyAccessCodeRequest): Promise<SigningSessionResponse> {
    await delay(120)
    const state = this.requireSigningState()
    if (state.accessFailures >= 5) {
      throw new ApiError(
        429,
        'code_locked',
        'Too many incorrect codes. Request a fresh signing link.',
      )
    }
    if (state.accessCode && req.code.trim() !== state.accessCode) {
      state.accessFailures += 1
      if (state.accessFailures >= 5) {
        throw new ApiError(
          429,
          'code_locked',
          'Too many incorrect codes. Request a fresh signing link.',
        )
      }
      throw new ApiError(403, 'code_invalid', 'The code could not be verified.')
    }
    state.accessCodeVerified = true
    return { session: this.buildSigningSession(state) }
  }

  async requestEmailCode(): Promise<EmailCodeSendResponse> {
    await delay(140)
    const state = this.requireSigningState()
    if (!state.requiresEmailCode || state.emailCodeVerified) {
      throw new ApiError(400, 'invalid_request', 'Invalid signing request.')
    }
    if (state.accessCode && !state.accessCodeVerified) {
      throw new ApiError(403, 'verification_required', 'Verify access to continue.')
    }
    if (state.emailFailures >= 5) {
      throw new ApiError(
        429,
        'code_locked',
        'Too many incorrect codes. Request a fresh signing link.',
      )
    }
    const now = Date.now()
    if (state.emailCodeSentAt && now - state.emailCodeSentAt < 60_000) {
      throw new ApiError(
        429,
        'rate_limited',
        'Wait one minute before requesting another code.',
      )
    }
    state.emailCode = '123456'
    state.emailCodeExpiresAt = now + 10 * 60_000
    state.emailCodeSentAt = now
    return { sent: true }
  }

  async verifyEmailCode(req: VerifyEmailCodeRequest): Promise<SigningSessionResponse> {
    await delay(140)
    const state = this.requireSigningState()
    if (!state.requiresEmailCode || state.emailCodeVerified) {
      throw new ApiError(400, 'invalid_request', 'Invalid signing request.')
    }
    if (state.accessCode && !state.accessCodeVerified) {
      throw new ApiError(403, 'verification_required', 'Verify access to continue.')
    }
    if (state.emailFailures >= 5) {
      throw new ApiError(
        429,
        'code_locked',
        'Too many incorrect codes. Request a fresh signing link.',
      )
    }
    const expired = !state.emailCodeExpiresAt || Date.now() >= state.emailCodeExpiresAt
    const valid = Boolean(state.emailCode) && !expired && req.code.trim() === state.emailCode
    if (!valid) {
      state.emailFailures += 1
      if (state.emailFailures >= 5) {
        throw new ApiError(
          429,
          'code_locked',
          'Too many incorrect codes. Request a fresh signing link.',
        )
      }
      throw new ApiError(403, 'code_invalid', 'The code could not be verified.')
    }
    state.emailCodeVerified = true
    state.emailCode = null
    state.emailCodeExpiresAt = null
    return { session: this.buildSigningSession(state) }
  }

  async acceptConsent(req: AcceptConsentRequest): Promise<SigningSessionResponse> {
    await delay(100)
    if (!req.accepted) {
      throw new ApiError(400, 'consent_required', 'Electronic signature consent is required.')
    }
    const state = this.requireSigningState()
    const env = this.envelopes.get(state.envelopeId)!
    const signer = env.signers.find((s) => s.id === state.signerId)!
    state.consentedAt = new Date().toISOString()
    this.appendAudit(
      env,
      'signer.consented',
      signer.name,
      signer.email,
      'Accepted electronic signature disclosure and consent',
    )
    return { session: this.buildSigningSession(state) }
  }

  async completeSigning(req: CompleteSigningRequest): Promise<SigningSessionResponse> {
    await delay(220)
    const state = this.requireSigningState()
    const env = this.envelopes.get(state.envelopeId)!
    const signer = env.signers.find((s) => s.id === state.signerId)!

    if (!state.consentedAt) {
      throw new ApiError(400, 'consent_required', 'You must accept consent before signing.')
    }

    const byId = new Map(req.fields.map((f) => [f.id, f]))
    const signerFields = env.fields.filter((f) => f.signer_id === signer.id)
    for (const field of signerFields) {
      const submitted = byId.get(field.id)
      if (submitted) {
        field.value = submitted.value
        field.signature_data_url = submitted.signature_data_url ?? null
      }
      if (field.required && !field.value && !field.signature_data_url) {
        throw new ApiError(
          400,
          'missing_required_field',
          `Please complete required field: ${field.label || field.type}.`,
        )
      }
    }

    const now = new Date().toISOString()
    signer.status = 'signed'
    signer.signed_at = now
    this.appendAudit(
      env,
      'signer.signed',
      signer.name,
      signer.email,
      `Completed and signed ${signerFields.length} field${signerFields.length === 1 ? '' : 's'}`,
    )

    // Advance next signer in sequential order or finalize envelope
    const remaining = env.signers.filter((s) => s.status !== 'signed' && s.role?.toLowerCase() !== 'cc')
    if (remaining.length === 0) {
      env.status = 'completed'
      env.completed_at = now
      env.signed_document_sha256 = makeHash(`${env.id}:signed:${now}`)
      env.certificate_sha256 = makeHash(`${env.id}:cert:${now}`)
      this.appendAudit(
        env,
        'envelope.completed',
        'VisiSign System',
        null,
        'Stamped incremental PDF update and generated completion certificate',
      )
    } else if (env.signing_order === 'sequential') {
      const next = remaining.sort((a, b) => a.order - b.order)[0]
      if (next && next.status === 'pending') {
        next.status = 'waiting'
        this.appendAudit(
          env,
          'signer.notified',
          'VisiSign System',
          null,
          `Sent signing invitation to ${next.name} (next in sequence)`,
        )
      }
    }

    return { session: this.buildSigningSession(state) }
  }

  async declineSigning(req: DeclineSigningRequest): Promise<SigningSessionResponse> {
    await delay(160)
    const state = this.requireSigningState()
    const env = this.envelopes.get(state.envelopeId)!
    const signer = env.signers.find((s) => s.id === state.signerId)!
    const reason = req.reason.trim()
    if (!reason) {
      throw new ApiError(400, 'reason_required', 'Please provide a reason for declining.')
    }
    const now = new Date().toISOString()
    signer.status = 'declined'
    signer.declined_at = now
    signer.decline_reason = reason
    env.status = 'declined'
    this.appendAudit(
      env,
      'signer.declined',
      signer.name,
      signer.email,
      `Declined to sign: ${reason}`,
    )
    return { session: this.buildSigningSession(state) }
  }

  // --- Settings ---

  async updateProfile(req: UpdateProfileRequest): Promise<UpdateProfileResponse> {
    await delay(120)
    this.requireAuth()
    if (!req.name.trim()) {
      throw new ApiError(400, 'invalid_name', 'Name cannot be empty.')
    }
    this.user.name = req.name.trim()
    const member = this.members.find((m) => m.id === this.user.id)
    if (member) member.name = this.user.name
    return { user: structuredClone(this.user) }
  }

  async getOrganisation(): Promise<UpdateOrganisationResponse> {
    await delay(60)
    this.requireAuth()
    return { organisation: structuredClone(this.organisation) }
  }

  async updateOrganisation(req: UpdateOrganisationRequest): Promise<UpdateOrganisationResponse> {
    await delay(120)
    this.requireAuth()
    if (!req.name.trim()) {
      throw new ApiError(400, 'invalid_name', 'Organisation name cannot be empty.')
    }
    this.organisation = {
      ...this.organisation,
      name: req.name.trim(),
      brand_color: req.brand_color,
      logo_data_url: req.logo_data_url,
    }
    return { organisation: structuredClone(this.organisation) }
  }

  async transferOwnership(req: TransferOwnershipRequest): Promise<MemberResponse> {
    await delay(140)
    this.requireAuth()
    if (this.user.role !== 'owner') {
      throw new ApiError(
        403,
        'forbidden',
        'only the organisation owner can transfer ownership',
      )
    }
    const targetId = req.member_id.trim()
    if (!targetId) {
      throw new ApiError(400, 'invalid_request', 'member_id is required')
    }
    const target = this.members.find((m) => m.id === targetId && m.status === 'active')
    if (!target) {
      throw new ApiError(404, 'not_found', 'resource not found')
    }
    if (target.id === this.user.id || target.role === 'owner') {
      throw new ApiError(409, 'already_owner', 'that member is already an owner')
    }
    target.role = 'owner'
    this.user.role = 'admin'
    const selfMember = this.members.find((m) => m.id === this.user.id)
    if (selfMember) {
      selfMember.role = 'admin'
    }
    return { member: structuredClone(target) }
  }

  async listMembers(): Promise<ListMembersResponse> {
    await delay(80)
    this.requireAuth()
    return { members: structuredClone(this.members) }
  }

  invites: Invite[] = [
    {
      id: 'inv_priya',
      name: 'Priya Nair',
      email: 'priya@northstar.studio',
      role: 'member',
      status: 'pending',
      created_at: '2026-12-08T09:05:00Z',
      expires_at: '2026-12-15T09:05:00Z',
    },
  ]

  // --- Webhook settings (in-memory, no outgoing requests) ---
  private webhookEvents = ['sent', 'viewed', 'signed', 'declined', 'completed', 'expired', 'cancelled']
    .map((event) => `signature_request.${event}`)
  private webhooks = new Map<number, WebhookEndpoint>()
  private deliveries = new Map<number, WebhookDelivery[]>()
  private nextWebhookId = 1
  private nextDeliveryId = 1

  private requireWebhookManager() {
    this.requireAuth()
    if (this.user.role !== 'owner' && this.user.role !== 'admin') {
      throw new ApiError(403, 'forbidden', 'An organization administrator session is required.')
    }
  }

  private webhook(id: number) {
    this.requireWebhookManager()
    const endpoint = this.webhooks.get(id)
    if (!endpoint) throw new ApiError(404, 'not_found', 'Webhook endpoint not found.')
    return endpoint
  }

  private validateWebhook(req: UpdateWebhook) {
    if (req.url !== undefined) {
      const url = URL.canParse(req.url) ? new URL(req.url) : null
      if (!url || url.protocol !== 'https:' || url.username || url.password || url.hostname === 'localhost') {
        throw new ApiError(422, 'invalid_subscription', 'Use a public HTTPS URL and supported events.')
      }
    }
    if (req.events?.some((event) => !this.webhookEvents.includes(event))) {
      throw new ApiError(422, 'invalid_subscription', 'Select supported events.')
    }
  }

  async listWebhooks() {
    this.requireWebhookManager()
    return structuredClone({ webhook_endpoints: [...this.webhooks.values()], event_types: this.webhookEvents })
  }

  async createWebhook(req: CreateWebhook) {
    this.requireWebhookManager()
    this.validateWebhook(req)
    const endpoint: WebhookEndpoint = {
      ...structuredClone(req), id: this.nextWebhookId++, enabled: true,
      created_at: new Date().toISOString(), consecutive_failures: 0,
    }
    this.webhooks.set(endpoint.id, endpoint)
    const random = crypto.getRandomValues(new Uint8Array(32))
    const secret = Array.from(random, (byte) => byte.toString(16).padStart(2, '0')).join('')
    return { webhook_endpoint: structuredClone(endpoint), signing_secret: `whsec_${secret}` }
  }

  async getWebhook(id: number) {
    return structuredClone({ webhook_endpoint: this.webhook(id), deliveries: this.deliveries.get(id) ?? [] })
  }

  async updateWebhook(id: number, req: UpdateWebhook) {
    const endpoint = this.webhook(id)
    this.validateWebhook(req)
    Object.assign(endpoint, structuredClone(req))
    return { webhook_endpoint: structuredClone(endpoint) }
  }

  async testWebhook(id: number) {
    const endpoint = this.webhook(id)
    if (!endpoint.enabled) throw new ApiError(422, 'disabled', 'Enable the webhook before sending a test.')
    const at = new Date().toISOString()
    const delivery: WebhookDelivery = {
      id: this.nextDeliveryId++, event_type: 'test', status: 'delivered', attempts: 1,
      response_code: 204, occurred_at: at, attempted_at: at,
    }
    endpoint.last_delivery_at = at
    this.deliveries.set(id, [delivery, ...(this.deliveries.get(id) ?? [])].slice(0, 20))
    return { delivery_id: delivery.id }
  }

  async deleteWebhook(id: number) {
    this.webhook(id)
    this.webhooks.delete(id)
    this.deliveries.delete(id)
  }

  // --- API keys ---
  apiKeys: ApiKey[] = [
    {
      id: 'key_zapier',
      name: 'Zapier',
      prefix: 'vsk_live_000',
      last4: '4f2a',
      created_by: 'usr_claire',
      created_at: '2026-11-20T12:00:00Z',
      last_used_at: '2026-12-11T08:42:00Z',
      revoked_at: null,
      expires_at: null,
    },
  ]

  async listInvites(): Promise<ListInvitesResponse> {
    await delay(80)
    this.requireAuth()
    return { invites: structuredClone(this.invites) }
  }

  async revokeInvite(id: string): Promise<void> {
    await delay(100)
    this.requireAuth()
    const invite = this.invites.find((i) => i.id === id)
    if (!invite) throw new ApiError(404, 'not_found', 'No pending invite with that id.')
    this.invites = this.invites.filter((i) => i.id !== id)
    this.members = this.members.filter(
      (m) => !(m.status === 'invited' && m.email.toLowerCase() === invite.email.toLowerCase()),
    )
  }

  async listApiKeys(): Promise<ListApiKeysResponse> {
    await delay(80)
    this.requireAuth()
    return { api_keys: structuredClone(this.apiKeys) }
  }

  async createApiKey(req: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
    await delay(150)
    this.requireAuth()
    if (!req.name.trim()) {
      throw new ApiError(400, 'invalid_name', 'A key name is required.')
    }
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    const random = Array.from(crypto.getRandomValues(new Uint8Array(43)))
      .map((b) => alphabet[b % alphabet.length])
      .join('')
    const key = `${req.test ? 'vsk_test_' : 'vsk_live_'}${random}`
    const apiKey: ApiKey = {
      id: randomId('key'),
      name: req.name.trim(),
      prefix: key.slice(0, 12),
      last4: key.slice(-4),
      created_by: this.user.id,
      created_at: new Date().toISOString(),
      last_used_at: null,
      revoked_at: null,
      expires_at: req.expires_at ?? null,
    }
    this.apiKeys.unshift(apiKey)
    return { api_key: structuredClone(apiKey), key }
  }

  async revokeApiKey(id: string): Promise<void> {
    await delay(100)
    this.requireAuth()
    const key = this.apiKeys.find((k) => k.id === id)
    if (!key) throw new ApiError(404, 'not_found', 'API key not found.')
    key.revoked_at ??= new Date().toISOString()
  }

  async inviteMember(req: InviteMemberRequest): Promise<InviteMemberResponse> {
    await delay(150)
    this.requireAuth()
    if (!req.email.includes('@') || !req.name.trim()) {
      throw new ApiError(400, 'invalid_input', 'Name and a valid email address are required.')
    }
    if (this.members.some((m) => m.email.toLowerCase() === req.email.trim().toLowerCase())) {
      throw new ApiError(409, 'duplicate_member', 'A member with that email already exists.')
    }
    const member: Member = {
      id: randomId('usr'),
      name: req.name.trim(),
      email: req.email.trim(),
      role: req.role,
      status: 'invited',
      joined_at: new Date().toISOString(),
    }
    this.members.push(member)
    const now = new Date()
    this.invites.push({
      id: randomId('inv'),
      name: member.name,
      email: member.email,
      role: req.role,
      status: 'pending',
      created_at: now.toISOString(),
      expires_at: new Date(now.getTime() + 7 * 86400_000).toISOString(),
    })
    return { member: structuredClone(member), emailed: true }
  }

  async updateMember(id: string, req: UpdateMemberRequest): Promise<MemberResponse> {
    await delay(110)
    this.requireAuth()
    const member = this.members.find((m) => m.id === id)
    if (!member) throw new ApiError(404, 'not_found', 'Member not found.')
    member.role = req.role
    if (member.id === this.user.id) this.user.role = req.role
    return { member: structuredClone(member) }
  }

  async removeMember(id: string): Promise<void> {
    await delay(110)
    this.requireAuth()
    if (id === this.user.id) {
      throw new ApiError(400, 'cannot_remove_self', 'You cannot remove your own account.')
    }
    this.members = this.members.filter((m) => m.id !== id)
  }

  /** Helper used only in mock mode to preview the first-run setup flow. */
  getActiveSigningEnvelopeId(): string | null {
    if (!this.activeSignerToken) return null
    return this.signingStates.get(this.activeSignerToken)?.envelopeId ?? null
  }
}

export const mockStore = new MockStore()

export type { Signer, EnvelopeField }
