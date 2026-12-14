/**
 * Draft VisiSign HTTP JSON API contract.
 *
 * Conventions (matching AGENTS.md):
 * - All JSON fields use snake_case.
 * - Error responses have shape: { "error": { "code": "...", "message": "..." } }
 * - Same-origin requests with cookies (`credentials: "include"`).
 * - Field coordinates are normalized fractions 0..1 of the page as displayed
 *   (top-left origin), matching server-side PDF stamping coordinates.
 */

export interface ApiErrorPayload {
  error: {
    code: string
    message: string
  }
}

export class ApiError extends Error {
  readonly status: number
  readonly code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

// ---------------------------------------------------------------------------
// Auth & Setup
// ---------------------------------------------------------------------------

export interface OidcProviderOption {
  id: string
  name: string
}

/** GET /api/auth/options */
export interface AuthOptionsResponse {
  setup_required: boolean
  passkey_enabled: boolean
  email_link_enabled: boolean
  oidc_providers: OidcProviderOption[]
}

export type MemberRole = 'admin' | 'member'

export interface User {
  id: string
  issuer: string
  subject: string
  name: string
  email: string
  role: MemberRole
  has_passkey: boolean
  created_at: string
}

export interface Organisation {
  id: string
  name: string
  brand_color: string
  logo_data_url: string | null
}

/** GET /api/auth/me */
export interface MeResponse {
  user: User
  organisation: Organisation
}

/** POST /api/auth/setup */
export interface SetupRequest {
  token?: string
  name: string
  email: string
}

export interface SetupResponse {
  user: User
  organisation: Organisation
}

/** POST /api/auth/email-link */
export interface EmailLinkRequest {
  email: string
}

export interface EmailLinkResponse {
  sent: boolean
}

/** POST /api/auth/passkey/register/begin */
export interface PasskeyChallengeResponse {
  challenge: string
  rp_id: string
  rp_name: string
  user_id?: string
}

/** POST /api/auth/passkey/register/finish */
export interface PasskeyFinishRequest {
  credential_id: string
  label?: string
}

// ---------------------------------------------------------------------------
// Envelopes, Signers, Fields, Audit Trail
// ---------------------------------------------------------------------------

export type EnvelopeStatus =
  | 'draft'
  | 'waiting'
  | 'completed'
  | 'declined'
  | 'voided'
  | 'expired'

export type DocumentTab = 'draft' | 'waiting' | 'completed'

export type SigningOrder = 'parallel' | 'sequential'

export type SignerStatus = 'pending' | 'waiting' | 'signed' | 'declined'

export interface Signer {
  id: string
  name: string
  email: string
  order: number
  is_me: boolean
  status: SignerStatus
  signed_at: string | null
  declined_at: string | null
  decline_reason: string | null
  /** Populated only in mock mode to allow testing /sign/<token> from Document Detail. */
  mock_sign_token?: string
}

export type FieldType =
  | 'signature'
  | 'initials'
  | 'date'
  | 'text'
  | 'checkbox'
  | 'number'
  | 'email'
  | 'phone'

/**
 * Coordinates are fractions in [0, 1] of the displayed page (top-left origin).
 * `page` is 1-indexed.
 */
export interface EnvelopeField {
  id: string
  signer_id: string
  type: FieldType
  page: number
  x: number
  y: number
  width: number
  height: number
  required: boolean
  label: string
  value: string | null
  signature_data_url?: string | null
}

export interface AuditEvent {
  id: string
  envelope_id: string
  event_type: string
  actor_name: string
  actor_email: string | null
  summary: string
  ip_address: string | null
  created_at: string
  prev_hash: string | null
  event_hash: string
}

export interface EnvelopeSummary {
  id: string
  title: string
  status: EnvelopeStatus
  signing_order: SigningOrder
  page_count: number
  document_sha256: string
  created_at: string
  updated_at: string
  sent_at: string | null
  completed_at: string | null
  expires_at: string | null
  signers: Signer[]
}

export interface EnvelopeDetail extends EnvelopeSummary {
  message: string
  has_access_code: boolean
  signed_document_sha256: string | null
  certificate_sha256: string | null
  void_reason: string | null
  fields: EnvelopeField[]
  audit_events: AuditEvent[]
}

/** GET /api/envelopes?tab=draft|waiting|completed&q=... */
export interface ListEnvelopesResponse {
  envelopes: EnvelopeSummary[]
  counts: {
    draft: number
    waiting: number
    completed: number
  }
}

/** GET /api/envelopes/:id, POST /api/envelopes, PATCH /api/envelopes/:id */
export interface EnvelopeResponse {
  envelope: EnvelopeDetail
}

/** PATCH /api/envelopes/:id */
export interface UpdateEnvelopeRequest {
  title?: string
  signing_order?: SigningOrder
  signers?: Array<{
    id: string
    name: string
    email: string
    order: number
    is_me: boolean
  }>
  fields?: Array<{
    id: string
    signer_id: string
    type: FieldType
    page: number
    x: number
    y: number
    width: number
    height: number
    required: boolean
    label: string
  }>
}

/** POST /api/envelopes/:id/send */
export interface SendEnvelopeRequest {
  message: string
  access_code?: string
  expires_in_days: number
}

/** POST /api/envelopes/:id/remind */
export interface RemindEnvelopeRequest {
  signer_id?: string
}

export interface RemindEnvelopeResponse {
  sent: number
}

/** POST /api/envelopes/:id/void */
export interface VoidEnvelopeRequest {
  reason: string
}

// ---------------------------------------------------------------------------
// Signing Flow (/sign/<token> -> /sign)
// ---------------------------------------------------------------------------

export type SigningSessionStatus =
  | 'active'
  | 'completed'
  | 'declined'
  | 'expired'
  | 'voided'
  | 'waiting_turn'

export interface SigningSession {
  envelope_id: string
  envelope_title: string
  sender_name: string
  sender_email: string
  organisation_name: string
  organisation_brand_color: string
  signer: Signer
  status: SigningSessionStatus
  page_count: number
  requires_access_code: boolean
  access_code_verified: boolean
  consent_text: string
  consented_at: string | null
  completed_at: string | null
  declined_at: string | null
  decline_reason: string | null
  expires_at: string | null
  fields: EnvelopeField[]
  readonly_fields: EnvelopeField[]
  download_url: string | null
  certificate_url: string | null
}

/** POST /api/sign/exchange */
export interface ExchangeSignTokenRequest {
  token: string
}

/** GET /api/sign/session, POST /api/sign/exchange, POST /api/sign/consent */
export interface SigningSessionResponse {
  session: SigningSession
}

/** POST /api/sign/verify-access-code */
export interface VerifyAccessCodeRequest {
  code: string
}

/** POST /api/sign/consent */
export interface AcceptConsentRequest {
  accepted: boolean
}

export interface FieldSubmission {
  id: string
  value: string
  signature_data_url?: string | null
}

/** POST /api/sign/complete */
export interface CompleteSigningRequest {
  fields: FieldSubmission[]
}

/** POST /api/sign/decline */
export interface DeclineSigningRequest {
  reason: string
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/** PATCH /api/settings/profile */
export interface UpdateProfileRequest {
  name: string
}

export interface UpdateProfileResponse {
  user: User
}

/** PATCH /api/settings/organisation */
export interface UpdateOrganisationRequest {
  name: string
  brand_color: string
  logo_data_url: string | null
}

export interface UpdateOrganisationResponse {
  organisation: Organisation
}

export type MemberStatus = 'active' | 'invited'

export interface Member {
  id: string
  name: string
  email: string
  role: MemberRole
  status: MemberStatus
  joined_at: string
}

/** GET /api/settings/members */
export interface ListMembersResponse {
  members: Member[]
}

/** POST /api/settings/members/invite */
export interface InviteMemberRequest {
  name: string
  email: string
  role: MemberRole
}

export interface MemberResponse {
  member: Member
}

/** PATCH /api/settings/members/:id */
export interface UpdateMemberRequest {
  role: MemberRole
}
