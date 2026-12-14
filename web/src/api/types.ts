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

/** Roles a member can be given; the organisation's creator is its 'owner'. */
export type InviteRole = 'admin' | 'member'
export type MemberRole = 'owner' | InviteRole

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

/** GET /api/auth/me (also /api/me). organisation is null for a user who belongs to none. */
export interface MeResponse {
  user: User
  organisation: Organisation | null
}

/** POST /api/auth/setup */
export interface SetupRequest {
  token?: string
  name: string
  email: string
  /** Defaults to the admin's name. */
  org_name?: string
}

/**
 * With built-in accounts the admin is signed in and this is MeResponse. With OIDC only, user is
 * null and next is where to sign in (the first OIDC sign-in with that email becomes the owner).
 */
export interface SetupResponse {
  user: User | null
  organisation: Organisation | null
  next?: string
}

/** POST /api/auth/email-link */
export interface EmailLinkRequest {
  email: string
}

export interface EmailLinkResponse {
  sent: boolean
}

// Passkeys use the standard WebAuthn JSON encoding (binary values as base64url strings).

export interface PublicKeyCredentialDescriptorJSON {
  id: string
  type: string
  transports?: string[]
}

export interface PublicKeyCredentialCreationOptionsJSON {
  rp: { id?: string; name: string }
  user: { id: string; name: string; displayName: string }
  challenge: string
  pubKeyCredParams: Array<{ type: string; alg: number }>
  timeout?: number
  excludeCredentials?: PublicKeyCredentialDescriptorJSON[]
  authenticatorSelection?: Record<string, unknown>
  attestation?: string
  hints?: string[]
  extensions?: Record<string, unknown>
}

export interface PublicKeyCredentialRequestOptionsJSON {
  challenge: string
  timeout?: number
  rpId?: string
  allowCredentials?: PublicKeyCredentialDescriptorJSON[]
  userVerification?: string
  hints?: string[]
  extensions?: Record<string, unknown>
}

/** POST /api/auth/passkey/register/begin: options for navigator.credentials.create. */
export interface PasskeyCreationOptionsResponse {
  publicKey: PublicKeyCredentialCreationOptionsJSON
  mediation?: string
}

/** POST /api/auth/passkey/login/begin: options for navigator.credentials.get. */
export interface PasskeyRequestOptionsResponse {
  publicKey: PublicKeyCredentialRequestOptionsJSON
  mediation?: string
}

/** The credential as PublicKeyCredential.toJSON() returns it. */
export type PublicKeyCredentialJSON = Record<string, unknown>

/** POST /api/auth/passkey/register/finish */
export interface PasskeyRegisterFinishRequest {
  credential: PublicKeyCredentialJSON
  name?: string
}

export interface PasskeyRegisterFinishResponse {
  ok: boolean
  passkey?: { id: string; name: string; created_at: string }
}

/** POST /api/auth/passkey/login/finish (answers MeResponse) */
export interface PasskeyLoginFinishRequest {
  credential: PublicKeyCredentialJSON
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
  /** Free text; "cc" marks a recipient who only receives copies. */
  role?: string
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
  /** Placeholder role from a template or markdown token, before a signer is assigned. */
  role?: string
  validation_pattern?: string
  mapping_key?: string
  default_value?: string
  value: string | null
  signature_data_url?: string | null
}

export interface AuditEvent {
  id: string
  envelope_id: string
  event_type: string
  actor_kind?: string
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
  can_correct?: boolean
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
  next_cursor?: string | null
}

/** GET /api/envelopes/:id, POST /api/envelopes, PATCH /api/envelopes/:id */
export interface EnvelopeResponse {
  envelope: EnvelopeDetail
}

/** PATCH /api/envelopes/:id */
export interface UpdateEnvelopeRequest {
  title?: string
  message?: string
  signing_order?: SigningOrder
  signers?: Array<{
    id: string
    name: string
    email: string
    order: number
    is_me: boolean
    role?: string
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
    role?: string
    validation_pattern?: string
    mapping_key?: string
    default_value?: string
  }>
}

/** POST /api/documents (multipart "file", optional "title") */
export interface UploadedDocument {
  id: string
  version_id: string
  title: string
  source_kind: 'pdf' | 'markdown'
  sha256: string
  page_count: number
  page_sizes: Array<{ width: number; height: number }>
}

export interface UploadDocumentResponse {
  document: UploadedDocument
}

/** POST /api/envelopes: JSON {document_id, title} or multipart like /api/documents */
export interface CreateEnvelopeRequest {
  document_id: string
  title?: string
}

/** POST /api/envelopes/:id/send */
export interface SendEnvelopeRequest {
  notify_cc?: boolean
  message: string
  access_code?: string
  expires_in_days: number
}

export interface CorrectEnvelopeRequest {
  signer?: { id: string; name?: string; email?: string }
  expires_at?: string
  message?: string
  add_cc?: Array<{ name: string; email: string }>
}

/** POST /api/envelopes/:id/remind */
export interface RemindEnvelopeRequest {
  signer_id?: string
}

export interface RemindEnvelopeResponse {
  sent: number
}

/** POST /api/envelopes/:id/signers/:signer_id/link */
export interface SignerLinkResponse {
  url: string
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
  | 'verification_required'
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
  requires_email_code?: boolean
  email_code_verified?: boolean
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

/**
 * Mock only. The real server swaps the token in /sign/<token> for a signer session cookie and
 * redirects to /sign; the browser never handles the token.
 */
export interface ExchangeSignTokenRequest {
  token: string
}

/** GET /api/sign/session, POST /api/sign/consent */
export interface SigningSessionResponse {
  session: SigningSession
}

/** POST /api/sign/verify-access-code */
export interface VerifyAccessCodeRequest {
  code: string
}

/** POST /api/sign/email-code (empty body requests a code) */
export interface EmailCodeSendResponse {
  sent: boolean
}

/** POST /api/sign/email-code (with code verifies it) */
export interface VerifyEmailCodeRequest {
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

// Profile, organisation and member management (PATCH /api/settings/profile,
// GET/PATCH /api/settings/organisation, POST /api/settings/organisation/transfer,
// GET/PATCH/DELETE /api/settings/members).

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
  role: InviteRole
}

export interface MemberResponse {
  member: Member
}

export interface InviteMemberResponse extends MemberResponse {
  /** False when mail is not configured: pass invite_url on yourself. */
  emailed: boolean
  invite_url?: string
}

export interface Invite {
  id: string
  name: string
  email: string
  role: InviteRole
  status: 'pending' | 'expired'
  created_at: string
  expires_at: string
}

/** GET /api/settings/invites (DELETE /api/settings/invites/:id revokes one) */
export interface ListInvitesResponse {
  invites: Invite[]
}

// ---------------------------------------------------------------------------
// API keys (owners and admins)
// ---------------------------------------------------------------------------

export interface ApiKey {
  id: string
  name: string
  /** The first characters of the key, e.g. "vsk_live_ab12". */
  prefix: string
  last4: string
  created_by: string
  created_at: string
  last_used_at: string | null
  revoked_at: string | null
  expires_at: string | null
}

/** GET /api/api-keys */
export interface ListApiKeysResponse {
  api_keys: ApiKey[]
}

/** POST /api/api-keys */
export interface CreateApiKeyRequest {
  name: string
  expires_at?: string | null
  test?: boolean
}

/** The secret key is returned once, here, and never again. */
export interface CreateApiKeyResponse {
  api_key: ApiKey
  key: string
}

/** PATCH /api/settings/members/:id */
export interface UpdateMemberRequest {
  role: InviteRole
}

/** POST /api/settings/organisation/transfer */
export interface TransferOwnershipRequest {
  member_id: string
}

// --- Webhook settings ---
export interface WebhookEndpoint {
  id: number
  url: string
  events: string[]
  enabled: boolean
  consecutive_failures: number
  created_at: string
  last_delivery_at?: string
}

export interface WebhookDelivery {
  id: number
  event_type: string
  status: 'queued' | 'in_progress' | 'retrying' | 'paused' | 'delivered' | 'failed'
  attempts: number
  response_code: number | null
  occurred_at: string
  attempted_at: string | null
}

export interface WebhookList {
  webhook_endpoints: WebhookEndpoint[]
  event_types: string[]
}

export interface WebhookDetail {
  webhook_endpoint: WebhookEndpoint
  deliveries: WebhookDelivery[]
}

export type CreateWebhook = Pick<WebhookEndpoint, 'url' | 'events'>
export type UpdateWebhook = Partial<Pick<WebhookEndpoint, 'events' | 'enabled' | 'url'>>

// --- Templates (session API) ---
export interface TemplateRole {
  id: string
  name: string
  order: number
  default_name?: string
  default_email?: string
}

export interface TemplateField extends Pick<EnvelopeField,
  'id' | 'type' | 'page' | 'x' | 'y' | 'width' | 'height' | 'required' | 'label' | 'mapping_key'> {
  role_id: string
  role: string
  validation_pattern: string
  default_value: string | null
}

export interface TemplateSummary {
  id: string
  name: string
  description: string
  roles: TemplateRole[]
  document_id: string
  document_version_id: string
  source_kind: 'pdf' | 'markdown'
  page_count: number
  document_sha256: string
  signing_order: SigningOrder
  created_by: string
  created_at: string
  updated_at: string
  archived_at: string | null
}

export interface Template extends TemplateSummary {
  fields: TemplateField[]
}

export interface TemplateUpdate {
  name: string
  signing_order: SigningOrder
  roles: Array<Omit<TemplateRole, 'id'> & { id?: string }>
  fields: Array<Omit<TemplateField, 'role_id'>>
}

export interface UseTemplateRequest {
  roles: Array<{ role: string; name: string; email: string }>
  message: string
  cc: Array<{ name: string; email: string }>
}

export interface TemplateList {
  templates: TemplateSummary[]
  next_cursor: string | null
}
