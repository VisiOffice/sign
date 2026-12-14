/**
 * Passkey ceremonies with the standard WebAuthn JSON encoding. The server sends options as
 * JSON (binary values as base64url strings) and expects the credential back as
 * PublicKeyCredential.toJSON() produces it. Browsers that lack parse*FromJSON / toJSON get a
 * small base64url fallback.
 */
import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialDescriptorJSON,
  PublicKeyCredentialJSON,
  PublicKeyCredentialRequestOptionsJSON,
} from '@/api/types'

interface PublicKeyCredentialStatics {
  parseCreationOptionsFromJSON?: (
    options: PublicKeyCredentialCreationOptionsJSON,
  ) => PublicKeyCredentialCreationOptions
  parseRequestOptionsFromJSON?: (
    options: PublicKeyCredentialRequestOptionsJSON,
  ) => PublicKeyCredentialRequestOptions
}

export function passkeysSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential === 'function' &&
    typeof navigator.credentials?.create === 'function'
  )
}

function statics(): PublicKeyCredentialStatics {
  return window.PublicKeyCredential as unknown as PublicKeyCredentialStatics
}

export function base64urlToBuffer(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes.buffer
}

export function bufferToBase64url(value: ArrayBuffer | ArrayBufferView): string {
  const bytes =
    value instanceof ArrayBuffer
      ? new Uint8Array(value)
      : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function descriptors(
  list: PublicKeyCredentialDescriptorJSON[] | undefined,
): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((d) => ({
    type: d.type as PublicKeyCredentialType,
    id: base64urlToBuffer(d.id),
    transports: d.transports as AuthenticatorTransport[] | undefined,
  }))
}

function creationOptions(
  json: PublicKeyCredentialCreationOptionsJSON,
): PublicKeyCredentialCreationOptions {
  const parse = statics().parseCreationOptionsFromJSON
  if (parse) return parse.call(window.PublicKeyCredential, json)
  return {
    ...(json as unknown as PublicKeyCredentialCreationOptions),
    challenge: base64urlToBuffer(json.challenge),
    user: { ...json.user, id: base64urlToBuffer(json.user.id) },
    excludeCredentials: descriptors(json.excludeCredentials),
  }
}

function requestOptions(
  json: PublicKeyCredentialRequestOptionsJSON,
): PublicKeyCredentialRequestOptions {
  const parse = statics().parseRequestOptionsFromJSON
  if (parse) return parse.call(window.PublicKeyCredential, json)
  return {
    ...(json as unknown as PublicKeyCredentialRequestOptions),
    challenge: base64urlToBuffer(json.challenge),
    allowCredentials: descriptors(json.allowCredentials),
  }
}

function credentialJSON(credential: PublicKeyCredential): PublicKeyCredentialJSON {
  const withToJSON = credential as unknown as { toJSON?: () => PublicKeyCredentialJSON }
  if (typeof withToJSON.toJSON === 'function') {
    try {
      return withToJSON.toJSON()
    } catch {
      // Some browsers expose toJSON but throw for certain authenticators: fall back.
    }
  }
  const base = {
    id: credential.id,
    rawId: bufferToBase64url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
  }
  const response = credential.response
  if ('attestationObject' in response) {
    const attestation = response as AuthenticatorAttestationResponse
    return {
      ...base,
      response: {
        clientDataJSON: bufferToBase64url(attestation.clientDataJSON),
        attestationObject: bufferToBase64url(attestation.attestationObject),
        transports:
          typeof attestation.getTransports === 'function' ? attestation.getTransports() : [],
      },
    }
  }
  const assertion = response as AuthenticatorAssertionResponse
  return {
    ...base,
    response: {
      clientDataJSON: bufferToBase64url(assertion.clientDataJSON),
      authenticatorData: bufferToBase64url(assertion.authenticatorData),
      signature: bufferToBase64url(assertion.signature),
      userHandle: assertion.userHandle ? bufferToBase64url(assertion.userHandle) : undefined,
    },
  }
}

function cancelledError(err: unknown): Error {
  if (err instanceof DOMException && err.name === 'NotAllowedError') {
    return new Error('The passkey request was cancelled or timed out.')
  }
  if (err instanceof DOMException && err.name === 'InvalidStateError') {
    return new Error('This device already has a passkey for your account.')
  }
  return err instanceof Error ? err : new Error('The passkey request failed.')
}

/** Runs navigator.credentials.create with the server's options. */
export async function createPasskey(
  options: PublicKeyCredentialCreationOptionsJSON,
): Promise<PublicKeyCredentialJSON> {
  if (!passkeysSupported()) throw new Error('This browser does not support passkeys.')
  let credential: Credential | null
  try {
    credential = await navigator.credentials.create({ publicKey: creationOptions(options) })
  } catch (err) {
    throw cancelledError(err)
  }
  if (!credential) throw new Error('No passkey was created.')
  return credentialJSON(credential as PublicKeyCredential)
}

/** Runs navigator.credentials.get with the server's options. */
export async function getPasskey(
  options: PublicKeyCredentialRequestOptionsJSON,
): Promise<PublicKeyCredentialJSON> {
  if (!passkeysSupported()) throw new Error('This browser does not support passkeys.')
  let credential: Credential | null
  try {
    credential = await navigator.credentials.get({ publicKey: requestOptions(options) })
  } catch (err) {
    throw cancelledError(err)
  }
  if (!credential) throw new Error('No passkey was selected.')
  return credentialJSON(credential as PublicKeyCredential)
}
