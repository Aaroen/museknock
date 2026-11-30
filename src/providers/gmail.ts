import { HTTPException } from 'hono/http-exception'
import { z } from 'zod'
import { parseJson, type ProviderDelivery } from '../provider.ts'
import type { WorkerEnv } from '../webhook.ts'

const certsUrl = 'https://www.googleapis.com/oauth2/v3/certs'
const issuer = 'https://accounts.google.com'
const audience = 'https://museknock.aroen11269049.workers.dev/v1/hooks/gmail'

const pushEnvelope = z.object({
  message: z.object({
    data: z.string().min(1),
    messageId: z.string().min(1),
    publishTime: z.string().optional(),
  }),
  subscription: z.string().optional(),
})

const notification = z.object({
  emailAddress: z.string().min(1),
  historyId: z.union([z.number(), z.string()]),
})

const jwtHeader = z.object({ alg: z.literal('RS256'), kid: z.string().min(1) })

const claims = z.looseObject({
  iss: z.literal(issuer),
  aud: z.literal(audience),
  exp: z.number(),
  email: z.string().optional(),
  email_verified: z.union([z.boolean(), z.string()]).optional(),
})

function unauthorized(): HTTPException {
  return new HTTPException(401, { message: 'Invalid Pub/Sub token' })
}

function base64Bytes(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function decodeJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  } catch {
    return undefined
  }
}

let jwksCache: (JsonWebKey & { kid: string })[] | undefined

async function fetchJwks(): Promise<(JsonWebKey & { kid: string })[]> {
  const response = await fetch(certsUrl).catch(() => null)
  if (!response?.ok) throw unauthorized()
  const body = (await response.json().catch(() => null)) as { keys?: unknown } | null
  if (
    !body ||
    !Array.isArray(body.keys) ||
    body.keys.some(
      (key) =>
        typeof key !== 'object' ||
        key === null ||
        typeof (key as { kid?: unknown }).kid !== 'string',
    )
  ) {
    throw unauthorized()
  }
  jwksCache = body.keys as (JsonWebKey & { kid: string })[]
  return jwksCache
}

async function jwkFor(kid: string): Promise<JsonWebKey & { kid: string }> {
  const cached = jwksCache?.find((key) => key.kid === kid)
  if (cached) return cached
  const fresh = await fetchJwks()
  const key = fresh.find((candidate) => candidate.kid === kid)
  if (!key) throw unauthorized()
  return key
}

async function verifyPushToken(request: Request, env: WorkerEnv['Bindings']): Promise<void> {
  const match = /^Bearer ([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(
    request.headers.get('Authorization') ?? '',
  )
  if (!match) throw unauthorized()
  const [, headerPart, payloadPart, signaturePart] = match
  let headerBytes: Uint8Array<ArrayBuffer>
  let payloadBytes: Uint8Array<ArrayBuffer>
  let signature: Uint8Array<ArrayBuffer>
  try {
    headerBytes = base64Bytes(headerPart)
    payloadBytes = base64Bytes(payloadPart)
    signature = base64Bytes(signaturePart)
  } catch {
    throw unauthorized()
  }
  const header = jwtHeader.safeParse(decodeJson(headerBytes))
  if (!header.success) throw unauthorized()
  const jwk = await jwkFor(header.data.kid)
  const key = await crypto.subtle
    .importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify'])
    .catch(() => null)
  if (!key) throw unauthorized()
  const signed = new TextEncoder().encode(headerPart + '.' + payloadPart)
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, signature, signed).catch(() => false)
  if (!valid) throw unauthorized()
  const payload = claims.safeParse(decodeJson(payloadBytes))
  if (!payload.success) throw unauthorized()
  if (payload.data.exp <= Math.floor(Date.now() / 1000)) throw unauthorized()
  const expectedEmail = env.GMAIL_PUSH_SA_EMAIL
  if (expectedEmail) {
    const verified = payload.data.email_verified === true || payload.data.email_verified === 'true'
    if (payload.data.email !== expectedEmail || !verified) throw unauthorized()
  }
}

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

export async function gmail(
  request: Request,
  env: WorkerEnv['Bindings'],
): Promise<ProviderDelivery> {
  await verifyPushToken(request, env)
  const envelope = pushEnvelope.safeParse(parseJson(await request.arrayBuffer()))
  if (!envelope.success) throw new HTTPException(400, { message: 'Invalid Pub/Sub envelope' })
  let decoded: unknown
  try {
    decoded = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(base64Bytes(envelope.data.message.data)),
    )
  } catch {
    throw new HTTPException(400, { message: 'Invalid Pub/Sub message data' })
  }
  const parsed = notification.safeParse(decoded)
  if (!parsed.success) throw new HTTPException(400, { message: 'Invalid Gmail notification' })
  const { messageId } = envelope.data.message
  const key = /^[!-~]{1,128}$/.test(messageId) ? messageId : await sha256Hex(messageId)
  return {
    events: [{
      key,
      type: 'message',
      text: JSON.stringify({
        emailAddress: parsed.data.emailAddress,
        historyId: String(parsed.data.historyId),
      }),
    }],
    response: new Response(null),
  }
}
