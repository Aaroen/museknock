import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Response as WorkerResponse } from 'miniflare'
import { startConfiguredWorker, waitForAssertion } from './worker.ts'

const saEmail = 'gmail-push-invoker@llm-test-451411.iam.gserviceaccount.com'
const audience = 'https://museknock.aroen11269049.workers.dev/v1/hooks/gmail'
const kid = 'gmail-test-key'

const base64Url = (bytes: Uint8Array) =>
  Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const encodeJson = (value: unknown) => base64Url(new TextEncoder().encode(JSON.stringify(value)))

async function makeKeys() {
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )
  const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
  return { privateKey: pair.privateKey, jwk: { ...jwk, kid, alg: 'RS256', use: 'sig' } }
}

async function signJwt(privateKey: CryptoKey, claims: Record<string, unknown>) {
  const header = encodeJson({ alg: 'RS256', typ: 'JWT', kid })
  const payload = encodeJson(claims)
  const signature = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    privateKey,
    new TextEncoder().encode(header + '.' + payload),
  )
  return header + '.' + payload + '.' + base64Url(new Uint8Array(signature))
}

function claims(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000)
  return {
    iss: 'https://accounts.google.com',
    aud: audience,
    iat: now - 60,
    exp: now + 3600,
    email: saEmail,
    email_verified: true,
    ...overrides,
  }
}

const jwksOutbound = (jwk: JsonWebKey): Parameters<typeof startConfiguredWorker>[0] => (request) => {
  if (request.url === 'https://www.googleapis.com/oauth2/v3/certs') {
    return WorkerResponse.json({ keys: [jwk] })
  }
  return new WorkerResponse(null, { status: 503 })
}

const pushBody = (messageId = '9876543210') => ({
  message: {
    data: Buffer.from(
      JSON.stringify({ emailAddress: 'aroen11269049@gmail.com', historyId: 123456789 }),
    ).toString('base64'),
    messageId,
    publishTime: '2026-11-30T00:00:00.000Z',
  },
  subscription: 'projects/llm-test-451411/subscriptions/gmail-push',
})

test('Gmail accepts a verified Pub/Sub push and enqueues the notification', async (t) => {
  const { privateKey, jwk } = await makeKeys()
  const worker = await startConfiguredWorker(jwksOutbound(jwk), { GMAIL_PUSH_SA_EMAIL: saEmail })
  t.after(() => worker.close())
  const token = await signJwt(privateKey, claims())
  const response = await fetch(new URL('/v1/hooks/gmail', worker.url), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify(pushBody()),
  })
  assert.equal(response.status, 200)
  await waitForAssertion(async () => {
    const events = await worker.storedEvents()
    assert.equal(events.length, 1)
    assert.equal(events[0].key, '9876543210')
    assert.equal(events[0].type, 'message')
    assert.deepEqual(JSON.parse(events[0].text), {
      emailAddress: 'aroen11269049@gmail.com',
      historyId: '123456789',
    })
  })
})

test('Gmail rejects pushes whose token fails verification', async (t) => {
  const { privateKey, jwk } = await makeKeys()
  const other = await makeKeys()
  const worker = await startConfiguredWorker(jwksOutbound(jwk), { GMAIL_PUSH_SA_EMAIL: saEmail })
  t.after(() => worker.close())
  const post = (token?: string) =>
    fetch(new URL('/v1/hooks/gmail', worker.url), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token && { Authorization: 'Bearer ' + token }),
      },
      body: JSON.stringify(pushBody()),
    })
  assert.equal((await post()).status, 401)
  assert.equal((await post('not-a-jwt')).status, 401)
  assert.equal(
    (await post(await signJwt(privateKey, claims({ aud: 'https://example.com/other' })))).status,
    401,
  )
  assert.equal(
    (await post(await signJwt(privateKey, claims({ iss: 'https://evil.example.com' })))).status,
    401,
  )
  assert.equal((await post(await signJwt(other.privateKey, claims()))).status, 401)
  assert.equal(
    (await post(await signJwt(privateKey, claims({ exp: Math.floor(Date.now() / 1000) - 60 })))).status,
    401,
  )
  assert.equal(
    (await post(await signJwt(privateKey, claims({ email: 'other@llm-test-451411.iam.gserviceaccount.com' })))).status,
    401,
  )
  assert.equal(
    (await post(await signJwt(privateKey, claims({ email_verified: false })))).status,
    401,
  )
  assert.deepEqual(await worker.storedEvents(), [])
})

test('Gmail rejects malformed push bodies', async (t) => {
  const { privateKey, jwk } = await makeKeys()
  const worker = await startConfiguredWorker(jwksOutbound(jwk), { GMAIL_PUSH_SA_EMAIL: saEmail })
  t.after(() => worker.close())
  const token = await signJwt(privateKey, claims())
  const post = (body: string) =>
    fetch(new URL('/v1/hooks/gmail', worker.url), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
      body,
    })
  assert.equal((await post('not json')).status, 400)
  assert.equal((await post(JSON.stringify({ message: { messageId: '1' } }))).status, 400)
  assert.equal((await post(JSON.stringify({ message: { data: '!!!', messageId: '1' } }))).status, 400)
  assert.equal(
    (await post(JSON.stringify({
      message: { data: Buffer.from('not json').toString('base64'), messageId: '1' },
    }))).status,
    400,
  )
  assert.equal(
    (await post(JSON.stringify({
      message: { data: Buffer.from(JSON.stringify({ emailAddress: 'a@b.c' })).toString('base64'), messageId: '1' },
    }))).status,
    400,
  )
  assert.deepEqual(await worker.storedEvents(), [])
})

test('Gmail skips the email check when GMAIL_PUSH_SA_EMAIL is not configured', async (t) => {
  const { privateKey, jwk } = await makeKeys()
  const worker = await startConfiguredWorker(jwksOutbound(jwk))
  t.after(() => worker.close())
  const token = await signJwt(privateKey, claims({ email: 'anyone@example.com', email_verified: false }))
  const response = await fetch(new URL('/v1/hooks/gmail', worker.url), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify(pushBody('555')),
  })
  assert.equal(response.status, 200)
  await waitForAssertion(async () => {
    const events = await worker.storedEvents()
    assert.equal(events.length, 1)
    assert.equal(events[0].key, '555')
  })
})
