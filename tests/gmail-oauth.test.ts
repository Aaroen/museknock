import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Response } from 'miniflare'
import { startConfiguredWorker } from './worker.ts'

const cron = '/cdn-cgi/local/scheduled?format=json'
const echo = '/v1/hooks/gmail/oauth/echo'
const topic = 'projects/llm-test-451411/topics/gmail-push'
const day = 24 * 60 * 60 * 1000
const oauthBindings = {
  GOOGLE_OAUTH_CLIENT_ID: 'fake-client-id',
  GOOGLE_OAUTH_CLIENT_SECRET: 'fake-client-secret',
  GMAIL_PUBSUB_TOPIC: topic,
}

type GoogleCall = {
  url: string
  grantType?: string
  authorization?: string | null
  body?: string
}

function googleOutbound(options: {
  calls: GoogleCall[]
  tokenStatus?: number
  failRefresh?: boolean
  includeRefreshToken?: boolean
  watchExpirations?: number[]
}) {
  let watchCalls = 0
  return async (request: Request) => {
    if (request.url === 'https://oauth2.googleapis.com/token') {
      const form = new URLSearchParams(await request.text())
      options.calls.push({ url: request.url, grantType: form.get('grant_type') ?? undefined })
      assert.equal(form.get('client_id'), 'fake-client-id')
      assert.equal(form.get('client_secret'), 'fake-client-secret')
      if (options.tokenStatus !== undefined && options.tokenStatus !== 200) {
        return new Response('token error', { status: options.tokenStatus })
      }
      if (options.failRefresh && form.get('grant_type') === 'refresh_token') {
        return Response.json({ error: 'invalid_grant' }, { status: 400 })
      }
      return Response.json({
        access_token: 'fake-access-token',
        ...(options.includeRefreshToken === false
          ? {}
          : { refresh_token: 'fake-refresh-token' }),
        expires_in: 3600,
        token_type: 'Bearer',
      })
    }
    if (request.url === 'https://gmail.googleapis.com/gmail/v1/users/me/watch') {
      const body = await request.text()
      options.calls.push({
        url: request.url,
        authorization: request.headers.get('authorization'),
        body,
      })
      const expirations = options.watchExpirations ?? [Date.now() + 6 * day]
      const expiration = expirations[Math.min(watchCalls++, expirations.length - 1)]
      return Response.json({ historyId: '12345', expiration: String(expiration) })
    }
    return new Response(null, { status: 503 })
  }
}

const tick = async (worker: { url: URL }) => {
  const response = await fetch(new URL(cron, worker.url))
  assert.equal(response.status, 200, await response.text())
}

test('the echo endpoint exchanges the code, stores the refresh token and registers the watch', async (t) => {
  const calls: GoogleCall[] = []
  const worker = await startConfiguredWorker(
    googleOutbound({ calls, watchExpirations: [Date.now() + 6 * day] }),
    oauthBindings,
  )
  t.after(() => worker.close())
  const response = await fetch(new URL(echo + '?code=fake-auth-code', worker.url))
  assert.equal(response.status, 200)
  const page = await response.text()
  assert.ok(page.includes('授权完成，Gmail 推送已开通，可以关闭本页'))
  assert.ok(!page.includes('fake-auth-code'))
  assert.ok(!page.includes('fake-refresh-token'))
  assert.ok(!page.includes('fake-access-token'))
  assert.equal(calls.length, 2)
  assert.equal(calls[0].grantType, 'authorization_code')
  assert.equal(calls[1].authorization, 'Bearer fake-access-token')
  assert.deepEqual(JSON.parse(calls[1].body!), { topicName: topic, labelIds: ['INBOX'] })
  // The stored watch is far from expiry, so a scheduled run leaves it alone.
  await tick(worker)
  assert.equal(calls.length, 2)
})

test('the echo endpoint reports the failed step and stores nothing when the token exchange fails', async (t) => {
  const calls: GoogleCall[] = []
  const worker = await startConfiguredWorker(
    googleOutbound({ calls, tokenStatus: 400 }),
    oauthBindings,
  )
  t.after(() => worker.close())
  const response = await fetch(new URL(echo + '?code=bad-code', worker.url))
  assert.equal(response.status, 502)
  const page = await response.text()
  assert.ok(page.includes('换取访问令牌'))
  assert.ok(!page.includes('bad-code'))
  assert.equal(calls.length, 1)
  assert.equal(calls[0].grantType, 'authorization_code')
  // Nothing was stored, so the scheduled renewal has nothing to renew.
  await tick(worker)
  assert.equal(calls.length, 1)
})

test('the echo endpoint reports a missing refresh token without registering a watch', async (t) => {
  const calls: GoogleCall[] = []
  const worker = await startConfiguredWorker(
    googleOutbound({ calls, includeRefreshToken: false }),
    oauthBindings,
  )
  t.after(() => worker.close())
  const response = await fetch(new URL(echo + '?code=fake-auth-code', worker.url))
  assert.equal(response.status, 502)
  const page = await response.text()
  assert.ok(page.includes('获取刷新令牌'))
  assert.equal(calls.length, 1)
})

test('the echo endpoint asks for the Cloudflare secret when it is not configured', async (t) => {
  const calls: GoogleCall[] = []
  const worker = await startConfiguredWorker(googleOutbound({ calls }), {
    GOOGLE_OAUTH_CLIENT_ID: 'fake-client-id',
    GMAIL_PUBSUB_TOPIC: topic,
  })
  t.after(() => worker.close())
  const response = await fetch(new URL(echo + '?code=fake-auth-code', worker.url))
  assert.equal(response.status, 503)
  const page = await response.text()
  assert.ok(page.includes('GOOGLE_OAUTH_CLIENT_SECRET'))
  assert.deepEqual(calls, [])
})

test('a scheduled run renews the watch only when its expiration is near', async (t) => {
  const calls: GoogleCall[] = []
  const worker = await startConfiguredWorker(
    googleOutbound({
      calls,
      watchExpirations: [Date.now() + 60 * 60 * 1000, Date.now() + 6 * day],
    }),
    oauthBindings,
  )
  t.after(() => worker.close())
  const response = await fetch(new URL(echo + '?code=fake-auth-code', worker.url))
  assert.equal(response.status, 200)
  assert.equal(calls.length, 2)
  await tick(worker)
  assert.equal(calls.length, 4)
  assert.equal(calls[2].grantType, 'refresh_token')
  assert.equal(calls[3].authorization, 'Bearer fake-access-token')
  assert.deepEqual(JSON.parse(calls[3].body!), { topicName: topic, labelIds: ['INBOX'] })
  // The renewed watch is far from expiry again, so the next run skips it.
  await tick(worker)
  assert.equal(calls.length, 4)
})

test('a failed token refresh enqueues one rate-limited self-alert', async (t) => {
  const calls: GoogleCall[] = []
  const worker = await startConfiguredWorker(
    googleOutbound({
      calls,
      failRefresh: true,
      watchExpirations: [Date.now() + 60 * 60 * 1000],
    }),
    oauthBindings,
  )
  t.after(() => worker.close())
  const response = await fetch(new URL(echo + '?code=fake-auth-code', worker.url))
  assert.equal(response.status, 200)
  await tick(worker)
  let events = await worker.storedEvents()
  const alerts = events.filter((event) => event.type === 'watch_renewal_failed')
  assert.equal(alerts.length, 1)
  assert.ok(alerts[0].text.includes('invalid_grant'))
  // A second scheduled run inside the 24h window must not alert again.
  await tick(worker)
  events = await worker.storedEvents()
  assert.equal(events.filter((event) => event.type === 'watch_renewal_failed').length, 1)
})
