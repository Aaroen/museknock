const tokenEndpoint = 'https://oauth2.googleapis.com/token'
const watchEndpoint = 'https://gmail.googleapis.com/gmail/v1/users/me/watch'
const redirectUri = 'https://museknock.aroen11269049.workers.dev/v1/hooks/gmail/oauth/echo'
const renewalWindowMs = 48 * 60 * 60 * 1000

export type GmailState = {
  refreshToken: string
  watchExpiration: number | null
  updatedAt: number
  lastAlertAt?: number
}

export type GmailAlertEvent = { key: string; source: string; type: string; text: string }
export type GmailAlertSink = (event: GmailAlertEvent) => Promise<unknown>

const alertIntervalMs = 24 * 60 * 60 * 1000

export type GmailStateStore = {
  getGmailState(): Promise<{ unavailable: true } | { state: GmailState | null }>
  putGmailState(state: GmailState): Promise<{ unavailable: true } | { saved: true }>
}

type GmailEnv = {
  GOOGLE_OAUTH_CLIENT_ID?: string
  GOOGLE_OAUTH_CLIENT_SECRET?: string
  GMAIL_PUBSUB_TOPIC?: string
}

type TokenResponse = { accessToken: string; refreshToken?: string }
type TokenOutcome = { tokens: TokenResponse } | { error: string }

async function requestToken(
  env: GmailEnv,
  fields: Record<string, string>,
): Promise<TokenOutcome> {
  const clientId = env.GOOGLE_OAUTH_CLIENT_ID
  const clientSecret = env.GOOGLE_OAUTH_CLIENT_SECRET
  if (!clientId || !clientSecret) return { error: 'missing_client_credentials' }
  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...fields, client_id: clientId, client_secret: clientSecret }),
  }).catch(() => null)
  if (!response) return { error: 'network_error' }
  const body = (await response.json().catch(() => null)) as {
    access_token?: unknown
    refresh_token?: unknown
    error?: unknown
  } | null
  if (!response.ok) {
    return {
      error:
        typeof body?.error === 'string' && body.error.length > 0
          ? body.error
          : `http_${response.status}`,
    }
  }
  if (!body || typeof body.access_token !== 'string' || body.access_token.length === 0)
    return { error: 'invalid_token_response' }
  return {
    tokens: {
      accessToken: body.access_token,
      refreshToken:
        typeof body.refresh_token === 'string' && body.refresh_token.length > 0
          ? body.refresh_token
          : undefined,
    },
  }
}

async function registerWatch(env: GmailEnv, accessToken: string): Promise<number | null> {
  const topicName = env.GMAIL_PUBSUB_TOPIC
  if (!topicName) return null
  const response = await fetch(watchEndpoint, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + accessToken, 'Content-Type': 'application/json' },
    body: JSON.stringify({ topicName, labelIds: ['INBOX'] }),
  }).catch(() => null)
  if (!response?.ok) return null
  const body = (await response.json().catch(() => null)) as { expiration?: unknown } | null
  const expiration =
    typeof body?.expiration === 'string' || typeof body?.expiration === 'number'
      ? Number(body.expiration)
      : NaN
  return Number.isFinite(expiration) && expiration > 0 ? expiration : null
}

export type GmailAuthorizationOutcome =
  | { status: 'missing_secret' }
  | { status: 'complete' }
  | { status: 'failed'; step: 'token' | 'refresh_token' | 'storage' | 'watch' }

export async function completeGmailAuthorization(
  env: GmailEnv,
  store: GmailStateStore,
  code: string,
): Promise<GmailAuthorizationOutcome> {
  if (!env.GOOGLE_OAUTH_CLIENT_SECRET) return { status: 'missing_secret' }
  const outcome = await requestToken(env, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
  })
  if ('error' in outcome) return { status: 'failed', step: 'token' }
  const tokens = outcome.tokens
  if (!tokens.refreshToken) return { status: 'failed', step: 'refresh_token' }
  const state: GmailState = {
    refreshToken: tokens.refreshToken,
    watchExpiration: null,
    updatedAt: Date.now(),
  }
  const stored = await store.putGmailState(state)
  if ('unavailable' in stored) return { status: 'failed', step: 'storage' }
  const watchExpiration = await registerWatch(env, tokens.accessToken)
  if (watchExpiration === null) return { status: 'failed', step: 'watch' }
  const updated = await store.putGmailState({ ...state, watchExpiration, updatedAt: Date.now() })
  if ('unavailable' in updated) return { status: 'failed', step: 'storage' }
  return { status: 'complete' }
}

async function alertRenewalFailure(
  store: GmailStateStore,
  state: GmailState,
  notify: GmailAlertSink | undefined,
  detail: string,
): Promise<void> {
  console.warn(`Gmail watch renewal failed: ${detail}.`)
  if (!notify) return
  const now = Date.now()
  if (state.lastAlertAt !== undefined && now - state.lastAlertAt < alertIntervalMs) return
  const receipt = await notify({
    key: `gmail-watch-renewal-failed-${Math.floor(now / alertIntervalMs)}`,
    source: 'gmail',
    type: 'watch_renewal_failed',
    text:
      `重要：Gmail 提醒桥自告警——watch 续期失败（${detail}），` +
      'Gmail 推送可能已中断或即将中断，需要检查并可能重新授权。此告警 24 小时内最多发一次。',
  }).catch(() => null)
  // Only start the 24h silence window once the alert actually entered the
  // delivery queue; a failed enqueue retries on the next scheduled run.
  if (receipt && typeof receipt === 'object' && 'state' in receipt) {
    await store.putGmailState({ ...state, lastAlertAt: now, updatedAt: now })
  }
}

export async function renewGmailWatch(
  env: GmailEnv,
  store: GmailStateStore,
  notify?: GmailAlertSink,
): Promise<void> {
  try {
    const stored = await store.getGmailState()
    if ('unavailable' in stored || stored.state === null) return
    const state = stored.state
    if (state.watchExpiration !== null && state.watchExpiration - Date.now() >= renewalWindowMs)
      return
    const outcome = await requestToken(env, {
      grant_type: 'refresh_token',
      refresh_token: state.refreshToken,
    })
    if ('error' in outcome) {
      await alertRenewalFailure(store, state, notify, `token 刷新失败 ${outcome.error}`)
      return
    }
    const tokens = outcome.tokens
    const watchExpiration = await registerWatch(env, tokens.accessToken)
    if (watchExpiration === null) {
      await alertRenewalFailure(store, state, notify, 'watch 注册失败')
      return
    }
    await store.putGmailState({
      ...state,
      refreshToken: tokens.refreshToken ?? state.refreshToken,
      watchExpiration,
      updatedAt: Date.now(),
    })
  } catch (error) {
    console.warn('Gmail watch renewal failed.', error)
  }
}
