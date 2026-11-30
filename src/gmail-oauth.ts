const tokenEndpoint = 'https://oauth2.googleapis.com/token'
const watchEndpoint = 'https://gmail.googleapis.com/gmail/v1/users/me/watch'
const redirectUri = 'https://museknock.aroen11269049.workers.dev/v1/hooks/gmail/oauth/echo'
const renewalWindowMs = 48 * 60 * 60 * 1000

export type GmailState = {
  refreshToken: string
  watchExpiration: number | null
  updatedAt: number
}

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

async function requestToken(
  env: GmailEnv,
  fields: Record<string, string>,
): Promise<TokenResponse | null> {
  const clientId = env.GOOGLE_OAUTH_CLIENT_ID
  const clientSecret = env.GOOGLE_OAUTH_CLIENT_SECRET
  if (!clientId || !clientSecret) return null
  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ ...fields, client_id: clientId, client_secret: clientSecret }),
  }).catch(() => null)
  if (!response?.ok) return null
  const body = (await response.json().catch(() => null)) as {
    access_token?: unknown
    refresh_token?: unknown
  } | null
  if (!body || typeof body.access_token !== 'string' || body.access_token.length === 0) return null
  return {
    accessToken: body.access_token,
    refreshToken:
      typeof body.refresh_token === 'string' && body.refresh_token.length > 0
        ? body.refresh_token
        : undefined,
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
  const tokens = await requestToken(env, {
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
  })
  if (!tokens) return { status: 'failed', step: 'token' }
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

export async function renewGmailWatch(env: GmailEnv, store: GmailStateStore): Promise<void> {
  try {
    const stored = await store.getGmailState()
    if ('unavailable' in stored || stored.state === null) return
    const state = stored.state
    if (state.watchExpiration !== null && state.watchExpiration - Date.now() >= renewalWindowMs)
      return
    const tokens = await requestToken(env, {
      grant_type: 'refresh_token',
      refresh_token: state.refreshToken,
    })
    if (!tokens) {
      console.warn('Gmail watch renewal skipped: the token refresh failed.')
      return
    }
    const watchExpiration = await registerWatch(env, tokens.accessToken)
    if (watchExpiration === null) {
      console.warn('Gmail watch renewal skipped: the watch registration failed.')
      return
    }
    await store.putGmailState({
      refreshToken: tokens.refreshToken ?? state.refreshToken,
      watchExpiration,
      updatedAt: Date.now(),
    })
  } catch (error) {
    console.warn('Gmail watch renewal failed.', error)
  }
}
