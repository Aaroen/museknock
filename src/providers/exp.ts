import { HTTPException } from 'hono/http-exception'
import { timingSafeEqual } from 'hono/utils/buffer'
import { z } from 'zod'
import { parseJson, type ProviderDelivery } from '../provider.ts'
import type { WorkerEnv } from '../webhook.ts'

// Edge-triggered experiment progress events from the watcher on HUBU008.
// The watcher POSTs one JSON event per state transition (an experiment item
// finished, the queue stopped on error, the queue completed, a stall is
// suspected, a new queue started, or a one-off channel test). Authentication
// is a shared secret in the X-Exp-Secret header, stored as the Worker secret
// EXP_HOOK_SECRET. Events are delivered to the registered side chat with
// source "exp", where the standing rule verifies and alerts.

const eventBody = z.object({
  kind: z.enum(['item_done', 'queue_stopped', 'queue_done', 'queue_started', 'stall', 'test']),
  queue: z.string().min(1).max(128),
  items_done: z.number().int().min(0).max(100000),
  items_total: z.number().int().min(0).max(100000),
  items_started: z.number().int().min(0).max(100000).optional(),
  current_run: z.string().min(1).max(256).optional(),
  iter: z.string().min(1).max(64).optional(),
  detail: z.string().max(512).optional(),
  event_id: z.string().min(1).max(128),
  ts: z.string().min(1).max(64).optional(),
})

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('')
}

export async function exp(
  request: Request,
  env: WorkerEnv['Bindings'],
): Promise<ProviderDelivery> {
  const secret = env.EXP_HOOK_SECRET
  if (!secret) throw new HTTPException(503, { message: 'EXP_HOOK_SECRET is not configured' })
  const presented = request.headers.get('X-Exp-Secret') ?? ''
  if (!(await timingSafeEqual(presented, secret))) {
    throw new HTTPException(401, { message: 'Invalid exp hook secret' })
  }
  const parsed = eventBody.safeParse(parseJson(await request.arrayBuffer()))
  if (!parsed.success) throw new HTTPException(400, { message: 'Invalid exp event' })
  const data = parsed.data
  const key = /^[!-~]{1,128}$/.test(data.event_id) ? data.event_id : await sha256Hex(data.event_id)
  return {
    events: [{ key, type: 'message', text: JSON.stringify(data) }],
    response: new Response(null),
  }
}
