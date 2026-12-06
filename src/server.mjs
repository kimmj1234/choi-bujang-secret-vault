import { createClient } from '@supabase/supabase-js';
import { createLoginVerifier } from './verify-login.mjs';
import config from '../aleph.config.json' with { type: 'json' };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
let verifier;
let db;

function setup() {
  if (verifier) return;
  const key = process.env.SUPABASE_SECRET_KEY;
  verifier = createLoginVerifier({ config, supabaseSecretKey: key });
  db = createClient(new URL(config.identityProvider.issuer).origin, key, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  });
}

export function isUuid(value) {
  return typeof value === 'string' && UUID.test(value);
}

export function send(response, status, body) {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.status(status).json(body);
}

// Returns the verified identity or answers 401 itself. The user id comes only from the verified token.
export async function authenticate(request, response) {
  try {
    setup();
  } catch (error) {
    console.error('server_setup_failed', error && error.message);
    send(response, 500, { error: 'server_not_configured' });
    return null;
  }
  const who = await verifier(request.headers.authorization);
  if (!who) {
    response.setHeader('WWW-Authenticate', 'Bearer');
    send(response, 401, { error: 'login_required' });
    return null;
  }
  return who;
}

export function database() {
  setup();
  return db;
}

// Validates a note body. With requireAll the title is mandatory.
export function parseNote(input, requireAll) {
  const body = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const out = {};
  if (body.title !== undefined) {
    if (typeof body.title !== 'string' || !body.title.trim() || body.title.length > 200) {
      return { error: 'invalid_title' };
    }
    out.title = body.title.trim();
  } else if (requireAll) {
    return { error: 'invalid_title' };
  }
  if (body.body !== undefined) {
    if (typeof body.body !== 'string' || body.body.length > 5000) return { error: 'invalid_body' };
    out.body = body.body;
  } else if (requireAll) {
    out.body = '';
  }
  if (!requireAll && out.title === undefined && out.body === undefined) return { error: 'empty_update' };
  return out;
}
