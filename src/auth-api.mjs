import { createClient } from '@supabase/supabase-js';
import config from '../aleph.config.json' with { type: 'json' };
import { send } from './server.mjs';

// Login, signup and refresh run on the server so the browser never needs a Supabase key.
export function authHandler(action) {
  return async function handler(request, response) {
    if (request.method !== 'POST') {
      response.setHeader('Allow', 'POST');
      return send(response, 405, { error: 'method_not_allowed' });
    }
    const key = process.env.SUPABASE_PUBLISHABLE_KEY;
    if (!key) return send(response, 500, { error: 'server_not_configured' });
    const input = request.body && typeof request.body === 'object' ? request.body : {};
    const client = createClient(new URL(config.identityProvider.issuer).origin, key, {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    });
    let result;
    if (action === 'refresh') {
      if (typeof input.refresh_token !== 'string' || input.refresh_token.length > 2000) {
        return send(response, 400, { error: 'invalid_request' });
      }
      result = await client.auth.refreshSession({ refresh_token: input.refresh_token });
    } else {
      const { email, password } = input;
      if (typeof email !== 'string' || email.length > 254 || !email.includes('@')
          || typeof password !== 'string' || password.length < 8 || password.length > 72) {
        return send(response, 400, { error: 'invalid_credentials_format' });
      }
      result = action === 'signup'
        ? await client.auth.signUp({ email, password })
        : await client.auth.signInWithPassword({ email, password });
    }
    const { data, error } = result;
    if (error) return send(response, 401, { error: error.message });
    if (!data.session) return send(response, 202, { confirm: true });
    const { access_token, refresh_token, expires_at } = data.session;
    return send(response, 200, { access_token, refresh_token, expires_at, email: data.user?.email ?? null });
  };
}
