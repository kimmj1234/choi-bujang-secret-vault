import { authenticate, database, send, isUuid, parseNote } from '../../src/server.mjs';

export default async function handler(request, response) {
  const who = await authenticate(request, response);
  if (!who) return;
  const db = database();
  if (request.method === 'GET') {
    const { data, error } = await db.from('notes').select('id,title,body')
      .eq('owner_id', who.userId).order('created_at');
    if (error) return send(response, 500, { error: 'storage_error' });
    return send(response, 200, data);
  }
  if (request.method === 'POST') {
    const note = parseNote(request.body, true);
    if (note.error) return send(response, 400, { error: note.error });
    const id = request.body?.id;
    if (id !== undefined && !isUuid(id)) return send(response, 400, { error: 'invalid_id' });
    const row = { owner_id: who.userId, title: note.title, body: note.body };
    if (id) row.id = id;
    const { data, error } = await db.from('notes').insert(row).select('id').single();
    if (error) return send(response, error.code === '23505' ? 409 : 500, { error: 'storage_error' });
    return send(response, 201, { id: data.id });
  }
  response.setHeader('Allow', 'GET, POST');
  return send(response, 405, { error: 'method_not_allowed' });
}
