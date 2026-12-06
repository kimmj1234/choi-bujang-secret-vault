import { authenticate, database, send, isUuid, parseNote } from '../../src/server.mjs';

export default async function handler(request, response) {
  const who = await authenticate(request, response);
  if (!who) return;
  const id = request.query?.id;
  if (!isUuid(id)) return send(response, 404, { error: 'not_found' });
  const db = database();
  // Every query is filtered by the verified owner, so another user's note looks like it does not exist.
  if (request.method === 'GET') {
    const { data, error } = await db.from('notes').select('id,title,body')
      .eq('id', id).eq('owner_id', who.userId).maybeSingle();
    if (error) return send(response, 500, { error: 'storage_error' });
    if (!data) return send(response, 404, { error: 'not_found' });
    return send(response, 200, data);
  }
  if (request.method === 'PUT') {
    const note = parseNote(request.body, false);
    if (note.error) return send(response, 400, { error: note.error });
    const { data, error } = await db.from('notes').update(note)
      .eq('id', id).eq('owner_id', who.userId).select('id,title,body').maybeSingle();
    if (error) return send(response, 500, { error: 'storage_error' });
    if (!data) return send(response, 404, { error: 'not_found' });
    return send(response, 200, data);
  }
  if (request.method === 'DELETE') {
    const { data, error } = await db.from('notes').delete()
      .eq('id', id).eq('owner_id', who.userId).select('id').maybeSingle();
    if (error) return send(response, 500, { error: 'storage_error' });
    if (!data) return send(response, 404, { error: 'not_found' });
    return send(response, 200, { id: data.id });
  }
  response.setHeader('Allow', 'GET, PUT, DELETE');
  return send(response, 405, { error: 'method_not_allowed' });
}
