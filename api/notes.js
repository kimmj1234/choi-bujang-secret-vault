// Server-side notes API. Notes live only in the learning DB (Supabase), never in the repo or static files.
export default async function handler(_request, response) {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  const url = process.env.SUPABASE_URL;
  const key = process.env.SUPABASE_SECRET_KEY;
  if (!url || !key) {
    response.status(200).json({ notes: [] });
    return;
  }
  try {
    const upstream = await fetch(url + '/rest/v1/notes?select=title,content', {
      headers: { apikey: key, Authorization: 'Bearer ' + key },
    });
    const notes = upstream.ok ? await upstream.json() : [];
    response.status(200).json({ notes });
  } catch {
    response.status(200).json({ notes: [] });
  }
}
