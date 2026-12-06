// Notes are held in a server-side environment variable (NOTES_JSON), never in the repo or static files.
export default function handler(_request, response) {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  let notes = [];
  try {
    const parsed = JSON.parse(process.env.NOTES_JSON || '[]');
    if (Array.isArray(parsed)) notes = parsed;
  } catch {
    notes = [];
  }
  response.status(200).json({ notes });
}
