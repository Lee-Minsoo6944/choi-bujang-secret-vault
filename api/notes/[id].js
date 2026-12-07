import { handleNotes } from '../../src/notes-api.mjs';

export default function handler(request, response) {
  const id = Array.isArray(request.query.id) ? request.query.id[0] : request.query.id;
  return handleNotes(request, response, id);
}
