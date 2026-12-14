import { handleRestore } from '../src/restore.mjs';

export default function handler(request, response) {
  return handleRestore(request, response);
}
