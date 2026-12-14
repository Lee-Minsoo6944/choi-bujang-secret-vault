import { handleStatus } from '../src/status.mjs';

export default function handler(request, response) {
  return handleStatus(request, response);
}
