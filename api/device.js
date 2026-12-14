import { handleDevice } from '../src/device-status.mjs';

export default function handler(request, response) {
  return handleDevice(request, response);
}
