/*
 * utils/errors.js
 * ------------------------------------------------------------
 * GIVEN: small helpers for errors.
 *
 * notImplemented() is used inside every TODO function. When a route calls a
 * function you have not written yet, the server answers
 *   501 Not Implemented  { "error": "<name> is not implemented yet" }
 * instead of crashing. When you implement the function, delete the call.
 */

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function notImplemented(name) {
  throw new HttpError(501, `${name} is not implemented yet`);
}

module.exports = { HttpError, notImplemented };
