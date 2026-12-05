/*
 * utils/validate.js
 * ------------------------------------------------------------
 * Small input checks shared by several routes.
 */

// The largest number a PostgreSQL INTEGER (SERIAL) column can hold.
const MAX_ID = 2147483647;

/*
 * Turn the text from a URL (for example "15") into a database id.
 * Returns the number, or null if it is not a positive whole number.
 * The regular expression refuses "abc", "-1", "1.5", "1e3" and "0".
 */
function parseId(text) {
  if (!/^[1-9][0-9]*$/.test(String(text))) return null;
  const id = Number(text);
  return id <= MAX_ID ? id : null;
}

module.exports = { parseId };
