/**
 * Random password generation.
 *
 * Uses the Web Crypto API (crypto.getRandomValues), never Math.random().
 * Works in browsers and in Node.js 18 or later.
 */

const CHARSETS = {
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/'
};

// Characters that are easy to confuse when read by eye.
const AMBIGUOUS_CHARACTERS = 'Il1O0o|';

const MIN_LENGTH = 1;
const MAX_LENGTH = 256;

function getCrypto() {
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) return crypto;
  return require('node:crypto').webcrypto;
}

/** Returns a uniformly random integer in [0, max), avoiding modulo bias. */
function randomInt(max) {
  const source = getCrypto();
  const limit = Math.floor(0x100000000 / max) * max;
  const buffer = new Uint32Array(1);
  let value;
  do {
    source.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);
  return value % max;
}

/**
 * Generates a random password.
 *
 * @param {object} [options]
 * @param {number} [options.length=20]
 * @param {boolean} [options.lowercase=true]
 * @param {boolean} [options.uppercase=true]
 * @param {boolean} [options.digits=true]
 * @param {boolean} [options.symbols=true]
 * @param {boolean} [options.excludeAmbiguous=false] Skip look-alike characters.
 * @returns {string}
 */
function generatePassword(options = {}) {
  const {
    length = 20,
    lowercase = true,
    uppercase = true,
    digits = true,
    symbols = true,
    excludeAmbiguous = false
  } = options;

  const enabled = [
    [lowercase, CHARSETS.lowercase],
    [uppercase, CHARSETS.uppercase],
    [digits, CHARSETS.digits],
    [symbols, CHARSETS.symbols]
  ]
    .filter(([on]) => on)
    .map(([, chars]) =>
      excludeAmbiguous
        ? [...chars].filter(c => !AMBIGUOUS_CHARACTERS.includes(c)).join('')
        : chars
    );

  if (enabled.length === 0) {
    throw new Error('Choose at least one character type.');
  }
  if (!Number.isInteger(length) || length < Math.max(MIN_LENGTH, enabled.length) || length > MAX_LENGTH) {
    throw new RangeError(`Length must be a whole number between ${enabled.length} and ${MAX_LENGTH}.`);
  }

  // Pick one character from each enabled type so every type is guaranteed to appear.
  const everything = enabled.join('');
  const chars = enabled.map(set => set[randomInt(set.length)]);
  while (chars.length < length) {
    chars.push(everything[randomInt(everything.length)]);
  }

  // Shuffle so the guaranteed characters are not always at the start.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join('');
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { generatePassword };
}
