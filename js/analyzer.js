/**
 * Password strength analysis.
 *
 * Everything runs locally: passwords are never sent over the network or stored.
 * The score is a heuristic estimate, not a guarantee of safety.
 */

// Assumed guessing speed for an offline attack on a fast, unsalted hash.
const GUESSES_PER_SECOND = 1e10;

const SECONDS_PER_YEAR = 31557600;

// A small sample of very common passwords. Real breach lists are much longer.
const COMMON_PASSWORDS = new Set([
  '123456', '12345678', '123456789', '1234567890', '111111', '000000',
  'password', 'password1', 'password123', 'passw0rd', 'qwerty', 'qwerty123',
  'qwertyuiop', '1q2w3e4r', 'qazwsx', 'abc123', 'iloveyou', 'admin', 'root',
  'toor', 'welcome', 'letmein', 'login', 'guest', 'test', 'default', 'changeme',
  'monkey', 'dragon', 'master', 'sunshine', 'princess', 'football', 'baseball',
  'shadow', 'superman', 'batman', 'starwars', 'trustno1', 'hunter', 'freedom',
  'michael', 'jordan', 'ninja', 'secret', 'computer', 'hello', 'flower'
]);

// Size of each character class, used to estimate the search space.
const CHARACTER_CLASSES = [
  { pattern: /[a-z]/, size: 26 },
  { pattern: /[A-Z]/, size: 26 },
  { pattern: /[0-9]/, size: 10 },
  { pattern: /[^a-zA-Z0-9]/, size: 33 } // punctuation and space
];

const KEYBOARD_ROWS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

/** True if the password, or a close variant of it, is on the common list. */
function isCommonPassword(password) {
  const lower = password.toLowerCase();

  // Undo common symbol-for-letter swaps, e.g. p@ssw0rd -> password
  const unswapped = lower
    .replace(/[@4]/g, 'a')
    .replace(/3/g, 'e')
    .replace(/[1|]/g, 'i')
    .replace(/0/g, 'o')
    .replace(/[$5]/g, 's')
    .replace(/7/g, 't');

  return [lower, unswapped].some(form =>
    COMMON_PASSWORDS.has(form) ||
    // Ignore trailing digits and symbols, e.g. password123! -> password
    COMMON_PASSWORDS.has(form.replace(/[^a-z]+$/, ''))
  );
}

/** True if the password has three or more of the same character in a row. */
function hasRepeatedCharacters(password) {
  return /(.)\1{2,}/.test(password);
}

/** True if the password has a run of consecutive letters or digits, such as abc or 987. */
function hasSequence(password, minRun = 3) {
  const lower = password.toLowerCase();
  let run = 1;
  let previousStep = 0;

  for (let i = 1; i < lower.length; i++) {
    const step = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    if (step === previousStep && (step === 1 || step === -1)) {
      run++;
    } else if (step === 1 || step === -1) {
      run = 2;
    } else {
      run = 1;
    }
    if (run >= minRun) return true;
    previousStep = step;
  }
  return false;
}

/** True if the password contains a keyboard walk such as qwer or asdf. */
function hasKeyboardRun(password, length = 4) {
  const lower = password.toLowerCase();

  return KEYBOARD_ROWS.some(row => {
    const backward = [...row].reverse().join('');
    return [row, backward].some(sequence => {
      for (let i = 0; i + length <= sequence.length; i++) {
        if (lower.includes(sequence.slice(i, i + length))) return true;
      }
      return false;
    });
  });
}

/** Estimated bits of entropy: length multiplied by log2 of the character pool. */
function estimateEntropy(password) {
  if (!password) return 0;
  const poolSize = CHARACTER_CLASSES.reduce(
    (size, cls) => (cls.pattern.test(password) ? size + cls.size : size),
    0
  );
  return password.length * Math.log2(poolSize);
}

function scoreFromEntropy(bits) {
  if (bits < 28) return 0;
  if (bits < 40) return 1;
  if (bits < 60) return 2;
  if (bits < 80) return 3;
  return 4;
}

/** Turns a number of seconds into a short phrase such as "about 2 hours". */
function formatDuration(seconds) {
  if (seconds < 1) return 'instantly';
  if (seconds >= SECONDS_PER_YEAR * 1e6) return 'more than a million years';

  const units = [
    ['year', SECONDS_PER_YEAR],
    ['day', 86400],
    ['hour', 3600],
    ['minute', 60],
    ['second', 1]
  ];

  for (const [name, size] of units) {
    if (seconds >= size) {
      const count = Math.round(seconds / size);
      return `about ${count} ${name}${count === 1 ? '' : 's'}`;
    }
  }
  return 'instantly';
}

/**
 * Analyzes a password and returns a score from 0 (very weak) to 4 (very strong),
 * the individual checks, and plain-language suggestions.
 */
function analyzePassword(password = '') {
  const checks = {
    length8: password.length >= 8,
    length12: password.length >= 12,
    lowercase: /[a-z]/.test(password),
    uppercase: /[A-Z]/.test(password),
    digit: /[0-9]/.test(password),
    symbol: /[^a-zA-Z0-9]/.test(password)
  };

  const common = isCommonPassword(password);
  const repeats = hasRepeatedCharacters(password);
  const sequence = hasSequence(password);
  const keyboard = hasKeyboardRun(password);

  // Patterns shrink the effective search space, so each one scales the estimate down.
  let entropy = estimateEntropy(password);
  if (repeats) entropy *= 0.5;
  if (sequence) entropy *= 0.6;
  if (keyboard) entropy *= 0.6;
  if (common) entropy = Math.min(entropy, 10);

  const score = scoreFromEntropy(entropy);

  const feedback = [];
  if (common) {
    feedback.push('This password appears on lists of common passwords. Choose one that is unique to you.');
  }
  if (!checks.length12) {
    feedback.push('Use at least 12 characters. Longer passwords are much harder to guess.');
  }
  if (score < 3) {
    if (!checks.lowercase) feedback.push('Add a lowercase letter.');
    if (!checks.uppercase) feedback.push('Add an uppercase letter.');
    if (!checks.digit) feedback.push('Add a number.');
    if (!checks.symbol) feedback.push('Add a symbol, such as ! or #.');
  }
  if (repeats) feedback.push('Avoid repeating the same character three or more times in a row.');
  if (sequence) feedback.push('Avoid runs of consecutive letters or numbers, such as abc or 789.');
  if (keyboard) feedback.push('Avoid keyboard patterns, such as qwer or asdf.');
  if (feedback.length === 0) {
    feedback.push('Looks strong. Keep it in a password manager so you do not have to remember it.');
  }

  return {
    score,
    label: LABELS[score],
    entropy: Math.round(entropy * 10) / 10,
    crackTime: formatDuration(Math.pow(2, entropy) / GUESSES_PER_SECOND),
    checks,
    feedback
  };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    analyzePassword,
    isCommonPassword,
    hasSequence,
    hasKeyboardRun,
    estimateEntropy,
    formatDuration
  };
}
