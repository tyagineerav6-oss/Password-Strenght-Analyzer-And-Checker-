const { test } = require('node:test');
const assert = require('node:assert/strict');
const {
  analyzePassword,
  isCommonPassword,
  hasSequence,
  hasKeyboardRun,
  formatDuration
} = require('../js/analyzer.js');
const { generatePassword } = require('../js/generator.js');

test('common passwords are rated very weak', () => {
  for (const password of ['password', 'Password', '123456', 'qwerty']) {
    assert.equal(analyzePassword(password).score, 0, password);
  }
});

test('common passwords are caught behind simple substitutions', () => {
  assert.equal(isCommonPassword('P@ssw0rd!'), true);
  assert.equal(isCommonPassword('Guest2026!'), true);
  assert.equal(isCommonPassword('correct-horse-battery'), false);
});

test('long, varied passwords score as strong', () => {
  assert.equal(analyzePassword('V7#qLp2!xR9&tW').score, 4);
  assert.ok(analyzePassword('correct horse battery staple').score >= 3);
});

test('repeats, sequences and keyboard walks lower the score', () => {
  assert.ok(analyzePassword('aaaaaaaaaaaa').score <= 1);
  assert.ok(analyzePassword('abcdefghijkl').score <= 1);
  assert.ok(analyzePassword('qwertyuiopas').score <= 1);
});

test('sequence detection', () => {
  assert.equal(hasSequence('abc'), true);
  assert.equal(hasSequence('xyz987'), true);
  assert.equal(hasSequence('a1b2c3'), false);
  assert.equal(hasSequence('ace'), false);
});

test('keyboard walk detection', () => {
  assert.equal(hasKeyboardRun('my qwer pw'), true);
  assert.equal(hasKeyboardRun('zebra'), false);
});

test('durations are formatted for people', () => {
  assert.equal(formatDuration(0.2), 'instantly');
  assert.equal(formatDuration(1), 'about 1 second');
  assert.equal(formatDuration(120), 'about 2 minutes');
  assert.equal(formatDuration(7200), 'about 2 hours');
});

test('generated passwords have the requested length and character types', () => {
  const password = generatePassword({ length: 24 });
  assert.equal(password.length, 24);
  assert.match(password, /[a-z]/);
  assert.match(password, /[A-Z]/);
  assert.match(password, /[0-9]/);
  assert.match(password, /[!@#$%^&*()\-_=+\[\]{};:,.?\/]/);
});

test('look-alike characters can be left out', () => {
  const password = generatePassword({ length: 256, excludeAmbiguous: true });
  assert.doesNotMatch(password, /[Il1O0o|]/);
});

test('at least one character type is required', () => {
  assert.throws(
    () => generatePassword({ lowercase: false, uppercase: false, digits: false, symbols: false }),
    /at least one character type/i
  );
});

test('generated passwords are unique and rate as strong', () => {
  assert.notEqual(generatePassword(), generatePassword());
  assert.ok(analyzePassword(generatePassword({ length: 16 })).score >= 3);
});
