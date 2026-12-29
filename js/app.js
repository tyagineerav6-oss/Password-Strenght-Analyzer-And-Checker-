/**
 * Wires the page to the analyzer and generator.
 * Passwords stay in memory on this page only. Nothing is stored or sent.
 */
(function () {
  'use strict';

  // Analyzer elements
  const analyzer = document.getElementById('analyzer');
  const input = document.getElementById('password-input');
  const toggleButton = document.getElementById('toggle-visibility');
  const segments = Array.from(document.querySelectorAll('.meter__segment'));
  const verdict = document.getElementById('verdict');
  const entropyOut = document.getElementById('entropy');
  const crackOut = document.getElementById('crack-time');
  const checkItems = Array.from(document.querySelectorAll('[data-check]'));
  const feedbackList = document.getElementById('feedback');

  // Generator elements
  const lengthInput = document.getElementById('length');
  const lengthValue = document.getElementById('length-value');
  const generateButton = document.getElementById('generate');
  const copyButton = document.getElementById('copy');
  const output = document.getElementById('generated');
  const outputStrength = document.getElementById('generated-strength');
  const generatorStatus = document.getElementById('generator-status');

  const optionIds = {
    lowercase: 'opt-lower',
    uppercase: 'opt-upper',
    digits: 'opt-digits',
    symbols: 'opt-symbols',
    excludeAmbiguous: 'opt-ambiguous'
  };

  function showAnalysis(password) {
    if (!password) {
      analyzer.dataset.level = 'none';
      verdict.textContent = 'Type a password to see how strong it is.';
      entropyOut.textContent = '–';
      crackOut.textContent = '–';
      segments.forEach(segment => segment.classList.remove('is-lit'));
      checkItems.forEach(item => item.classList.remove('is-met'));
      feedbackList.replaceChildren();
      return;
    }

    const result = analyzePassword(password);
    analyzer.dataset.level = String(result.score);
    verdict.textContent = result.label;
    entropyOut.textContent = `${result.entropy} bits`;
    crackOut.textContent = result.crackTime;

    segments.forEach((segment, i) => segment.classList.toggle('is-lit', i <= result.score));
    checkItems.forEach(item => item.classList.toggle('is-met', Boolean(result.checks[item.dataset.check])));

    feedbackList.replaceChildren(...result.feedback.map(text => {
      const li = document.createElement('li');
      li.textContent = text;
      return li;
    }));
  }

  function readOptions() {
    const options = { length: Number(lengthInput.value) };
    for (const [key, id] of Object.entries(optionIds)) {
      options[key] = document.getElementById(id).checked;
    }
    return options;
  }

  function generate() {
    try {
      const password = generatePassword(readOptions());
      const result = analyzePassword(password);
      output.value = password;
      outputStrength.textContent = `Strength: ${result.label.toLowerCase()}, ${result.entropy} bits`;
      generatorStatus.textContent = '';
    } catch (error) {
      output.value = '';
      outputStrength.textContent = '';
      generatorStatus.textContent = error.message;
    }
  }

  async function copyOutput() {
    if (!output.value) return;
    try {
      await navigator.clipboard.writeText(output.value);
      generatorStatus.textContent = 'Copied to the clipboard.';
    } catch (error) {
      output.select();
      generatorStatus.textContent = 'Copying is blocked here. The password is selected, so copy it manually.';
    }
  }

  input.addEventListener('input', () => showAnalysis(input.value));

  toggleButton.addEventListener('click', () => {
    const revealed = input.type === 'text';
    input.type = revealed ? 'password' : 'text';
    toggleButton.textContent = revealed ? 'Show' : 'Hide';
  });

  lengthInput.addEventListener('input', () => {
    lengthValue.textContent = lengthInput.value;
  });

  generateButton.addEventListener('click', generate);
  copyButton.addEventListener('click', copyOutput);

  // Initial state
  showAnalysis('');
  lengthValue.textContent = lengthInput.value;
  generate();
})();
