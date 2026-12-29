# Password Strength Analyzer and Generator

A small, dependency-free web app that scores how strong a password is and generates random passwords. Everything runs in your browser. Nothing you type is sent anywhere or stored.

## Features

- Live strength meter that updates as you type
- Estimated strength in bits and an offline guessing-time estimate
- Checklist of requirements, with plain-language suggestions
- Detects common passwords (including simple swaps like `p@ssw0rd`), repeated characters, number and letter sequences, and keyboard walks such as `qwer`
- Random password generator using `crypto.getRandomValues`, with no modulo bias
- Options for length (8 to 64), character types, and skipping look-alike characters such as `0`, `O`, `1`, `l` and `I`
- One-click copy to the clipboard
- No frameworks, no build step, no tracking

## Getting started

Clone the repository and open `index.html` in any modern browser.

```bash
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer
```

## Running the tests

The tests use Node's built-in test runner and need Node.js 18 or later.

```bash
npm test
```

## Deploying with GitHub Pages

1. Push the repository to GitHub.
2. Go to **Settings → Pages**.
3. Under **Build and deployment**, choose **Deploy from a branch**, select `main`, and keep the folder as `/ (root)`.
4. After a minute or two, the site is available at `https://<your-username>.github.io/password-strength-analyzer/`.

## How the strength score works

The estimate is `length × log2(pool size)`, where the pool is the set of character types the password uses: 26 lowercase letters, 26 uppercase, 10 digits and 33 symbols. The result is then reduced for patterns:

- repeated characters (three or more in a row) halve the estimate
- sequences such as `abc` or `789` and keyboard walks such as `qwer` each cut it to 60%
- passwords on the common list are capped at 10 bits

Scores map to bands: under 28 bits is very weak, 28 to 39 is weak, 40 to 59 is fair, 60 to 79 is strong, and 80 or more is very strong.

### Limitations

The analyzer does not check breach databases, and it does not recognise ordinary dictionary words or phrases. A password such as `Tr0ub4dor&3` will score higher than it deserves. Treat the result as a guide, not a guarantee. For real protection, use a password manager to generate and store a unique password for every account, and turn on two-factor authentication where it is offered.

## Project structure

```
password-strength-analyzer/
├── index.html          Page layout
├── css/style.css       Styling
├── js/analyzer.js      Strength scoring (pure logic)
├── js/generator.js     Random password generation (pure logic)
├── js/app.js           Connects the page to the logic
├── tests/core.test.js  Unit tests
├── package.json
├── LICENSE
└── README.md
```

## Privacy

Passwords are analysed and generated in the page's memory and are never sent over the network or written to storage. The only external request the page makes is to Google Fonts for its typefaces.

## License

Released under the [MIT License](LICENSE).
