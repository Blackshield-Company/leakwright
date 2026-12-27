# Changelog

## 1.1.0 - unreleased

- New rules: OpenAI, Anthropic, Google, GitLab, npm, PyPI, Hugging Face, SendGrid, Azure storage, Telegram, Slack and Discord webhooks, Stripe webhook secrets, passwords in URLs, and `Authorization` headers.
- Unquoted secrets in `.env`, YAML and other config files are found, and so are quoted passwords from 8 characters.
- Fewer false alarms: templates, code references, URLs, sentences and placeholders are skipped.
- Directory scans include `.github` and UTF-16 files. The size limit is 10 MiB, and a skipped file gives a warning.
- History scans include merge commits and commit messages.
- The pre-commit hook runs before an existing hook, and a hook that is not a shell script is left alone.
- Reports show less of each secret.
- A JSON Web Token rule that was very slow on some input is fixed.

## 1.0.0 - 2026-10-12

- Initial release of Leakwright.
- Scan a directory, staged changes (`git diff --cached`), or full git history (`git log -p --all`).
- Built-in JSON rules for AWS keys, GitHub tokens, Slack tokens, private keys, JWTs, Stripe keys, Discord tokens, and generic high-entropy assignments.
- Allowlist file (`.leakwrightignore`) and inline `leakwright:allow` comments.
- Text, JSON, and SARIF reports with secrets redacted.
- Non-zero exit status when findings are present.
- Pre-commit hook installer.
