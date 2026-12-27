# Leakwright

Leakwright is a command-line secrets scanner for source trees and git repositories. It looks for credentials and other sensitive strings in a directory, in staged changes, or across git history, and reports them without printing the raw secret.

Author: synthalorian

## Features

- Directory scan, staged scan (`git diff --cached`), and full history scan (`git log -p --all`, with merge commits and commit messages)
- JSON rules file (no TOML) with built-in detectors for:
  - AWS access key IDs and secret access keys
  - GitHub tokens
  - Slack tokens
  - Private key headers
  - JSON Web Tokens
  - Stripe live and test secret keys
  - Discord tokens
  - OpenAI, Anthropic, Google, Hugging Face and SendGrid API keys
  - GitLab, npm, PyPI and Telegram tokens, and Azure storage keys
  - Slack and Discord webhooks, and Stripe webhook secrets
  - Passwords inside URLs and credentials in `Authorization` headers
  - Generic assignments, quoted anywhere or unquoted in config files, whose values meet a Shannon entropy threshold (default 3.5, lower for short values)
- Allowlist file (`.leakwrightignore`) and inline `leakwright:allow` comments
- Text, JSON, and SARIF 2.1.0 output
- Secrets redacted in every report format
- Exit status 1 when findings are present
- Pre-commit hook installer

Generic high-entropy findings are omitted when a more specific rule already covers the same span.

## Install

From a checkout, without installing:

```sh
python3 -m leakwright scan .
```

Install the console script into the current environment (requires setuptools, pulled in by pip as a build dependency):

```sh
python3 -m pip install .
```

After installation the `leakwright` command is available on `PATH`.

## Usage examples

Scan the working tree:

```sh
leakwright scan .
leakwright scan ./src
```

Scan one file:

```sh
leakwright scan .env
```

Scan staged changes (what a commit is about to record):

```sh
leakwright scan --staged
leakwright scan --staged /path/to/repo
```

Scan full git history on every branch:

```sh
leakwright scan --history
leakwright scan --history --format sarif -o results.sarif
```

JSON report:

```sh
leakwright scan . --format json -o report.json
```

Use a custom rules file, or raise the entropy threshold to cut generic noise:

```sh
leakwright scan . --rules ./rules.json
leakwright scan . --entropy-threshold 4.5
leakwright scan . --no-entropy
```

Print the version:

```sh
leakwright version
```

### Exit status

| Code | Meaning |
| --- | --- |
| 0 | No findings |
| 1 | One or more findings |
| 2 | Usage or runtime error |

Text reports go to stdout. JSON and SARIF documents go to stdout as well, with a one-line summary on stderr so the document stays valid. Use `-o` to write the report to a file. `--quiet` suppresses the report; the exit status is unchanged.

Example text line (the match is redacted):

```text
src/app.py:14:12: aws-access-key-id: AWS access key ID [high] match=AKIA****************
leakwright: 1 finding
```

History findings include `commit=` with the introducing commit. A finding in a commit message has the path `COMMIT_MESSAGE`.

### Redaction

Reports never include the raw secret. Values under 16 characters are fully masked. Longer values keep the first four characters, and from 32 characters also the last four. Multi-line values, including private-key blocks, are replaced with a short redacted marker. SARIF results omit source snippets.

### Rules

Built-in rules live in `leakwright/data/rules.json`. Pass `--rules` to replace them with another JSON file. The file is an object with a `rules` array (a bare array is also accepted). Each rule has `id`, `description`, `regex`, and `severity` (`high`, `medium`, or `low`). Optional fields:

- `secret_group`: capture group that is the secret (default: the whole match)
- `entropy`: minimum Shannon entropy of the captured value; the rule is skipped below the threshold
- `keywords`: case-insensitive prefilter; the regex runs only if one keyword appears in the file
- `exclude_paths`: path globs where the rule does not run
- `mixed`: with `entropy`, skip values that are letters only
- `skip_placeholders`: skip templates, plain words and other placeholders (rules with `entropy` always do)

Shannon entropy is the usual information-theory measure over character frequencies. The built-in generic rule uses 3.5. Override it with `--entropy-threshold`. `--no-entropy` disables rules that declare an entropy threshold. The generic rules look for assignments to names such as `password`, `secret`, `token`, `api_key`, and `client_secret`. Unquoted values are checked in config files such as `.env` and YAML, but not in source code, where they are usually expressions.

### Allowlist

If `--allowlist` is omitted, Leakwright loads `.leakwrightignore` from the scan directory (or the git toplevel for `--staged` and `--history`) when that file exists.

```text
# full-line comments and blank lines are ignored

# path globs, relative to the scan root; a pattern with no slash matches anywhere
path:vendor/**
*.min.js

# drop a rule everywhere
rule:generic-high-entropy

# drop a rule under a path
rule:aws-access-key-id path:legacy/**

# Python regular expression matched against the secret or the line
regex:^PLACEHOLDER-
```

A line without a `path:`, `regex:`, or `rule:` prefix is treated as a path glob. `**` matches across directories. `*` and `?` do not cross `/`.

Inline suppression must sit on the same line as the finding (or on a line covered by a multi-line match):

```text
token = "placeholder"  # leakwright:allow
token = "placeholder"  # leakwright:allow github-token
token = "placeholder"  # leakwright:allow github-token,slack-token
```

`leakwright:allow` with no ids suppresses every rule on that line.

Directory scans skip VCS directories, virtual environments, `node_modules`, caches, common binary extensions, and files containing NUL bytes. Files larger than 10 MiB (`--max-bytes`) are skipped with a warning on stderr. Gitignored files such as `.env` are still scanned, because those are a common place for secrets that have not been committed yet. Staged and history scans read added lines from git diffs, not the working tree.

### What it does not catch

No scanner finds everything. Leakwright misses weak passwords made of one plain word, unquoted passwords made of letters only, passwords passed as command-line options (`--password ...`), values in XML elements, encoded or split secrets, and files that git treats as binary in staged and history scans. If it finds a real key, revoke the key: removing it from the file is not enough.

### Pre-commit hook

```sh
leakwright install-hook
leakwright install-hook /path/to/repo
leakwright install-hook --force
```

The hook runs `leakwright scan --staged` and aborts the commit when the exit status is non-zero. If a shell `pre-commit` hook already exists, the leakwright block is put at its top, so it runs even if that hook exits early. A hook in another language is left alone and the install stops with an error. A second install is a no-op. `--force` replaces the hook file. Delete the hook, or remove the `# leakwright-hook` block, to uninstall.

On Git for Windows the hook runs under the Git Bash `sh`, which is what Git uses for hooks.

## Building

Create a source archive (Linux, macOS, or Git Bash):

```sh
make dist
```

The archive is written to `dist/leakwright-1.1.0.tar.gz`. It is a convenience bundle of the tree, not a PyPI upload. To build a wheel, install setuptools and use your usual pep517 builder (`python3 -m build` or `python3 -m pip install .`).

## Testing

Tests use the Python standard library only. They do not need a package install and they do not use the network. Fake secrets in tests are built at runtime by string concatenation so this repository does not contain realistic tokens.

```sh
make test
```

or:

```sh
python3 -m unittest discover -s tests -v
```

## Linux and Windows notes

Linux and other POSIX systems: Python 3.10 or newer and `git` on `PATH` for `--staged`, `--history`, and `install-hook`. `make test` runs the suite. Directory scans and reports use forward slashes.

Windows: install Python 3.10+ and Git for Windows. From `cmd` or PowerShell:

```sh
python -m unittest discover -s tests -v
python -m leakwright scan .
```

Staged scans, history scans, and the pre-commit hook need `git.exe`. Git runs hook scripts with its bundled `sh`, not with `cmd.exe`. If `make` is unavailable, run the `python -m unittest` command above instead of `make test`. Paths with spaces are accepted. Report paths are normalized to forward slashes. Stdout is written as UTF-8 when the interpreter allows it to be reconfigured; JSON and SARIF files are always written as UTF-8.

Placeholders in this documentation use `example.com`. No production hostnames are required to run the tool.

## License

MIT. See [LICENSE](LICENSE). Copyright 2026 synthalorian.

## Support

carter@blackshield.studio
