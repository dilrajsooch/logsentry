# Publishing LogSentry to GitHub

The project is already committed locally on the `main` branch. Follow **one** of the options below to push it to a new GitHub repository. Nothing here stores credentials — you push manually.

**Suggested repository name:** `logsentry`

**Suggested description:** _Dependency-free Python CLI that parses Apache/Nginx access logs and flags web attacks (SQLi, XSS, path traversal, scanner activity, 4xx enumeration) with severity scoring and JSON output. 49 tests, CI on Python 3.9/3.11/3.12._

---

## Option A — GitHub CLI (fastest)

Requires the [GitHub CLI](https://cli.github.com/) (`gh`) to be installed and authenticated (`gh auth login`).

```bash
cd "2026-08-12 - LogSentry Web Access Log Threat Detector"
gh repo create logsentry --public --source=. --remote=origin --push
```

This creates the repo, wires up the `origin` remote, and pushes `main` in one step.

---

## Option B — Plain git

1. Create a new **empty** repository named `logsentry` on GitHub (do **not** initialize it with a README, license, or .gitignore).
2. Then run:

```bash
cd "2026-08-12 - LogSentry Web Access Log Threat Detector"
git remote add origin https://github.com/<your-username>/logsentry.git
git push -u origin main
```

Replace `<your-username>` with your GitHub username.

---

## Verify

```bash
git log --oneline        # should show the initial commit
git ls-files             # lists the tracked files (no __pycache__, no .pytest_cache)
```
