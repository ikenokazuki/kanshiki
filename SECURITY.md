# Security policy

## Reporting a vulnerability

Please **do not open a public issue or pull request**.

1. Use "Report a vulnerability" on the repository's Security tab (GitHub private vulnerability reporting).
2. Describe the steps, the effect and the version. Code that builds a harmless example helps.
3. Please keep the details private until a fixed release is out. We will credit you if you like.

**Never attach malware**, not even to a private report. Its SHA-256 is enough.

We are especially interested in

- archives that a common tool unpacks and that the library passes **without a word**: a file inside that is neither judged nor listed under `unchecked`
- files that keep a scan busy beyond its timeout, or that make it fail
- ways for a file to run something in the page, or for anything about a file to leave the page
- ways to get a model accepted that we did not sign (`src/update.ts`), or to teach it something false (`follow/`)

## What is not a vulnerability

The library misses about half of new malware, and someone who knows the model or the rules can avoid them. The README says so. Please report such a file with the form for missed files, without attaching it.

## Supported versions

The latest release and the `main` branch.
