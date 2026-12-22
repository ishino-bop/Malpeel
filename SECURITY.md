# Security policy

malpeel runs untrusted files. If you find a way to make it reach the network, write to disk,
escape the sealed VM, or run code outside the sandbox, please report it **privately**
first — do not post a working breakout in a public issue.

- Open a GitHub security advisory on this repo (Security → Report a vulnerability), or
- email the maintainer listed on the repo profile.

Please include what you did, the file or input, and what happened. Give us time to fix it
before any public write-up. Thank you — this protects the people who rely on the tool.

## What is in scope
- Sandbox escape (VM → page, or page → user's system), data leaving the machine,
  the breach guard failing to catch tampering, or a crafted file crashing/hanging the scanner.

## What is not
- A clean verdict on real malware (no scanner catches everything), or detection gaps — those
  are ordinary issues, open them normally.
