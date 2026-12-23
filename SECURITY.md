# Security policy

malpeel runs untrusted files. If you find a way to make it reach the network, write to disk,
escape the sealed VM, or run code outside the sandbox, please report it **privately**
first — do not post a working breakout in a public issue.

- Open a GitHub security advisory on this repo (Security → Report a vulnerability), or
- email the maintainer listed on the repo profile.

Please include what you did, the file or input, and what happened. Give us time to fix it
before any public write-up. Thank you — this protects the people who rely on the tool.

## Inside and outside attacks

| | Inside attack | Outside attack |
|---|---|---|
| What it is | A file someone scans tries to break the scanner | Someone changes malpeel's code, its parts, or its website, or makes a fake copy |
| What stops it | Files are read, never opened. Programs and scripts only run on a sealed VM: no disk, no network, destroyed after each scan. On Linux the kernel locks the command line version's VM too | GitHub Actions, npm and Python parts are pinned to exact fingerprints. The build stops if one is swapped |
| How it is noticed | The breach guard checks malpeel's own code after every scan, and any attempt to reach the network | The live site is compared with a fresh build of the source every six hours |
| What happens then | The VM is killed and destroyed, the file is marked as a threat, and a clean scanner finishes the rest without a VM. If the alarm goes off again, the scan is stopped and the result thrown away. The command line version locks the file away | The site is replaced with a clean build and the owner is alerted |
| What is left | A flaw in the browser itself | Someone taking over the owner's GitHub account, or a fake copy on another address |

Each offline copy has a signed record that ties it to this repository. People who use GitHub's
command line tool can check it with `gh attestation verify malpeel-offline.html --repo Ishino-bop/Malpeel`.

No scanner finds everything. When malpeel could not check all of a file it says "Not fully checked", never "Looks clean".

## What is in scope
- Sandbox escape (VM → page, or page → user's system), data leaving the machine,
  the breach guard failing to catch tampering, or a crafted file crashing/hanging the scanner.

## What is not
- A clean verdict on real malware (no scanner catches everything), or detection gaps — those
  are ordinary issues, open them normally.
