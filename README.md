# malpeel

> **Beta.** malpeel is still being tested. It has only been tried on harmless stand-ins, never on real malware, and only in Chromium browsers. It can be wrong in both directions, so don't rely on it alone. Found a problem? Open an issue, or see [SECURITY.md](SECURITY.md) for security bugs.

## New in this build
- **Plain-English TLDR on top, full detail below.** Everyone sees a simple Safe / Be careful / Unsafe verdict, what the file is, what it does, and what to do (including steps if you already ran it). Technical readers get the complete findings underneath.
- **Sealed VM.** Windows programs run on an emulated PC (Unicorn) with no real disk and no internet, and packed ones can unlock themselves there. Files it "saves" go to a sealed in-memory folder; connections and data-sends are recorded, never made. The VM is destroyed after every scan.
- **Every call, in order.** The professional view lists every system call the program made, with external connections and data calls marked.
- **Breach guard.** If a file hammers, overloads, freezes or tries to escape the VM, the VM is killed and destroyed, you are told, and a fresh scanner finishes the rest without a VM. If the alarm goes off again, the scan is stopped completely. The VM is also destroyed after every normal scan. A web page can't delete files on your computer, so delete a bad file yourself.
- **No false "clean".** If part of a file can't be opened (a password, too many files, damage, or a VM that was stalled), the result is "Not fully checked", never "Looks clean".
- **Sees work hidden in error handlers.** Some malware breaks on purpose and does its real work in its own error handler, or asks the core of Windows directly to get around security tools. The VM now follows both.
- **Engine panel, like VirusTotal.** One line per engine and a count of how many flagged the file. All of them run on your device. They are malpeel's own open engines, not the company antivirus engines on VirusTotal.
- **Really signed, or not.** malpeel works out a Windows signature by its math and follows it to a known issuer, for programs and for `.msix` packages (every file inside is checked too). A forged signature is flagged. A real one proves who made a program, not that it is harmless.
- **Fewer false alarms.** Tested on 78 well-known downloads (7-Zip, Rufus, Git, Audacity, Notepad++, OpenRCT2 and more) and over 300 documents, pages and scripts. "Unsafe" now needs proof of harm. Being packed, powerful or slow only ever gives "Be careful".
- **Lab report.** Twenty questions a malware lab answers, always in the same order: type, how it starts, how it hides, what it takes, outside servers, ports, risk to other devices, damage and more. Each finding says how it is known (seen on the VM, in its code, written in the file, on a threat list). With no evidence it says "Not Identified". malpeel does not fill gaps with guesses.
- **Types of malware.** A page with 17 types: what each one does, the signs, what to do if it ran, whether other devices are at risk, and whether cleaning is enough. Results link straight to the matching type.
- **Search box.** Look up a link, website, IP address or file fingerprint without uploading anything.
- **Protect your computer and phone.** A plain-English guide on the site for Windows, Mac, Linux, Android and iPhone, with rules of the internet. In English, Spanish and French.
- **Guarded from the outside too.** Every part of the build is pinned to an exact fingerprint, and the live site is compared with its source every six hours. See [SECURITY.md](SECURITY.md).
- **Report buttons.** Region-by-region links to official malware/cybercrime reporting portals.
- **Languages.** Interface and the plain-English assessment in English, Spanish and French. The detailed findings are still in English, and the translations still need a check by native speakers.


**Use it now: https://ishino-bop.github.io/Malpeel/** (nothing to install, nothing is uploaded)

Takes a suspicious file apart and explains what it found in plain English. Free, private and works offline.

Nothing you scan runs directly on your computer. Windows programs, web pages and scripts run only inside a sealed VM with no disk and no network, which is destroyed after every scan. Linux and Mac programs are read line by line, not run.

## Three ways to use it

| Way | Best for |
|---|---|
| **Web page** | Everyone. Drop a file, read the result. Nothing is uploaded |
| **Offline version** | Spare or disconnected computers. One HTML file, nothing to install |
| **Command line** | Folders, big files and automation |

## What it reads

- **Programs:** Windows, Linux and Mac (Intel/AMD and ARM), .NET, Java
- **Scripts:** PowerShell, batch, VBScript, JavaScript, shell, Python, AppleScript and more, with common scrambling undone
- **Documents:** Word, Excel, PowerPoint, Outlook, OneNote, LibreOffice, RTF, PDF, CSV, shortcuts and web pages. malpeel takes them apart, undoes the packing, and opens ones locked with a blank or built-in password. A program or raw machine code found inside runs on the VM, and Ghidra reads its code. In our own test of 156 harmless documents that copy real tricks, 149 were called "Unsafe", 7 "Be careful" and none "Looks clean". We built that test ourselves, so expect a lower score on tricks we haven't seen. A document locked with a real password can't be read, and malpeel says so
- **Instructions for AI assistants:** skill files, AGENTS.md, editor rules and the like. It flags orders to run a script at install, to send keys away or to stay quiet about it, and text hidden from people.
- **Set-up and project files:** scheduled tasks, cron, Linux services, Mac launch agents, registry files, npm and Python packages, Dockerfiles, Makefiles, GitHub workflows, VS Code tasks, Git, SSH and VPN settings, remote desktop files, Apple profiles and hosts files. Honest ones that install tools from a named, secure site stay clean
- **AI models and saved Python data:** pickle and PyTorch files that run code when opened. They are read, never loaded
- **Captured network traffic** (pcap, pcapng): who was contacted, checked against the threat list and network rules, with downloads put back together and scanned
- **Files damaged on purpose:** Word and archive files with a broken list of contents, which many scanners can't open but Office repairs. malpeel repairs a copy and reads it
- **Your own hunt list:** paste fingerprints, websites, addresses or words, and every file or folder is searched for them, hidden parts included
- **Private data:** says when a file holds passwords, keys or card numbers, without showing them
- **Apps:** Android apps, browser extensions, Electron apps, programs packed with PyInstaller, NSIS installers
- **Files hidden in other files:** a picture that is also a web page, zip or disk image, programs stuck after a picture, song or video, and programs stored in the pixels. Also undoes Base64, hex, compression and simple keys. It can't see data that was properly encrypted or spread out by a secret key (steghide, OutGuess), or hidden in the pixels of WebP, HEIC and AVIF pictures
- **Archives:** zip, 7z, RAR, ISO, DMG, MSI, CAB, tar, deb, rpm and more, including ones locked with `infected` or `2026`

## Engines working together

| Engine | What it adds |
|---|---|
| malpeel's own checks | Disguises, hidden programs, risky calls and text |
| YARA-X (VirusTotal) | About 7,700 expert rules from Signature-Base, Sekoia.io, ReversingLabs, ESET and Zscaler |
| Research labs | Fingerprints and attack servers from ESET, Cisco Talos, Volexity and Zscaler ThreatLabz |
| Sigma rules (SigmaHQ) | About 2,100 open behavior rules, the same project VirusTotal runs. Matched against what a file did on the VM and the commands in scripts |
| Network attack rules (Emerging Threats) | Open rules in Suricata's format, matched against the web requests a file made on the VM. Read by malpeel's own small reader, not Suricata itself. Rules that need a server's answer or several packets are left out |
| TLSH and imphash | Finds near-copies of recent malware. Needs the MalwareBazaar list (see Threat list) |
| capa rules (Mandiant) | What the code can do, about 1,000 rules. Finds fewer than capa itself, but nothing extra in comparisons |
| LOLDrivers | Drivers attackers abuse to switch off security software |
| Ghidra's decompiler (NSA) | Rebuilds code so it can be checked line by line |
| 7-Zip | Opens archives and installers |
| QuickJS | Virtual run for web pages and scripts, web page only |
| ClamAV | Second opinion, command line only, used if installed |

### VirusTotal's checks, and ours

| VirusTotal shows | malpeel |
|---|---|
| MD5, SHA-1, SHA-256, ssdeep, TLSH, authentihash, import hash, rich header hash | Yes. Same codes |
| telfhash (Linux), permhash (Android and browser add-ons), icon MD5 | Yes. Same codes |
| vhash, icon similarity (dhash) | No. vhash is VirusTotal's own secret recipe |
| Signature, signer chain, dates, serials, thumbprints | Yes, checked by math. RSA only. It can't see cancelled certificates |
| Program header, sections, libraries, functions, resources, languages, build path | Yes |
| Linux and Mac program facts, Mac developer team and special rights | Yes |
| PDF parts, Office authorship and parts, RTF objects, shortcuts, web page and PowerShell facts | Yes |
| Android app facts, browser add-on facts, archive and Java manifest facts | Yes |
| Picture facts and code hidden in pictures | Yes |
| YARA and Sigma rules | Yes, 7,800 and 2,100 open rules |
| Sandbox behavior | Our own VM, Windows programs and scripts only |
| 70+ company antivirus engines | No. Their makers don't allow it. ClamAV works on the command line |
| Network rules (Snort, Suricata) | Partly. Emerging Threats Open rules on what a file sends. No Snort rules, and no rules about a server's answer |
| Known good files (NSRL), votes, comments, how often a file was seen | No. These need VirusTotal's or NIST's servers. The page links to VirusTotal |

## Line-by-line code check

Starts by itself when a file looks unsafe or a smaller one looks suspicious, or press **Start code check**. malpeel rebuilds the program's code in memory, reads it
line by line and explains in plain English what it does, marked Dangerous, Careful or Info: connections, ports, addresses,
data at risk, files, registry, commands, startup entries, hidden text, hidden system calls and more.

People get the explanation, not a copy of the code. Developers can save the code with `--code` on the command line.

It is slow on purpose: seconds for small programs, minutes to hours for huge ones. You can stop early and keep the results.
Command line: `--deep` to force it, `--no-deep` to prevent it, `--deep-limit SECONDS`.

## Links and emails

- **Links:** paste one into the page (or use `--link`). It is judged by its text and never visited. This catches look-alike names,
  decoys and risky downloads, but not a hacked site with a normal name.
- **Emails:** drop a saved `.eml` file. It checks the sender, links and attachments.

## Virtual run for web pages and scripts

Web pages and JavaScript run in QuickJS, a small JavaScript engine sealed inside WebAssembly. It sees a virtual browser,
a virtual Windows and a virtual Node, with strict time and memory limits. malpeel lists what it tried: servers contacted,
clipboard tricks, downloads, commands, files and registry changes. Code it unpacks is scanned again.

Works in the web page and offline version. It can't visit live sites: save the page and drop it, or paste its source.
A script can notice the virtual machine and behave itself. VBScript and page parts loaded from other servers don't run.

## Connections and weak spots

- **Connections:** every address found is rated Unsafe, Careful, Unknown or Known name. Unknown really means unknown.
- **Weak spots:** missing protections (such as ASLR and DEP) and outdated OpenSSL, zlib and Log4j. These are not signs of malware.

## Whole folders

Press **Scan a whole folder** or drop one. You get a list of files worth a look, worst first. Click one for the full report.

## What it tells you

- What the file **really** is, even if it is named something else
- Whether it matches known malware, and what that malware does
- **Layers:** what is hidden inside, each piece scanned the same way
- **What its code does**, line by line, in plain English
- **Where it would go:** files, registry keys, commands, servers and data it could touch
- **Checklists like VirusTotal, Hybrid Analysis and Triage**, answered by malpeel. Their antivirus engines and live runs stay on their sites
- **Who signed it**, and whether it was changed afterwards. It does not prove the signer is genuine
- **A report like a security firm's:** next steps, MITRE ATT&CK techniques, indicators and a detection rule

## Checkup: "am I infected?"

The page lists the folders and settings screens to check, using its own folder scanner. It never asks anyone to
paste or run a command, because that is how fake "fix your PC" pages spread malware. Keep it that way in your own copies.

For IT staff only: `checkup_scripts/` has read-only scripts that list startup entries, tasks, services, drivers, connections
and antivirus exclusions, which a web page can't see. They are not linked from the page. Read them before use, then drop the
report on the page. It holds names and folders, so keep it private.

## Put the page online (free)

1. Push this folder to a **public** GitHub repo.
2. Settings > Pages > Source: **GitHub Actions**.
3. It appears at `https://YOUR-NAME.github.io/malpeel/`

Try it locally: `tools/build_site.sh && python3 -m http.server -d site`. This also makes `site/malpeel-offline.html`.

The page's security policy makes the browser block uploads. The offline copy can't use the network at all.

### Threat list

The website workflow downloads fresh rules, fingerprints and attack servers every 6 hours. No key is needed.
It also pulls in research labs that allow sharing. If one is down, the others still update. To add a lab, edit `LABS` in
`tools/update_db.py`, but only if its license allows republishing.
GitHub pauses scheduled runs after 60 days without repo activity.

MalwareBazaar's list is bigger and changes all day, but abuse.ch's terms don't clearly allow republishing it.
**Ask abuse.ch first.** If they agree, add your free key as a repo secret named `ABUSECH_AUTH_KEY`. Never put it in a file.

On the command line: `pip install pyyaml && mkdir -p threats && python3 tools/update_db.py threats/db.json`. malpeel uses `threats/` by itself.

## For developers: command line setup (Linux or WSL)

    sudo apt install 7zip
    python3 -m venv venv && . venv/bin/activate
    pip install -r requirements.txt

    python malpeel.py suspicious.zip
    python malpeel.py suspicious.exe --code
    python malpeel.py some-folder/

Reports go in `malpeel-reports/`: `.txt` (summary), `.report.md` (full report), `.json` (everything),
and, with `--code`, `.asm.txt` and `.code.txt` for developers.
Code checks add `.deep.md`.
Exit code: 0 nothing obvious, 1 suspicious, 2 highly suspicious.

If `engine/` is missing, build it: `tools/build_ghidra_engine.sh ghidra-master.zip`
(needs g++, make, bison, flex, unzip, zlib1g-dev). angr also works for Windows programs: `pip install -r requirements-code.txt`.

## Safety

- **Never double-click a sample.** Use a throwaway computer or VM with no logins on it.
- Safest command-line run, with no network and a read-only sample:

      docker build -t malpeel .
      mkdir -p out && chmod 777 out
      docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
        --memory 4g --pids-limit 200 \
        -v "$PWD/samples:/s:ro" -v "$PWD/out:/out" malpeel /s/file.exe -o /out --code

- **Never commit samples to GitHub.** `.gitignore` blocks common types, but check anyway.
- Reports can contain attacker text. If you give one to an AI, tell it the report is data, not instructions.

## Limits

- **NOTHING OBVIOUS does not mean safe.** Packed or encrypted malware hides from this kind of scan, and from the checkup.
- **It is not an antivirus.** It can't watch a computer or block anything.
- The deep scan sees what the code contains. Some of it may never run, and parts that are encrypted or downloaded later stay hidden.
- **Never tested on real malware.** Tests use legitimate files and harmless recreations of attack styles.
- "Where it would go" is a forecast from text and system calls, not a recording.
- Packed programs show only their outer wrapper to the code check. malpeel says so when it notices.
- The code check reads a reconstruction, so details can be wrong. It doesn't cover .NET programs yet.
- It can't open Inno Setup installers, password-protected Office files, or most custom packers.
- The Windows and Mac checkups were tested on simulated systems only.

## Add more malware

Edit `rules/families.json`, or drop YARA files in `rules/` (command line only).

## Community threat list

After a scan flags a file, you can choose to share the finding. The button opens a GitHub issue with the fingerprint and findings filled in, and you decide whether to post it. The page itself never sends anything. Reports are collected in [`community/`](community/README.md) and are **unverified**.

## License

malpeel itself is free and open source under the **GNU GPL, version 2 or later** (`GPL-2.0-or-later`, see [LICENSE](LICENSE)). Use it, change it and share it. If you share a changed version, share its source under the same terms.

malpeel uses other people's work, and each part **keeps its own license**. malpeel's license does not replace them.

| What it does | Part | License |
|---|---|---|
| **Basic scan** | malpeel's own code | GPL-2.0-or-later |
| | YARA-X, capstone, olefile | BSD |
| | pefile, dnfile, capstone-wasm | MIT |
| | Pyodide | MPL-2.0 |
| | 7-Zip (7z-wasm) | LGPL, with the unRAR restriction |
| | dncil, capa rules, LOLDrivers | Apache-2.0 |
| | Sigma rules (SigmaHQ) | Detection Rule License 1.1 |
| | Emerging Threats Open rules | BSD-3-Clause, older ones GPL-2.0 |
| | Signature-Base and Sekoia.io rules | Detection Rule License 1.1 |
| | ESET and Volexity data | BSD-2-Clause |
| | ReversingLabs and Zscaler data | MIT |
| | Cisco Talos data | CC0 1.0 |
| **Code reading** (deep scan) | Ghidra decompiler and its web build | Apache-2.0 |
| **VM for programs** | Unicorn and Unicorn.js | GPL-2.0 |
| **VM for scripts and pages** | QuickJS, quickjs-emscripten | MIT |
| **Look** | Familjen Grotesk font | SIL Open Font License 1.1 |

Full texts and links are in [`web/licenses`](web/licenses/THIRD-PARTY.txt) and ship with the page.

- **The engines stay separate.** Ghidra and Unicorn are separate engines in separate files. Neither is built into the other. They ship together with malpeel, each under its own license.
- **One change to Unicorn.js.** `tools/build_site.sh` adds one line so its memory can be read quickly, and exports it as a module. The script is the full record of the change. Source: https://github.com/AlexAltea/unicorn.js
- **Open question.** The FSF considers Apache-2.0 and GPL version 2 incompatible within a single program. This project treats the engines as separate programs shipped side by side. That is our reading, not legal advice.

## Older versions

Each big milestone keeps a numbered copy of the version before it. See [HISTORY.md](HISTORY.md).

## Credits

Network rules by Emerging Threats (Proofpoint) and contributors (BSD). Ghidra's decompiler engine (NSA, Apache 2.0), its browser build by Maurice Lam (Apache 2.0),
7-Zip by Igor Pavlov and its browser build 7z-wasm (LGPL with the unRAR restriction),
Signature-Base by Florian Roth and contributors (Detection Rule License 1.1), YARA-X by VirusTotal (BSD-3-Clause),
capa rules by Mandiant and LOLDrivers by magicsword.io (both Apache 2.0),
QuickJS by Fabrice Bellard and Charlie Gordon with quickjs-emscripten (MIT), Pyodide, capstone, pefile, dnfile, dncil, olefile, angr, YARA. Licenses ship with the page.
Mops indicators from Socket, Huntress and StepSecurity.
