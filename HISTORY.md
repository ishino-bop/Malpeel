# History

A copy of malpeel is kept each time a big milestone is replaced. They are here to look back on, **not to use**: old versions miss malware and
have mistakes that were fixed later. The one to use is always https://ishino-bop.github.io/Malpeel/

| Version | Date | What was new | Known problems, fixed later |
|---|---|---|---|
| Now | | Takes documents, web pages and small files apart: PDF, Office, Outlook, OneNote, RTF, CSV and more. Hidden programs go to the VM and Ghidra. Says when to reinstall your operating system. Reads start-up jobs, project files, AI models and captured traffic. Hunt list and private data warning. Reads instructions meant for AI assistants. Passwords never reach a report. Files damaged on purpose are repaired and read. A script can't fake or flood the VM's log | |
| [Old-6](https://github.com/Ishino-bop/Malpeel/tree/Old-6) | December 23, 2026 | Finds files hidden inside pictures, sound, video and PDFs, even in the pixels. Pictures that attack the viewer. A broken threat list can no longer stop the page. Tested in Chrome, Firefox and Safari's engine | Almost half of our document tests looked clean |
| [Old-5](https://github.com/Ishino-bop/Malpeel/tree/Old-5) | December 23, 2026 | Network attack rules: what a file sends is matched against Emerging Threats rules | A program stuck on the end of a picture could look clean. The offline version never loaded in Safari |
| [Old-4](https://github.com/Ishino-bop/Malpeel/tree/Old-4) | December 23, 2026 | VirusTotal's file facts, real signature checks, lab report, types of malware page | |
| [Old-3](https://github.com/Ishino-bop/Malpeel/tree/Old-3) | December 23, 2026 | Sigma behavior rules, near-copy matching, engine list, search by fingerprint or link | Many ordinary programs were called suspicious |
| [Old-2](https://github.com/Ishino-bop/Malpeel/tree/Old-2) | December 22, 2026 | The VM is killed when a file misbehaves, protection guide, live site check | Detection rules didn't run in the browser |
| [Old-1](https://github.com/Ishino-bop/Malpeel/tree/Old-1) | December 22, 2026 | First beta: scanner, web page, VM and breach guard | An unfinished scan could be called clean |
