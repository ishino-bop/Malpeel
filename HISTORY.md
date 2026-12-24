# History

A copy of malpeel is kept each time a big milestone is replaced. They are here to look back on, **not to use**: old versions miss malware and
have mistakes that were fixed later. The one to use is always https://ishino-bop.github.io/Malpeel/

| Version | Date | What was new | Known problems, fixed later |
|---|---|---|---|
| Now | | Finds files hidden inside pictures, sound, video and PDFs, even in the pixels. Pictures that attack the viewer. A broken threat list can no longer stop the page. Tested in Chrome, Firefox and Safari's engine | |
| [Old-5](https://github.com/Ishino-bop/Malpeel/tree/Old-5) | December 23, 2026 | Network attack rules: what a file sends is matched against Emerging Threats rules | A program stuck on the end of a picture could look clean. The offline version never loaded in Safari |
| [Old-4](https://github.com/Ishino-bop/Malpeel/tree/Old-4) | December 23, 2026 | VirusTotal's file facts, real signature checks, lab report, types of malware page | |
| [Old-3](https://github.com/Ishino-bop/Malpeel/tree/Old-3) | December 23, 2026 | Sigma behavior rules, near-copy matching, engine list, search by fingerprint or link | Many ordinary programs were called suspicious |
| [Old-2](https://github.com/Ishino-bop/Malpeel/tree/Old-2) | December 22, 2026 | The VM is killed when a file misbehaves, protection guide, live site check | Detection rules didn't run in the browser |
| [Old-1](https://github.com/Ishino-bop/Malpeel/tree/Old-1) | December 22, 2026 | First beta: scanner, web page, VM and breach guard | An unfinished scan could be called clean |
