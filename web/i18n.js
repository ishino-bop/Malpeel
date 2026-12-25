// Language support for malpeel. Fully offline: every string is here, nothing is fetched.
// English, Spanish and French are authored here; more languages drop in as new blocks.
// Safety note: these should get a native-speaker review before a language is relied on.
// What is NEVER translated: evidence quoted from the file (paths, commands, addresses, the call list).

const LANGS = { en: "English", es: "Español", fr: "Français" };
const RTL = new Set(["ar", "he", "fa", "ur"]);

const CAT = {
  en: {
    _name: "English",
    "s_network": "Network attack rules that matched", "nw_lead": "Open rules by Emerging Threats, which VirusTotal uses too. They are matched against what the file tried to send on the VM. Nothing really left your device.", "nw_rule": "Seen on the VM. Emerging Threats rule",
    "s_details": "File details", "details_lead": "The same facts VirusTotal lists on its Details tab, worked out on your device.", "signer": "Really signed by {name}. The signature was checked by its math and leads to a known issuer. That proves who made it, not that it is harmless.",
    "hunt_h": "Hunt for things you already know", "hunt_p": "Paste a list, one thing per line: file fingerprints, websites, IP addresses or words. Every file or folder you scan is then searched for them, including what is hidden inside. The list stays on your device.", "hunt_l": "Your list", "hunt_go": "Use this list", "hunt_clear": "Clear", "hunt_on": "Hunting for {n} things. Now scan a file or a folder.", "hunt_off": "The list is empty.", "hunt_hit": "On your hunt list", "private_h": "Holds private data", "private_p": "Check this before you share the file. The values are not shown here.",
    "tomalware": "Types of malware and what to do", "s_lab": "Lab report", "lab_lead": "For advanced readers. It answers the questions a malware lab asks. Each finding says how it is known. \"Not Identified\" means malpeel found no evidence. It does not mean the file can't do it.", "none": "Not Identified", "yes": "Yes", "no": "No", "inside": "inside", "more": "{n} more", "plus": "and {n} more", "lab_usual": "{n} addresses of well-known companies were left out here. They are under Connections.", "ex_ran": "Run on the VM", "ex_read": "No. It was read, not run", "ex_calls": "Calls recorded", "ex_parts": "Files examined", "ex_engines": "Engines that flagged it", "ex_killed": "Stopped by the VM guard", "ex_missed": "Parts not checked", "how_seen": "Seen on the VM", "how_code": "In its code", "how_text": "Written in the file", "how_list": "On a threat list", "how_doc": "Published research on this family", "how_rule": "Detection rule", "how_infer": "Worked out from the findings above", "how_file": "Read from the file", "g_head": "At a glance", "g_kind": "Type", "g_data": "Data it goes after", "g_servers": "Outside servers", "g_ports": "Ports", "g_spread": "Other devices at risk", "g_stays": "Starts again by itself", "g_full": "Read the full lab report", "g_types": "What to do about this type", "lab_id": "Identification", "lab_kind": "Type of malware", "lab_entry": "How it gets you to open it", "lab_runs": "What it runs", "lab_stays": "How it starts again after a restart", "lab_hides": "How it hides", "lab_power": "How it gets more control", "lab_looks": "What it looks up about the computer", "lab_data": "Data it goes after", "lab_sends": "Data it sends out", "lab_servers": "Outside servers", "lab_ports": "Ports and ways it talks", "lab_spread": "Risk to other devices", "lab_damage": "Damage it can do", "lab_files": "Files it saves, opens or deletes", "lab_registry": "Windows registry changes", "lab_marks": "Names it marks the computer with (mutexes)", "lab_crypto": "Encryption and encoding", "lab_rules": "Detection rules that matched", "lab_attack": "MITRE ATT&CK techniques",
    partial: "Not fully checked", line_partial: "Some of this file could not be opened, so this is not a clean result. Treat it as unsafe unless you trust where it came from.", notChecked: "Not checked:", toguide: "Protect your computer and phone", back: "Back to the scanner", trait_net: "contacts a server on the internet", m_many: "It holds too many files to open them all. {n} that could be harmful were not opened", m_deep: "It has too many layers of archives inside each other", m_big: "Too big to unpack: {name}", m_locked: "Locked with a password, or damaged: {name}", m_installer: "An installer that malpeel can't open: {name}", m_broken: "Damaged, or broken on purpose: {name}", m_long: "Very long, so only the parts that looked odd were unscrambled: {name}", m_stalled: "It kept the VM busy until its time or memory ran out, so its ending was not seen. Malware can do this on purpose", vm_killed: "VM killed: threat detected", vm_done: "The task was killed successfully after the threat was detected. The VM was destroyed, and the rest of the scan finished normally.", vm_rest: "Threat detected. The VM was killed and destroyed. Finishing the rest of the scan…", k_brute: "It hammered the VM with the same calls to wear it out.", k_overload: "It tried to use more memory than the VM has.", k_lag: "It kept the VM busy until the time ran out.", k_stuck: "It froze the VM so it would not stop when told to.", k_breach: "It tried to break out of the VM.", m_early: "It broke off partway on the VM, so what it does after that was not seen: {name}", m_wrecked: "The VM broke or could not start, so this was only read: {name}", s_engines: "Engines", eng_count: "{a} of {b} engines flagged this file", eng_bad: "Flagged", eng_warn: "Suspicious", eng_info: "Noted", eng_clear: "Undetected", eng_cut: "Cut short", eng_note: "These are malpeel's own engines, all run on your device. They are not the 70 or so company antivirus engines on VirusTotal. Use the lookup buttons below to see what those say, without uploading your file.", search: "Search a link, website, IP address or file fingerprint", searchgo: "Search", notlisted: "Not on the lists", notlisted_tip: "That is not proof it is safe. See what others know.", notlink: "That isn't a link, IP address or fingerprint", others: "See what others found:", s_sigma: "Behavior rules that matched", sg_lead: "Open rules from the SigmaHQ project, which VirusTotal uses too. They name attack steps, not files.", sg_sure: "It did this on the VM.", sg_text: "Found in the text of the script.", sg_by: "Rule by", lv_critical: "Critical", lv_high: "High", lv_medium: "Medium", gap: "Does VirusTotal flag it while malpeel says it is fine, or the other way round? Each report helps close a gap.", gapgo: "Tell us what we missed", m_some: "Some", m_file: "a file inside", adv_open: "Before you open it", a_unlock: "If it is an archive with a password, unlock it and drop the files inside here one by one. Don't open them.", a_vt2: "Look the fingerprint up on VirusTotal.", a_lockedmail: "A stranger sending a locked file along with its password is a common malware trick. Delete it.", a_unsure: "If you can't confirm where it came from, delete it.", a_av: "If your antivirus finds it too, let the antivirus remove it.", a_watch: "Watch your bank, email and other accounts for anything you don't recognize. If money is missing, call your bank right away.",
    beta: "Beta", betanote: "malpeel is in beta. It is still being tested and can be wrong. Don't rely on it alone.",
    hero: "Drop a file you don't trust.",
    lead: "The file is taken apart in this tab and never uploaded. It never runs on your real system. Scripts and Windows programs run only on a sealed VM with no disk and no internet. It borrows some of your processor and memory, and is destroyed after every scan.",
    dark: "Dark mode", light: "Light mode",
    drop: "Drop a file, or tap to choose", dropAgain: "Drop another file",
    ready: "Ready. Any kind of file works, up to 100 MB.",
    done: "Done. Drop another file to scan it.",
    working: "Taking the file apart…",
    language: "Language",
    // verdict states
    unsafe: "Unsafe", careful: "Be careful", clean: "Looks clean", known: "Unsafe",
    line_known: "This is known malware. Do not run it.",
    line_unsafe: "This looks like malware. Do not run it.",
    line_careful: "This has some traits of malware. Treat it as unsafe unless you are sure what it is.",
    line_clean: "Nothing obvious was found. That is not proof it is safe.",
    whatIs: "What it is:", whatDoes: "What it does:", whatDo: "What to do:",
    // "what it is" builder
    base_windows: "A Windows program", base_linux: "A Linux program", base_mac: "A Mac program", base_other: "This file",
    trait_steal: "steals saved passwords and personal data",
    trait_control: "lets someone control the computer from afar",
    trait_persist: "reinstalls itself on startup",
    that: "that", and: "and", packed: "it is packed to hide from scanners",
    base_only_packed: ", packed to hide what it does",
    // behaviors
    b_steal: "Opens your saved passwords, browser logins or crypto wallet",
    b_send: "Tries to send your data out to a server",
    b_callhome: "Calls home to a server on the internet",
    b_defender_off: "Turns off Windows Defender",
    b_command: "Runs a hidden command",
    b_persist: "Sets itself to start every time the computer turns on",
    b_inject: "Injects itself into another running program to hide",
    b_backdoor: "Opens a back door and waits for a remote connection",
    b_read_private: "Reads private data it has no reason to touch",
    b_hard_remove: "Makes itself hard to remove",
    b_clickfix: "Secretly copies a command for you to paste, a trick known as ClickFix", b_download: "Downloads and saves another file", b_wallet: "Goes after crypto wallets",
    // advice
    adv_never: "If you never ran it",
    adv_ran: "If you ran it",
    adv_before: "Before you run it",
    a_delete: "Delete the file, then empty the Trash or Recycle Bin.",
    a_norename: "Don't rename it or open it to check.",
    a_disconnect: "Disconnect that computer from the internet.",
    a_passwords: "From a different, clean device, change passwords. Start with email, then banking.",
    a_sessions: "Sign out of all sessions everywhere. Stolen sessions can get past passwords and 2FA.",
    a_crypto: "Move any crypto to a brand-new wallet and replace API keys.",
    a_wipe: "Reinstall your operating system (Windows, macOS or Linux). Save only your own files first, wipe the drive, and install from a USB made on a clean computer. Cleaning alone is not enough for most malware. The \"Types of malware\" page has the steps. A repair shop you trust can do this for you.",
    a_it: "If this is a work computer, tell your IT team before you wipe it.",
    a_vt: "Look the fingerprint up on VirusTotal. This scan can miss packed malware.",
    a_trust: "Only run it if you trust where it came from.",
    a_confirm: "Download it again from the maker's own site and compare fingerprints. If you can't confirm where it came from, delete it.",
    // sections
    s_calllog: "Every call it made on the VM",
    calls_fmt: "{n} calls, in the order they happened",
    showcalls: "Show the full call list (for technical readers)",
    share_h: "Add it to malpeel's public threat list (optional)",
    share_p: "This helps other people and security workers. It opens GitHub in a new tab with the details below filled in. You can read and change everything before you post, and nothing is sent unless you do. You need a free GitHub account. The file and its name are never included.",
    share_b: "Review and share on GitHub",
    s_report: "Report this malware",
    report_lead: "Reporting helps others. Pick where you are:",
    s_virtual: "What it did on the VM",
    virt_ran: "This ran on a VM, with no real disk and no internet. The VM was destroyed when the scan ended.",
    s_connections: "Connections",
    s_breach: "Breach guard stopped this scan",
    breach_body: "The scan was shut down, the file was wiped from this page, and a fresh scanner was started. Don't open that file. A web page can't delete files on your computer, so delete it yourself and empty the trash.",
    net: "network", data: "data",
  },
  es: {
    _name: "Español",
    "s_network": "Reglas de ataques de red que coincidieron", "nw_lead": "Reglas abiertas de Emerging Threats, que VirusTotal también usa. Se comparan con lo que el archivo intentó enviar en la VM. Nada salió realmente de tu dispositivo.", "nw_rule": "Visto en la VM. Regla de Emerging Threats",
    "s_details": "Detalles del archivo", "details_lead": "Los mismos datos que VirusTotal muestra en su pestaña Detalles, calculados en tu dispositivo.", "signer": "Firmado de verdad por {name}. La firma se comprobó matemáticamente y lleva a un emisor conocido. Eso prueba quién lo hizo, no que sea inofensivo.",
    "hunt_h": "Buscar cosas que ya conoces", "hunt_p": "Pega una lista, una cosa por línea: huellas de archivos, sitios web, direcciones IP o palabras. Se buscarán en cada archivo o carpeta que analices, también en lo que esté oculto dentro. La lista no sale de tu dispositivo.", "hunt_l": "Tu lista", "hunt_go": "Usar esta lista", "hunt_clear": "Borrar", "hunt_on": "Buscando {n} cosas. Ahora analiza un archivo o una carpeta.", "hunt_off": "La lista está vacía.", "hunt_hit": "En tu lista de búsqueda", "private_h": "Contiene datos privados", "private_p": "Revísalo antes de compartir el archivo. Aquí no se muestran los valores.",
    "tomalware": "Tipos de malware y qué hacer", "s_lab": "Informe de laboratorio", "lab_lead": "Para lectores avanzados. Responde a lo que pregunta un laboratorio de malware. Cada hallazgo dice cómo se sabe. \"No identificado\" significa que malpeel no encontró pruebas. No significa que el archivo no pueda hacerlo. Los detalles técnicos están en inglés.", "none": "No identificado", "yes": "Sí", "no": "No", "inside": "dentro de", "more": "{n} más", "plus": "y {n} más", "lab_usual": "Aquí se omitieron {n} direcciones de empresas conocidas. Están en Conexiones.", "ex_ran": "Ejecutado en la VM", "ex_read": "No. Se leyó, no se ejecutó", "ex_calls": "Llamadas registradas", "ex_parts": "Archivos examinados", "ex_engines": "Motores que lo marcaron", "ex_killed": "Detenido por la guardia de la VM", "ex_missed": "Partes sin revisar", "how_seen": "Visto en la VM", "how_code": "En su código", "how_text": "Escrito en el archivo", "how_list": "En una lista de amenazas", "how_doc": "Investigación publicada sobre esta familia", "how_rule": "Regla de detección", "how_infer": "Deducido de los hallazgos anteriores", "how_file": "Leído del archivo", "g_head": "En resumen", "g_kind": "Tipo", "g_data": "Datos que busca", "g_servers": "Servidores externos", "g_ports": "Puertos", "g_spread": "Otros dispositivos en riesgo", "g_stays": "Vuelve a iniciarse solo", "g_full": "Leer el informe completo", "g_types": "Qué hacer con este tipo", "lab_id": "Identificación", "lab_kind": "Tipo de malware", "lab_entry": "Cómo logra que lo abras", "lab_runs": "Qué ejecuta", "lab_stays": "Cómo vuelve tras reiniciar", "lab_hides": "Cómo se esconde", "lab_power": "Cómo consigue más control", "lab_looks": "Qué averigua de la computadora", "lab_data": "Datos que busca", "lab_sends": "Datos que envía", "lab_servers": "Servidores externos", "lab_ports": "Puertos y formas de comunicarse", "lab_spread": "Riesgo para otros dispositivos", "lab_damage": "Daño que puede causar", "lab_files": "Archivos que guarda, abre o borra", "lab_registry": "Cambios en el registro de Windows", "lab_marks": "Nombres con los que marca la computadora (mutex)", "lab_crypto": "Cifrado y codificación", "lab_rules": "Reglas de detección que coincidieron", "lab_attack": "Técnicas de MITRE ATT&CK",
    partial: "No se revisó por completo", line_partial: "No se pudo abrir una parte de este archivo, así que esto no es un resultado limpio. Trátalo como peligroso a menos que confíes en su origen.", notChecked: "Sin revisar:", toguide: "Protege tu computadora y tu teléfono", back: "Volver al analizador", trait_net: "se comunica con un servidor en internet", m_many: "Tiene demasiados archivos para abrirlos todos. {n} que podrían ser dañinos no se abrieron", m_deep: "Tiene demasiadas capas de archivos comprimidos, uno dentro de otro", m_big: "Demasiado grande para descomprimir: {name}", m_locked: "Protegido con contraseña o dañado: {name}", m_installer: "Un instalador que malpeel no puede abrir: {name}", m_broken: "Dañado, o roto a propósito: {name}", m_long: "Muy largo, así que solo se descifraron las partes que parecían raras: {name}", m_stalled: "Mantuvo ocupada la VM hasta agotar el tiempo o la memoria, así que no se vio el final. El malware puede hacerlo a propósito", vm_killed: "VM detenida: amenaza detectada", vm_done: "La tarea se detuvo con éxito tras detectar la amenaza. La VM se destruyó y el resto del análisis terminó con normalidad.", vm_rest: "Amenaza detectada. La VM se detuvo y se destruyó. Terminando el resto del análisis…", k_brute: "Bombardeó la VM con las mismas llamadas para agotarla.", k_overload: "Intentó usar más memoria de la que tiene la VM.", k_lag: "Mantuvo ocupada la VM hasta que se acabó el tiempo.", k_stuck: "Congeló la VM para que no se detuviera cuando se le ordenó.", k_breach: "Intentó escapar de la VM.", m_early: "Se interrumpió a medias en la VM, así que no se vio lo que hace después: {name}", m_wrecked: "La VM falló o no pudo iniciarse, así que esto solo se leyó: {name}", s_engines: "Motores", eng_count: "{a} de {b} motores marcaron este archivo", eng_bad: "Marcado", eng_warn: "Sospechoso", eng_info: "Anotado", eng_clear: "Sin detección", eng_cut: "Interrumpido", eng_note: "Son los motores propios de malpeel y todos funcionan en tu dispositivo. No son los cerca de 70 antivirus comerciales de VirusTotal. Usa los botones de consulta de abajo para ver qué dicen esos, sin subir tu archivo.", search: "Busca un enlace, sitio web, dirección IP o huella de archivo", searchgo: "Buscar", notlisted: "No está en las listas", notlisted_tip: "Eso no demuestra que sea seguro. Mira lo que saben otros.", notlink: "Eso no es un enlace, una dirección IP ni una huella", others: "Mira lo que encontraron otros:", s_sigma: "Reglas de comportamiento que coinciden", sg_lead: "Reglas abiertas del proyecto SigmaHQ, que VirusTotal también usa. Nombran pasos de un ataque, no archivos.", sg_sure: "Lo hizo en la VM.", sg_text: "Está en el texto del script.", sg_by: "Regla de", lv_critical: "Crítico", lv_high: "Alto", lv_medium: "Medio", gap: "¿VirusTotal lo marca y malpeel dice que está bien, o al revés? Cada aviso ayuda a cerrar un hueco.", gapgo: "Dinos qué se nos escapó", m_some: "Algunos", m_file: "un archivo interno", adv_open: "Antes de abrirlo", a_unlock: "Si es un archivo comprimido con contraseña, descomprímelo y suelta aquí los archivos de dentro, uno por uno. No los abras.", a_vt2: "Busca la huella en VirusTotal.", a_lockedmail: "Que un desconocido envíe un archivo bloqueado junto con su contraseña es un truco común de malware. Elimínalo.", a_unsure: "Si no puedes confirmar de dónde viene, elimínalo.", a_av: "Si tu antivirus también lo detecta, deja que el antivirus lo elimine.", a_watch: "Vigila tu banco, tu correo y otras cuentas por si ves algo que no reconoces. Si falta dinero, llama a tu banco de inmediato.",
    beta: "Beta", betanote: "malpeel está en beta. Todavía se está probando y puede equivocarse. No dependas solo de él.",
    hero: "Suelta un archivo en el que no confíes.",
    lead: "El archivo se desarma en esta pestaña y nunca se sube. Nunca se ejecuta en tu sistema real. Los scripts y los programas de Windows solo se ejecutan en una VM aislada, sin disco ni internet. Usa parte de tu procesador y memoria y se destruye después de cada análisis.",
    dark: "Modo oscuro", light: "Modo claro",
    drop: "Suelta un archivo, o toca para elegir", dropAgain: "Suelta otro archivo",
    ready: "Listo. Funciona con cualquier archivo, hasta 100 MB.",
    done: "Listo. Suelta otro archivo para analizarlo.",
    working: "Desarmando el archivo…",
    language: "Idioma",
    unsafe: "Peligroso", careful: "Ten cuidado", clean: "Parece limpio", known: "Peligroso",
    line_known: "Esto es malware conocido. No lo ejecutes.",
    line_unsafe: "Esto parece malware. No lo ejecutes.",
    line_careful: "Tiene rasgos de malware. Trátalo como peligroso a menos que sepas con certeza qué es.",
    line_clean: "No se encontró nada evidente. Eso no prueba que sea seguro.",
    whatIs: "Qué es:", whatDoes: "Qué hace:", whatDo: "Qué hacer:",
    base_windows: "Un programa de Windows", base_linux: "Un programa de Linux", base_mac: "Un programa de Mac", base_other: "Este archivo",
    trait_steal: "roba contraseñas guardadas y datos personales",
    trait_control: "permite que alguien controle la computadora de forma remota",
    trait_persist: "se reinstala al iniciar el sistema",
    that: "que", and: "y", packed: "está comprimido para ocultarse de los antivirus",
    base_only_packed: ", comprimido para ocultar lo que hace",
    b_steal: "Abre tus contraseñas guardadas, inicios de sesión del navegador o billetera de criptomonedas",
    b_send: "Intenta enviar tus datos a un servidor",
    b_callhome: "Se comunica con un servidor en internet",
    b_defender_off: "Desactiva Windows Defender",
    b_command: "Ejecuta un comando oculto",
    b_persist: "Se configura para iniciarse cada vez que se enciende la computadora",
    b_inject: "Se inyecta en otro programa en ejecución para ocultarse",
    b_backdoor: "Abre una puerta trasera y espera una conexión remota",
    b_read_private: "Lee datos privados que no tiene por qué tocar",
    b_hard_remove: "Se hace difícil de eliminar",
    b_clickfix: "Copia en secreto un comando para que lo pegues, un truco conocido como ClickFix", b_download: "Descarga y guarda otro archivo", b_wallet: "Busca billeteras de criptomonedas",
    adv_never: "Si nunca lo ejecutaste",
    adv_ran: "Si lo ejecutaste",
    adv_before: "Antes de ejecutarlo",
    a_delete: "Elimina el archivo y vacía la papelera de reciclaje.",
    a_norename: "No lo renombres ni lo abras para comprobarlo.",
    a_disconnect: "Desconecta esa computadora de internet.",
    a_passwords: "Desde otro dispositivo limpio, cambia tus contraseñas. Empieza por el correo, luego la banca.",
    a_sessions: "Cierra todas las sesiones en todas partes. Las sesiones robadas pueden saltarse contraseñas y la verificación en dos pasos.",
    a_crypto: "Mueve tus criptomonedas a una billetera nueva y reemplaza las claves de API.",
    a_wipe: "Reinstala el sistema operativo (Windows, macOS o Linux). Guarda antes solo tus archivos, borra el disco e instala desde un USB creado en una computadora limpia. Con la mayoría del malware no basta con limpiar. Los pasos están en la página \"Tipos de malware\". Un taller de confianza puede hacerlo por ti.",
    a_it: "Si es una computadora del trabajo, avisa a tu equipo de TI antes de borrarla.",
    a_vt: "Busca la huella en VirusTotal. Este análisis puede no detectar malware comprimido.",
    a_trust: "Ejecútalo solo si confías en su procedencia.",
    a_confirm: "Descárgalo de nuevo desde el sitio oficial del fabricante y compara las huellas. Si no puedes confirmar su origen, elimínalo.",
    s_calllog: "Cada llamada que hizo en la VM",
    calls_fmt: "{n} llamadas, en el orden en que ocurrieron",
    showcalls: "Mostrar la lista completa de llamadas (para lectores técnicos)",
    share_h: "Añádelo a la lista pública de amenazas de malpeel (opcional)",
    share_p: "Esto ayuda a otras personas y a quienes trabajan en seguridad. Abre GitHub en una pestaña nueva con los datos de abajo ya escritos. Puedes leer y cambiar todo antes de publicar, y no se envía nada si no lo haces. Necesitas una cuenta gratuita de GitHub. El archivo y su nombre nunca se incluyen.",
    share_b: "Revisar y compartir en GitHub",
    s_report: "Reportar este malware",
    report_lead: "Reportar ayuda a los demás. Elige dónde estás:",
    s_virtual: "Qué hizo en la VM",
    virt_ran: "Esto se ejecutó en una VM, sin disco real ni internet. La VM se destruyó al terminar el análisis.",
    s_connections: "Conexiones",
    s_breach: "El guardián de brechas detuvo este análisis",
    breach_body: "El análisis se detuvo, el archivo se borró de esta página y se inició un analizador nuevo. No abras ese archivo. Una página web no puede borrar archivos de tu computadora, así que elimínalo tú y vacía la papelera.",
    net: "red", data: "datos",
  },
  fr: {
    _name: "Français",
    "s_network": "Règles d'attaque réseau qui correspondent", "nw_lead": "Règles ouvertes d'Emerging Threats, que VirusTotal utilise aussi. Elles sont comparées à ce que le fichier a tenté d'envoyer sur la VM. Rien n'a vraiment quitté votre appareil.", "nw_rule": "Vu sur la VM. Règle Emerging Threats",
    "s_details": "Détails du fichier", "details_lead": "Les mêmes informations que l'onglet Détails de VirusTotal, calculées sur votre appareil.", "signer": "Vraiment signé par {name}. La signature a été vérifiée par le calcul et mène à un émetteur connu. Cela prouve qui l'a fait, pas qu'il est inoffensif.",
    "hunt_h": "Chercher ce que vous connaissez déjà", "hunt_p": "Collez une liste, un élément par ligne : empreintes de fichiers, sites web, adresses IP ou mots. Chaque fichier ou dossier analysé sera fouillé, y compris ce qui est caché à l'intérieur. La liste reste sur votre appareil.", "hunt_l": "Votre liste", "hunt_go": "Utiliser cette liste", "hunt_clear": "Effacer", "hunt_on": "Recherche de {n} éléments. Analysez maintenant un fichier ou un dossier.", "hunt_off": "La liste est vide.", "hunt_hit": "Dans votre liste de recherche", "private_h": "Contient des données privées", "private_p": "Vérifiez avant de partager le fichier. Les valeurs ne sont pas affichées ici.",
    "tomalware": "Types de logiciels malveillants et que faire", "s_lab": "Rapport de laboratoire", "lab_lead": "Pour les lecteurs avancés. Il répond aux questions d'un laboratoire d'analyse. Chaque résultat dit comment il est connu. « Non identifié » veut dire que malpeel n'a trouvé aucune preuve. Cela ne veut pas dire que le fichier ne peut pas le faire. Les détails techniques sont en anglais.", "none": "Non identifié", "yes": "Oui", "no": "Non", "inside": "dans", "more": "{n} de plus", "plus": "et {n} de plus", "lab_usual": "{n} adresses d'entreprises connues ne sont pas listées ici. Elles sont dans Connexions.", "ex_ran": "Lancé sur la VM", "ex_read": "Non. Il a été lu, pas lancé", "ex_calls": "Appels enregistrés", "ex_parts": "Fichiers examinés", "ex_engines": "Moteurs qui l'ont signalé", "ex_killed": "Arrêté par la garde de la VM", "ex_missed": "Parties non vérifiées", "how_seen": "Vu sur la VM", "how_code": "Dans son code", "how_text": "Écrit dans le fichier", "how_list": "Sur une liste de menaces", "how_doc": "Recherche publiée sur cette famille", "how_rule": "Règle de détection", "how_infer": "Déduit des résultats ci-dessus", "how_file": "Lu dans le fichier", "g_head": "En bref", "g_kind": "Type", "g_data": "Données visées", "g_servers": "Serveurs externes", "g_ports": "Ports", "g_spread": "Autres appareils en danger", "g_stays": "Redémarre tout seul", "g_full": "Lire le rapport complet", "g_types": "Que faire pour ce type", "lab_id": "Identification", "lab_kind": "Type de logiciel malveillant", "lab_entry": "Comment il vous pousse à l'ouvrir", "lab_runs": "Ce qu'il lance", "lab_stays": "Comment il revient après un redémarrage", "lab_hides": "Comment il se cache", "lab_power": "Comment il obtient plus de contrôle", "lab_looks": "Ce qu'il cherche à savoir sur l'ordinateur", "lab_data": "Données visées", "lab_sends": "Données envoyées", "lab_servers": "Serveurs externes", "lab_ports": "Ports et moyens de communication", "lab_spread": "Risque pour les autres appareils", "lab_damage": "Dégâts possibles", "lab_files": "Fichiers enregistrés, ouverts ou supprimés", "lab_registry": "Changements du registre Windows", "lab_marks": "Noms dont il marque l'ordinateur (mutex)", "lab_crypto": "Chiffrement et encodage", "lab_rules": "Règles de détection qui correspondent", "lab_attack": "Techniques MITRE ATT&CK",
    partial: "Pas entièrement vérifié", line_partial: "Une partie de ce fichier n'a pas pu être ouverte : ce n'est donc pas un résultat sain. Considérez-le comme dangereux sauf si vous avez confiance en sa provenance.", notChecked: "Non vérifié :", toguide: "Protéger votre ordinateur et votre téléphone", back: "Retour à l'analyseur", trait_net: "contacte un serveur sur internet", m_many: "Il contient trop de fichiers pour tous les ouvrir. {n} fichiers potentiellement dangereux n'ont pas été ouverts", m_deep: "Il contient trop d'archives imbriquées les unes dans les autres", m_big: "Trop volumineux pour être décompressé : {name}", m_locked: "Protégé par mot de passe ou endommagé : {name}", m_installer: "Un installateur que malpeel ne peut pas ouvrir : {name}", m_broken: "Endommagé, ou cassé volontairement : {name}", m_long: "Très long : seules les parties d'apparence étrange ont été décodées : {name}", m_stalled: "Il a occupé la VM jusqu'à épuiser le temps ou la mémoire, donc sa fin n'a pas été vue. Un logiciel malveillant peut le faire exprès", vm_killed: "VM arrêtée : menace détectée", vm_done: "La tâche a bien été arrêtée après la détection de la menace. La VM a été détruite et le reste de l'analyse s'est terminé normalement.", vm_rest: "Menace détectée. La VM a été arrêtée et détruite. Fin du reste de l'analyse…", k_brute: "Il a bombardé la VM des mêmes appels pour l'épuiser.", k_overload: "Il a essayé d'utiliser plus de mémoire que la VM n'en a.", k_lag: "Il a occupé la VM jusqu'à la fin du temps prévu.", k_stuck: "Il a figé la VM pour qu'elle ne s'arrête pas sur ordre.", k_breach: "Il a essayé de s'échapper de la VM.", m_early: "Il s'est interrompu en cours de route dans la VM, donc la suite n'a pas été vue : {name}", m_wrecked: "La VM a échoué ou n'a pas pu démarrer, donc ceci a seulement été lu : {name}", s_engines: "Moteurs", eng_count: "{a} moteurs sur {b} ont signalé ce fichier", eng_bad: "Signalé", eng_warn: "Suspect", eng_info: "Noté", eng_clear: "Non détecté", eng_cut: "Interrompu", eng_note: "Ce sont les propres moteurs de malpeel, tous exécutés sur votre appareil. Ce ne sont pas les quelque 70 antivirus commerciaux de VirusTotal. Utilisez les boutons de recherche ci-dessous pour voir leur avis, sans envoyer votre fichier.", search: "Chercher un lien, un site, une adresse IP ou l'empreinte d'un fichier", searchgo: "Chercher", notlisted: "Absent des listes", notlisted_tip: "Cela ne prouve pas que c'est sûr. Voyez ce que d'autres savent.", notlink: "Ce n'est ni un lien, ni une adresse IP, ni une empreinte", others: "Voir ce que d'autres ont trouvé :", s_sigma: "Règles de comportement correspondantes", sg_lead: "Règles ouvertes du projet SigmaHQ, que VirusTotal utilise aussi. Elles nomment des étapes d'attaque, pas des fichiers.", sg_sure: "Il l'a fait dans la VM.", sg_text: "Présent dans le texte du script.", sg_by: "Règle de", lv_critical: "Critique", lv_high: "Élevé", lv_medium: "Moyen", gap: "VirusTotal le signale alors que malpeel le trouve sain, ou l'inverse ? Chaque signalement aide à combler un manque.", gapgo: "Dites-nous ce que nous avons manqué", m_some: "Certains", m_file: "un fichier interne", adv_open: "Avant de l'ouvrir", a_unlock: "Si c'est une archive avec mot de passe, décompressez-la et déposez ici les fichiers un par un. Ne les ouvrez pas.", a_vt2: "Recherchez l'empreinte sur VirusTotal.", a_lockedmail: "Un inconnu qui envoie un fichier verrouillé avec son mot de passe est une ruse courante. Supprimez-le.", a_unsure: "Si vous ne pouvez pas confirmer sa provenance, supprimez-le.", a_av: "Si votre antivirus le détecte aussi, laissez l'antivirus le supprimer.", a_watch: "Surveillez votre banque, vos e-mails et vos autres comptes. Si de l'argent a disparu, appelez votre banque immédiatement.",
    beta: "Bêta", betanote: "malpeel est en version bêta. Il est encore en test et peut se tromper. Ne vous fiez pas à lui seul.",
    hero: "Déposez un fichier dont vous vous méfiez.",
    lead: "Le fichier est démonté dans cet onglet et n'est jamais envoyé. Il ne s'exécute jamais sur votre vrai système. Les scripts et les programmes Windows ne s'exécutent que sur une VM isolée, sans disque ni internet. Elle utilise une partie de votre processeur et de votre mémoire, puis elle est détruite après chaque analyse.",
    dark: "Mode sombre", light: "Mode clair",
    drop: "Déposez un fichier, ou touchez pour choisir", dropAgain: "Déposez un autre fichier",
    ready: "Prêt. Tout type de fichier fonctionne, jusqu'à 100 Mo.",
    done: "Terminé. Déposez un autre fichier pour l'analyser.",
    working: "Décomposition du fichier…",
    language: "Langue",
    unsafe: "Dangereux", careful: "Prudence", clean: "Semble sain", known: "Dangereux",
    line_known: "C'est un logiciel malveillant connu. Ne l'exécutez pas.",
    line_unsafe: "Cela ressemble à un logiciel malveillant. Ne l'exécutez pas.",
    line_careful: "Cela présente des traits de logiciel malveillant. Considérez-le comme dangereux sauf si vous savez exactement ce que c'est.",
    line_clean: "Rien d'évident n'a été trouvé. Ce n'est pas une preuve de sécurité.",
    whatIs: "Ce que c'est :", whatDoes: "Ce qu'il fait :", whatDo: "Que faire :",
    base_windows: "Un programme Windows", base_linux: "Un programme Linux", base_mac: "Un programme Mac", base_other: "Ce fichier",
    trait_steal: "vole les mots de passe enregistrés et les données personnelles",
    trait_control: "permet à quelqu'un de contrôler l'ordinateur à distance",
    trait_persist: "se réinstalle au démarrage",
    that: "qui", and: "et", packed: "il est compressé pour échapper aux antivirus",
    base_only_packed: ", compressé pour cacher ce qu'il fait",
    b_steal: "Ouvre vos mots de passe enregistrés, identifiants de navigateur ou portefeuille de cryptomonnaie",
    b_send: "Tente d'envoyer vos données vers un serveur",
    b_callhome: "Contacte un serveur sur internet",
    b_defender_off: "Désactive Windows Defender",
    b_command: "Exécute une commande cachée",
    b_persist: "Se configure pour démarrer à chaque démarrage de l'ordinateur",
    b_inject: "S'injecte dans un autre programme en cours pour se cacher",
    b_backdoor: "Ouvre une porte dérobée et attend une connexion à distance",
    b_read_private: "Lit des données privées qu'il n'a aucune raison de toucher",
    b_hard_remove: "Se rend difficile à supprimer",
    b_clickfix: "Copie en secret une commande à coller, une ruse appelée ClickFix", b_download: "Télécharge et enregistre un autre fichier", b_wallet: "Cherche les portefeuilles de cryptomonnaie",
    adv_never: "Si vous ne l'avez jamais exécuté",
    adv_ran: "Si vous l'avez exécuté",
    adv_before: "Avant de l'exécuter",
    a_delete: "Supprimez le fichier et videz la corbeille.",
    a_norename: "Ne le renommez pas et ne l'ouvrez pas pour vérifier.",
    a_disconnect: "Déconnectez cet ordinateur d'internet.",
    a_passwords: "Depuis un autre appareil sain, changez vos mots de passe. Commencez par l'e-mail, puis la banque.",
    a_sessions: "Déconnectez toutes les sessions partout. Les sessions volées peuvent contourner les mots de passe et la double authentification.",
    a_crypto: "Déplacez vos cryptomonnaies vers un tout nouveau portefeuille et remplacez les clés API.",
    a_wipe: "Réinstallez le système d'exploitation (Windows, macOS ou Linux). Sauvegardez d'abord uniquement vos fichiers, effacez le disque et installez depuis une clé USB créée sur un ordinateur sain. Pour la plupart des logiciels malveillants, nettoyer ne suffit pas. Les étapes sont sur la page « Types de logiciels malveillants ». Un réparateur de confiance peut le faire pour vous.",
    a_it: "Si c'est un ordinateur professionnel, prévenez votre équipe informatique avant de l'effacer.",
    a_vt: "Recherchez l'empreinte sur VirusTotal. Cette analyse peut manquer les logiciels malveillants compressés.",
    a_trust: "Ne l'exécutez que si vous faites confiance à sa provenance.",
    a_confirm: "Téléchargez-le à nouveau depuis le site officiel de l'éditeur et comparez les empreintes. Si vous ne pouvez pas confirmer son origine, supprimez-le.",
    s_calllog: "Chaque appel effectué sur la VM",
    calls_fmt: "{n} appels, dans l'ordre où ils se sont produits",
    showcalls: "Afficher la liste complète des appels (pour lecteurs techniques)",
    share_h: "L'ajouter à la liste publique de menaces de malpeel (facultatif)",
    share_p: "Cela aide les autres et les professionnels de la sécurité. GitHub s'ouvre dans un nouvel onglet avec les détails ci-dessous déjà remplis. Vous pouvez tout lire et modifier avant de publier, et rien n'est envoyé sans cela. Il faut un compte GitHub gratuit. Le fichier et son nom ne sont jamais inclus.",
    share_b: "Vérifier et partager sur GitHub",
    s_report: "Signaler ce logiciel malveillant",
    report_lead: "Signaler aide les autres. Choisissez où vous êtes :",
    s_virtual: "Ce qu'il a fait sur la VM",
    virt_ran: "Ceci s'est exécuté sur une VM, sans disque réel ni internet. La VM a été détruite à la fin de l'analyse.",
    s_connections: "Connexions",
    s_breach: "Le garde anti-intrusion a arrêté cette analyse",
    breach_body: "L'analyse a été arrêtée, le fichier a été effacé de cette page, et un nouvel analyseur a démarré. N'ouvrez pas ce fichier. Une page web ne peut pas supprimer des fichiers sur votre ordinateur, alors supprimez-le vous-même et videz la corbeille.",
    net: "réseau", data: "données",
  },
};

let LANG = "en";
function pickLang(saved) {
  const want = saved || (navigator.languages || [navigator.language || "en"]).map((l) => l.slice(0, 2).toLowerCase()).find((l) => CAT[l]) || "en";
  setLang(want); return LANG;
}
function setLang(code) {
  LANG = CAT[code] ? code : "en";
  document.documentElement.lang = LANG;
  document.documentElement.dir = RTL.has(LANG) ? "rtl" : "ltr";
}
function cur() { return LANG; }
function t(key) { return (CAT[LANG] && CAT[LANG][key]) ?? CAT.en[key] ?? key; }

// Reassemble the "what it is" sentence in the chosen language.
function whatItIs(tldr) {
  const label = tldr.what_label || "", other = !tldr.what_base || tldr.what_base === "other";
  const base = other && label && LANG === "en" ? label[0].toUpperCase() + label.slice(1) : t("base_" + (tldr.what_base || "other"));
  const traits = (tldr.what_traits || []).map((x) => t("trait_" + x)).filter(Boolean);
  if (!traits.length) return base + (tldr.packed ? t("base_only_packed") : "");
  const joined = traits.length === 1 ? traits[0] : traits.slice(0, -1).join(", ") + " " + t("and") + " " + traits.at(-1);
  return `${base} ${t("that")} ${joined}${tldr.packed ? "; " + t("packed") : ""}`;
}
function behavior(code, extra) {
  if (code === "raw") return extra;
  const base = t("b_" + code);
  return extra ? `${base}: ${extra}` : base;
}
// Advice blocks, keyed, so they translate. Returns [{head, steps[]}].
function adviceBlocks(key) {
  if (key === "malware") return [
    { head: t("adv_never"), steps: [t("a_delete"), t("a_norename"), t("a_av")] },
    { head: t("adv_ran"), steps: [t("a_disconnect"), t("a_passwords"), t("a_sessions"), t("a_watch"), t("a_crypto"), t("a_wipe"), t("a_it")] }];
  if (key === "partial") return [{ head: t("adv_open"), steps: [t("a_unlock"), t("a_vt2"), t("a_lockedmail"), t("a_unsure")] }];
  if (key === "suspicious") return [{ head: t("adv_before"), steps: [t("a_vt"), t("a_confirm")] }];
  return [{ head: t("adv_before"), steps: [t("a_vt"), t("a_trust")] }];
}

function missed(m) { return t("m_" + m[0]).replace("{name}", m[1] || t("m_file")).replace("{n}", m[2] ? m[2].toLocaleString() : t("m_some")); }
// The protection guide. Each entry starts with a short bold sentence, then the explanation. Facts checked 22 December 2026.
const GUIDE = {
 en: { title: "Protect your computer and phone", lead: "You don't need to do all of this today. The first five steps stop most attacks. All of it is free.", checked: "Checked in December 2026. Menu names can differ a little between versions and phone makers. Never buy security software from a pop-up.", parts: [
  ["Start here: five steps that stop most attacks", [
   "Turn on automatic updates. Most break-ins use holes that were already fixed. Update your computer, phone, browser and apps.",
   "Use a different password for every account. A password manager remembers them for you. The one built into your browser or phone is fine. Use a passkey where a site offers it.",
   "Turn on two-step sign-in. Start with your email, because it can reset everything else. An authenticator app is safer than a text message.",
   "Keep a backup that isn't always connected. Copy your files to a drive, then unplug it. That way ransomware can't reach it.",
   "Never paste a command that a website gives you. A page that says \"press Windows+R\", \"open Terminal\" or \"prove you're human\" by pasting something is trying to infect you."], 1],
  ["Rules of the internet: do", ["Check the address before you sign in. Read the part just before the first single slash. \"paypal.com.login-help.net\" belongs to login-help.net, not PayPal.", "Type important addresses yourself. Use your own bookmark for your bank, email and shopping instead of a link someone sent.", "Check a surprise request another way. If your boss, a friend or family suddenly needs money or a code, call them on a number you already have. Voices and videos can be faked.", "Keep your birthday, address, school and travel plans private. Strangers use them to guess passwords and to sound like someone you know.", "Use a credit card or a service with buyer protection. It is much easier to get your money back.", "Lock your screen and sign out on shared computers. A private window doesn't sign you out until you close it.", "Report and block. Reporting a scam account helps the next person. If someone threatens you, save the messages first.", "Ask for help early. Being tricked is nothing to be ashamed of, and the first hour matters most."]],
  ["Rules of the internet: don't", ["Don't trust a padlock alone. It means the connection is private. Scam sites have padlocks too.", "Don't use the same password twice. When one site leaks, criminals try that password everywhere.", "Don't allow notifications from sites you don't know. That is how fake virus warnings get onto your screen.", "Don't share a photo of your ID, card or tickets. The numbers and barcodes are enough to misuse them.", "Don't send private pictures to someone you only know online. Blackmail often starts this way. If it happens, don't pay, and tell someone you trust.", "Don't turn off your antivirus because a download tells you to. A real program almost never needs that.", "Don't scan random QR codes. Treat one like a link from a stranger, and check the address it opens.", "Don't believe a prize, job or investment that is too good. Guaranteed profit and easy money are the oldest tricks there are."]],
  ["Windows", [
   "Check that you still get updates. Go to Settings, then Windows Update. Windows 10 stopped getting normal updates in October 2025. Home users can enroll in Extended Security Updates on that same screen, which run until October 12, 2027. Moving to Windows 11 is better if your PC can.",
   "Keep Windows Security on. It is built in and free, and enough for most people. Open it and check that every shield is green.",
   "Turn on ransomware protection. In Windows Security, open Virus & threat protection, then Manage ransomware protection. It can block some games and apps until you allow them.",
   "Show file extensions. In File Explorer choose View, Show, File name extensions. Then \"photo.jpg.exe\" can't pretend to be a photo.",
   "Don't click past the blue SmartScreen warning. It means Windows doesn't know the program. Stop and check where it came from.",
   "Say no to permission boxes you didn't expect. If Windows asks to let an app make changes and you didn't start anything, choose No."]],
  ["Mac", [
   "Macs get malware too. Most of it steals passwords and crypto, and it often comes from fake apps and pirated software.",
   "Update macOS. Go to System Settings, General, Software Update, and turn on automatic updates.",
   "Don't override the warning about an unknown developer. If an app tells you to right-click, open Privacy & Security, or use Terminal to get past the warning, delete it.",
   "Turn on FileVault. It is in System Settings, Privacy & Security. It protects your files if the Mac is stolen. Keep the recovery key somewhere safe.",
   "Be careful when an app asks for your Mac password. Fake apps show a password box to steal it. Only type it for something you started yourself."]],
  ["Linux", [
   "Install updates often. Turn on automatic security updates if your system offers them.",
   "Install from your system's own software store first. Look twice at outside sources, such as PPAs, the AUR and scripts from websites. Anyone can publish there.",
   "Don't pipe a website straight into a shell. Download the script, read it, then decide.",
   "Don't work as root. Use sudo only when you need it.",
   "Turn on the firewall. If you use SSH, sign in with keys instead of passwords."]],
  ["Android phone", [
   "Install apps only from the Play Store or your phone maker's store. Links in texts, ads and chats that offer an app file are the most common way in.",
   "Leave Play Protect on. Open the Play Store, tap your picture, then Play Protect.",
   "Check what your apps can do. Be very careful with any app that asks for Accessibility access. Malware uses it to read your screen and press buttons for you.",
   "Consider Advanced Protection. On Android 16 or newer, look in Settings, Security & privacy. One switch turns on the strongest settings and blocks apps from outside the store.",
   "Replace a phone that no longer gets security updates. Look for the date of the last one in Settings under Security & privacy or About phone."]],
  ["iPhone and iPad", [
   "Turn on automatic updates. Go to Settings, General, Software Update.",
   "Turn on Stolen Device Protection. It is in Settings under Face ID & Passcode. It stops a thief who knows your passcode from taking over your account.",
   "Remove profiles you don't recognize. Look in Settings, General, VPN & Device Management. Most people should have nothing there.",
   "Ignore pop-ups saying your iPhone has a virus. A web page can't know that. Close the tab.",
   "Lockdown Mode is for people at special risk. Journalists and activists may need it. It switches off many features, so most people don't."]],
  ["Email, texts and calls", [
   "Slow down when a message is urgent. \"Your account closes today\" is meant to stop you from thinking. Go to the site yourself instead of using the link.",
   "Never share a sign-in code. No real company will ask you for it. Whoever asks is trying to get into your account.",
   "Don't let a caller control your computer. Microsoft, Apple and your bank don't phone you about a virus.",
   "Be careful with files you didn't expect, even from friends. Their account may be stolen. Ask them another way first.",
   "Gift cards and crypto are not payment. Anyone who asks you to pay a bill or a fine that way is a scammer."]],
  ["Downloads, games and browser add-ons", [
   "Avoid cracks, cheats and pirated programs. They are one of the most common ways people get password stealers.",
   "Get programs from the maker's own site. Look at the address closely, because ads above search results can lead to copies.",
   "Keep few browser extensions. Remove the ones you don't use. An extension can often read every page you open.",
   "Use an ad blocker. It blocks many fake download buttons.",
   "Treat add-on skills for AI assistants like programs. The assistant does what they say, on your computer. Rankings and download counts can be faked, so get them only from a maker you know."]],
  ["Your home Wi-Fi", [
   "Change the router's admin password. This is not the Wi-Fi password. The default is often printed online.",
   "Update the router. Its app or settings page has an update button. Replace it if the maker has stopped updating it.",
   "Use WPA3 or WPA2 with a long Wi-Fi password. Turn off WPS.",
   "Put cameras, TVs and smart plugs on the guest network. Then a hacked gadget can't reach your computer."]],
  ["If you think you're already infected", [
   "Disconnect it from the internet first. Turn off Wi-Fi or unplug the cable.",
   "Change passwords from a different, clean device. Start with email, then banking. Sign out of all other sessions.",
   "Run a full scan with your antivirus. On Windows, also run the offline scan in Windows Security. It checks before malware can start.",
   "If it stole passwords or gave someone control, wipe it. Save only your own files, then reinstall the system. This is the only way to be sure.",
   "Call your bank if money or card details could be involved. Then report it to your country's cybercrime service."]]] },
 es: { title: "Protege tu computadora y tu teléfono", lead: "No tienes que hacer todo hoy. Los primeros cinco pasos detienen la mayoría de los ataques. Todo es gratis.", checked: "Revisado en diciembre de 2026. Los nombres de los menús pueden variar un poco según la versión y la marca. Nunca compres un programa de seguridad desde una ventana emergente.", parts: [
  ["Empieza aquí: cinco pasos que detienen la mayoría de los ataques", [
   "Activa las actualizaciones automáticas. La mayoría de los ataques usan fallos que ya se habían corregido. Actualiza la computadora, el teléfono, el navegador y las aplicaciones.",
   "Usa una contraseña distinta en cada cuenta. Un gestor de contraseñas las recuerda por ti. El de tu navegador o teléfono sirve. Usa una clave de acceso (passkey) donde el sitio la ofrezca.",
   "Activa la verificación en dos pasos. Empieza por el correo, porque permite restablecer todo lo demás. Una aplicación de autenticación es más segura que un SMS.",
   "Guarda una copia que no esté siempre conectada. Copia tus archivos a un disco y desconéctalo. Así el ransomware no puede alcanzarlo.",
   "Nunca pegues un comando que te dé una página web. Una página que te pide pulsar \"Windows+R\", abrir la Terminal o \"demostrar que eres humano\" pegando algo intenta infectarte."], 1],
  ["Reglas de internet: sí", ["Revisa la dirección antes de iniciar sesión. Lee la parte justo antes de la primera barra sencilla. \"paypal.com.login-help.net\" pertenece a login-help.net, no a PayPal.", "Escribe tú las direcciones importantes. Usa tu propio marcador para el banco, el correo y las compras en vez de un enlace que te enviaron.", "Confirma por otro medio una petición inesperada. Si tu jefe, un amigo o un familiar necesita de repente dinero o un código, llámalo a un número que ya tengas. Las voces y los videos se pueden falsificar.", "Mantén en privado tu cumpleaños, dirección, escuela y viajes. Los desconocidos los usan para adivinar contraseñas y hacerse pasar por alguien que conoces.", "Paga con tarjeta de crédito o un servicio con protección al comprador. Así es mucho más fácil recuperar el dinero.", "Bloquea la pantalla y cierra sesión en computadoras compartidas. Una ventana privada no cierra tu sesión hasta que la cierras.", "Denuncia y bloquea. Denunciar una cuenta fraudulenta ayuda a la siguiente persona. Si alguien te amenaza, guarda antes los mensajes.", "Pide ayuda pronto. Caer en un engaño no es motivo de vergüenza, y la primera hora es la más importante."]],
  ["Reglas de internet: no", ["No confíes solo en el candado. Significa que la conexión es privada. Los sitios de estafas también lo tienen.", "No uses la misma contraseña dos veces. Cuando un sitio la filtra, los delincuentes la prueban en todas partes.", "No permitas notificaciones de sitios que no conoces. Así aparecen los falsos avisos de virus en tu pantalla.", "No compartas fotos de tu identificación, tarjeta o boletos. Los números y códigos de barras bastan para usarlos mal.", "No envíes fotos íntimas a alguien que solo conoces en línea. El chantaje suele empezar así. Si ocurre, no pagues y cuéntaselo a alguien de confianza.", "No apagues tu antivirus porque una descarga te lo pida. Un programa real casi nunca lo necesita.", "No escanees códigos QR al azar. Trátalos como el enlace de un desconocido y revisa la dirección que abren.", "No creas en premios, empleos o inversiones demasiado buenos. La ganancia garantizada y el dinero fácil son los trucos más viejos."]],
  ["Windows", [
   "Comprueba que sigues recibiendo actualizaciones. Ve a Configuración y luego a Windows Update. Windows 10 dejó de recibir las normales en octubre de 2025. En esa misma pantalla puedes inscribirte en las actualizaciones de seguridad extendidas, que llegan hasta el 12 de octubre de 2027. Si tu PC puede, es mejor pasar a Windows 11.",
   "Mantén activada Seguridad de Windows. Viene incluida, es gratis y basta para la mayoría. Ábrela y comprueba que todos los escudos estén en verde.",
   "Activa la protección contra ransomware. En Seguridad de Windows abre Protección contra virus y amenazas y luego Administrar la protección contra ransomware. Puede bloquear algunos juegos y programas hasta que los permitas.",
   "Muestra las extensiones de archivo. En el Explorador elige Ver, Mostrar, Extensiones de nombre de archivo. Así \"foto.jpg.exe\" no puede hacerse pasar por una foto.",
   "No ignores el aviso azul de SmartScreen. Significa que Windows no conoce el programa. Detente y comprueba de dónde viene.",
   "Di que no a los permisos que no esperabas. Si Windows pregunta si una aplicación puede hacer cambios y tú no iniciaste nada, elige No."]],
  ["Mac", [
   "Las Mac también tienen malware. La mayoría roba contraseñas y criptomonedas, y suele venir de aplicaciones falsas y programas pirata.",
   "Actualiza macOS. Ve a Ajustes del Sistema, General, Actualización de software, y activa las automáticas.",
   "No te saltes el aviso de desarrollador desconocido. Si una aplicación te pide hacer clic derecho, abrir Privacidad y seguridad o usar la Terminal para evitar el aviso, elimínala.",
   "Activa FileVault. Está en Ajustes del Sistema, Privacidad y seguridad. Protege tus archivos si te roban la Mac. Guarda la clave de recuperación en un lugar seguro.",
   "Ten cuidado cuando una aplicación pida la contraseña de tu Mac. Las falsas muestran esa ventana para robarla. Escríbela solo para algo que tú iniciaste."]],
  ["Linux", [
   "Instala las actualizaciones a menudo. Activa las de seguridad automáticas si tu sistema las ofrece.",
   "Instala primero desde la tienda de tu sistema. Revisa dos veces las fuentes externas, como los PPA, el AUR y los scripts de páginas web. Cualquiera puede publicar ahí.",
   "No envíes una página web directamente a la terminal. Descarga el script, léelo y luego decide.",
   "No trabajes como root. Usa sudo solo cuando haga falta.",
   "Activa el cortafuegos. Si usas SSH, entra con claves en lugar de contraseñas."]],
  ["Teléfono Android", [
   "Instala aplicaciones solo desde Play Store o la tienda de tu fabricante. Los enlaces en mensajes, anuncios y chats que ofrecen un archivo de aplicación son la entrada más común.",
   "Deja activado Play Protect. Abre Play Store, toca tu foto y luego Play Protect.",
   "Revisa lo que pueden hacer tus aplicaciones. Ten mucho cuidado con las que piden acceso de Accesibilidad. El malware lo usa para leer tu pantalla y pulsar botones por ti.",
   "Considera la Protección avanzada. En Android 16 o posterior, búscala en Ajustes, Seguridad y privacidad. Un solo interruptor activa lo más fuerte y bloquea aplicaciones de fuera de la tienda.",
   "Cambia un teléfono que ya no reciba parches de seguridad. Busca la fecha del último en Ajustes, en Seguridad y privacidad o Acerca del teléfono."]],
  ["iPhone y iPad", [
   "Activa las actualizaciones automáticas. Ve a Ajustes, General, Actualización de software.",
   "Activa la Protección en caso de robo del dispositivo. Está en Ajustes, en Face ID y código. Impide que un ladrón que sabe tu código tome tu cuenta.",
   "Elimina los perfiles que no reconozcas. Mira en Ajustes, General, VPN y gestión de dispositivos. La mayoría de la gente no debería tener nada ahí.",
   "Ignora las ventanas que dicen que tu iPhone tiene un virus. Una página web no puede saberlo. Cierra la pestaña.",
   "El Modo de aislamiento es para personas con un riesgo especial. Puede servir a periodistas y activistas. Desactiva muchas funciones, así que la mayoría no lo necesita."]],
  ["Correos, mensajes y llamadas", [
   "Ve despacio cuando un mensaje sea urgente. \"Tu cuenta se cierra hoy\" busca que no pienses. Entra tú al sitio en vez de usar el enlace.",
   "Nunca compartas un código de inicio de sesión. Ninguna empresa real te lo pedirá. Quien lo pide intenta entrar en tu cuenta.",
   "No dejes que quien te llama controle tu computadora. Microsoft, Apple y tu banco no llaman por un virus.",
   "Cuidado con los archivos que no esperabas, incluso de amigos. Pueden haberles robado la cuenta. Pregúntales primero por otro medio.",
   "Las tarjetas de regalo y las criptomonedas no son una forma de pago. Quien te pide pagar así una factura o una multa es un estafador."]],
  ["Descargas, juegos y extensiones", [
   "Evita los cracks, trucos y programas pirata. Son una de las formas más comunes de recibir ladrones de contraseñas.",
   "Descarga los programas del sitio oficial. Mira bien la dirección, porque los anuncios sobre los resultados de búsqueda pueden llevar a copias.",
   "Ten pocas extensiones en el navegador. Quita las que no uses. Una extensión a menudo puede leer cada página que abres.",
   "Usa un bloqueador de anuncios. Elimina muchos botones de descarga falsos.",
   "Trata las habilidades para asistentes de IA como si fueran programas. El asistente hace lo que dicen, en tu computadora. Las listas de popularidad y las descargas se pueden falsificar, así que úsalas solo de un creador que conozcas."]],
  ["El Wi-Fi de tu casa", [
   "Cambia la contraseña de administrador del router. No es la del Wi-Fi. La original suele estar publicada en internet.",
   "Actualiza el router. Su aplicación o página de ajustes tiene un botón para hacerlo. Cámbialo si el fabricante ya no lo actualiza.",
   "Usa WPA3 o WPA2 con una contraseña larga. Desactiva WPS.",
   "Pon cámaras, televisores y enchufes inteligentes en la red de invitados. Así un aparato atacado no llega a tu computadora."]],
  ["Si crees que ya estás infectado", [
   "Primero desconéctalo de internet. Apaga el Wi-Fi o quita el cable.",
   "Cambia las contraseñas desde otro dispositivo limpio. Empieza por el correo y luego el banco. Cierra todas las demás sesiones.",
   "Haz un análisis completo con tu antivirus. En Windows, haz también el examen sin conexión en Seguridad de Windows. Revisa antes de que el malware pueda iniciarse.",
   "Si robó contraseñas o dio el control a alguien, borra el equipo. Guarda solo tus propios archivos y reinstala el sistema. Es la única forma de estar seguro.",
   "Llama a tu banco si puede haber dinero o tarjetas en riesgo. Después denúncialo al servicio de ciberdelitos de tu país."]]] },
 fr: { title: "Protéger votre ordinateur et votre téléphone", lead: "Inutile de tout faire aujourd'hui. Les cinq premières étapes arrêtent la plupart des attaques. Tout est gratuit.", checked: "Vérifié en décembre 2026. Le nom des menus peut varier selon la version et la marque. N'achetez jamais un logiciel de sécurité depuis une fenêtre surgissante.", parts: [
  ["Commencez ici : cinq étapes qui arrêtent la plupart des attaques", [
   "Activez les mises à jour automatiques. La plupart des intrusions passent par des failles déjà corrigées. Mettez à jour l'ordinateur, le téléphone, le navigateur et les applications.",
   "Utilisez un mot de passe différent pour chaque compte. Un gestionnaire de mots de passe les retient pour vous. Celui du navigateur ou du téléphone convient. Utilisez une clé d'accès (passkey) quand un site le propose.",
   "Activez la double authentification. Commencez par l'e-mail, car il permet de réinitialiser tout le reste. Une application d'authentification est plus sûre qu'un SMS.",
   "Gardez une sauvegarde qui n'est pas toujours branchée. Copiez vos fichiers sur un disque, puis débranchez-le. Un rançongiciel ne pourra pas l'atteindre.",
   "Ne collez jamais une commande donnée par un site web. Une page qui demande \"Windows+R\", d'ouvrir le Terminal ou de \"prouver que vous êtes humain\" en collant quelque chose cherche à vous infecter."], 1],
  ["Règles d'internet : à faire", ["Vérifiez l'adresse avant de vous connecter. Lisez la partie juste avant la première barre oblique simple. \"paypal.com.login-help.net\" appartient à login-help.net, pas à PayPal.", "Tapez vous-même les adresses importantes. Utilisez votre propre favori pour la banque, l'e-mail et les achats plutôt qu'un lien reçu.", "Vérifiez autrement une demande surprenante. Si votre patron, un ami ou un proche a soudain besoin d'argent ou d'un code, appelez-le à un numéro que vous avez déjà. Les voix et les vidéos peuvent être imitées.", "Gardez privés votre anniversaire, adresse, école et voyages. Des inconnus s'en servent pour deviner vos mots de passe et se faire passer pour un proche.", "Payez par carte de crédit ou avec un service qui protège l'acheteur. Il est bien plus facile de récupérer votre argent.", "Verrouillez l'écran et déconnectez-vous sur les ordinateurs partagés. Une fenêtre privée ne vous déconnecte que lorsqu'elle est fermée.", "Signalez et bloquez. Signaler un compte frauduleux aide la personne suivante. Si quelqu'un vous menace, gardez d'abord les messages.", "Demandez vite de l'aide. Se faire piéger n'a rien de honteux, et la première heure compte le plus."]],
  ["Règles d'internet : à éviter", ["Ne vous fiez pas au seul cadenas. Il indique que la connexion est privée. Les sites frauduleux en ont aussi.", "N'utilisez pas deux fois le même mot de passe. Quand un site le laisse fuir, les criminels l'essaient partout.", "N'autorisez pas les notifications de sites inconnus. C'est ainsi que de fausses alertes de virus arrivent sur votre écran.", "Ne partagez pas de photo de vos papiers, carte ou billets. Les numéros et codes-barres suffisent pour en abuser.", "N'envoyez pas de photos intimes à quelqu'un que vous ne connaissez qu'en ligne. Le chantage commence souvent ainsi. Si cela arrive, ne payez pas et parlez-en à une personne de confiance.", "Ne désactivez pas l'antivirus parce qu'un téléchargement le demande. Un vrai programme n'en a presque jamais besoin.", "Ne scannez pas de codes QR au hasard. Traitez-les comme le lien d'un inconnu et vérifiez l'adresse ouverte.", "Ne croyez pas à un prix, un emploi ou un placement trop beau. Le gain garanti et l'argent facile sont les plus vieux pièges."]],
  ["Windows", [
   "Vérifiez que vous recevez encore des mises à jour. Allez dans Paramètres, puis Windows Update. Windows 10 ne reçoit plus les mises à jour normales depuis octobre 2025. Le même écran permet de s'inscrire aux mises à jour de sécurité étendues, valables jusqu'au 12 octobre 2027. Passer à Windows 11 est préférable si votre PC le permet.",
   "Gardez Sécurité Windows activée. Elle est intégrée, gratuite et suffit à la plupart des gens. Ouvrez-la et vérifiez que tout est au vert.",
   "Activez la protection contre les rançongiciels. Dans Sécurité Windows, ouvrez Protection contre les virus et menaces, puis Gérer la protection contre les ransomware. Elle peut bloquer certains jeux et logiciels tant que vous ne les autorisez pas.",
   "Affichez les extensions de fichiers. Dans l'Explorateur, choisissez Affichage, Afficher, Extensions de noms de fichiers. Ainsi \"photo.jpg.exe\" ne peut plus passer pour une photo.",
   "N'ignorez pas l'avertissement bleu de SmartScreen. Il signifie que Windows ne connaît pas le programme. Arrêtez-vous et vérifiez sa provenance.",
   "Refusez les autorisations inattendues. Si Windows demande d'autoriser des modifications alors que vous n'avez rien lancé, choisissez Non."]],
  ["Mac", [
   "Les Mac ont aussi des logiciels malveillants. La plupart volent des mots de passe et des cryptomonnaies, souvent via de fausses applications et des logiciels piratés.",
   "Mettez macOS à jour. Allez dans Réglages Système, Général, Mise à jour logicielle, et activez les mises à jour automatiques.",
   "Ne contournez pas l'avertissement de développeur inconnu. Si une application demande un clic droit, d'ouvrir Confidentialité et sécurité ou d'utiliser le Terminal pour l'éviter, supprimez-la.",
   "Activez FileVault. Il se trouve dans Réglages Système, Confidentialité et sécurité. Il protège vos fichiers en cas de vol. Gardez la clé de secours en lieu sûr.",
   "Méfiez-vous quand une application demande le mot de passe du Mac. Les fausses affichent cette fenêtre pour le voler. Ne le saisissez que pour une action que vous avez lancée."]],
  ["Linux", [
   "Installez souvent les mises à jour. Activez celles de sécurité automatiques si votre système les propose.",
   "Installez d'abord depuis la logithèque de votre système. Vérifiez deux fois les sources externes, comme les PPA, l'AUR et les scripts de sites web. N'importe qui peut y publier.",
   "N'envoyez pas une page web directement dans un terminal. Téléchargez le script, lisez-le, puis décidez.",
   "Ne travaillez pas en root. Utilisez sudo seulement si nécessaire.",
   "Activez le pare-feu. Si vous utilisez SSH, connectez-vous avec des clés plutôt que des mots de passe."]],
  ["Téléphone Android", [
   "Installez des applications uniquement depuis le Play Store ou la boutique du fabricant. Les liens dans les SMS, publicités et discussions qui proposent un fichier d'application sont l'entrée la plus courante.",
   "Laissez Play Protect activé. Ouvrez le Play Store, touchez votre photo, puis Play Protect.",
   "Vérifiez ce que vos applications peuvent faire. Méfiez-vous beaucoup de celles qui demandent l'accès Accessibilité. Les logiciels malveillants s'en servent pour lire l'écran et appuyer sur des boutons à votre place.",
   "Pensez à la Protection avancée. Sur Android 16 ou plus récent, cherchez dans Paramètres, Sécurité et confidentialité. Un seul bouton active les réglages les plus forts et bloque les applications hors boutique.",
   "Remplacez un téléphone qui ne reçoit plus de correctifs. La date du dernier se trouve dans Paramètres, sous Sécurité et confidentialité ou À propos du téléphone."]],
  ["iPhone et iPad", [
   "Activez les mises à jour automatiques. Allez dans Réglages, Général, Mise à jour logicielle.",
   "Activez la Protection en cas de vol de l'appareil. Elle est dans Réglages, sous Face ID et code. Elle empêche un voleur qui connaît votre code de prendre votre compte.",
   "Supprimez les profils inconnus. Regardez dans Réglages, Général, VPN et gestion de l'appareil. La plupart des gens ne devraient rien y avoir.",
   "Ignorez les fenêtres qui annoncent un virus sur votre iPhone. Une page web ne peut pas le savoir. Fermez l'onglet.",
   "Le mode Isolement vise les personnes très exposées. Il peut servir aux journalistes et militants. Il désactive beaucoup de fonctions, donc la plupart n'en ont pas besoin."]],
  ["E-mails, SMS et appels", [
   "Ralentissez quand un message est urgent. \"Votre compte ferme aujourd'hui\" sert à vous empêcher de réfléchir. Allez vous-même sur le site sans utiliser le lien.",
   "Ne partagez jamais un code de connexion. Aucune vraie entreprise ne le demande. Celui qui le demande essaie d'entrer dans votre compte.",
   "Ne laissez pas un appelant contrôler votre ordinateur. Microsoft, Apple et votre banque n'appellent pas pour un virus.",
   "Méfiez-vous des fichiers inattendus, même venant d'amis. Leur compte est peut-être volé. Demandez-leur d'abord par un autre moyen.",
   "Les cartes cadeaux et les cryptomonnaies ne servent pas à payer. Quiconque réclame une facture ou une amende ainsi est un escroc."]],
  ["Téléchargements, jeux et extensions", [
   "Évitez les cracks, les logiciels de triche et les programmes piratés. C'est l'une des façons les plus courantes d'attraper un voleur de mots de passe.",
   "Téléchargez depuis le site officiel. Regardez bien l'adresse, car les publicités au-dessus des résultats peuvent mener à des copies.",
   "Gardez peu d'extensions de navigateur. Supprimez celles que vous n'utilisez pas. Une extension peut souvent lire chaque page ouverte.",
   "Utilisez un bloqueur de publicités. Il supprime beaucoup de faux boutons de téléchargement.",
   "Traitez les compétences pour assistants IA comme des programmes. L’assistant fait ce qu’elles disent, sur votre ordinateur. Les classements et le nombre de téléchargements peuvent être truqués : ne les prenez que chez un auteur que vous connaissez."]],
  ["Votre Wi-Fi à la maison", [
   "Changez le mot de passe administrateur de la box ou du routeur. Ce n'est pas celui du Wi-Fi. Celui d'origine est souvent publié en ligne.",
   "Mettez le routeur à jour. Son application ou sa page de réglages a un bouton pour cela. Remplacez-le si le fabricant ne le met plus à jour.",
   "Utilisez WPA3 ou WPA2 avec un long mot de passe. Désactivez le WPS.",
   "Mettez caméras, téléviseurs et prises connectées sur le réseau invité. Un appareil piraté ne pourra pas atteindre votre ordinateur."]],
  ["Si vous pensez être déjà infecté", [
   "Déconnectez d'abord l'appareil d'internet. Coupez le Wi-Fi ou débranchez le câble.",
   "Changez vos mots de passe depuis un autre appareil sain. Commencez par l'e-mail, puis la banque. Fermez toutes les autres sessions.",
   "Lancez une analyse complète avec votre antivirus. Sous Windows, lancez aussi l'analyse hors ligne dans Sécurité Windows. Elle vérifie avant que le logiciel malveillant puisse démarrer.",
   "S'il a volé des mots de passe ou donné le contrôle à quelqu'un, effacez tout. Gardez seulement vos propres fichiers, puis réinstallez le système. C'est la seule façon d'être sûr.",
   "Appelez votre banque si de l'argent ou une carte peut être concerné. Signalez-le ensuite au service de cybercriminalité de votre pays."]]] },
};
function guide() { return GUIDE[LANG] || GUIDE.en; }
globalThis.I18N = { guide, missed, LANGS, RTL, pickLang, setLang, cur, t, whatItIs, behavior, adviceBlocks };
