// Language support for malpeel. Fully offline: every string is here, nothing is fetched.
// English, Spanish and French are authored here; more languages drop in as new blocks.
// Safety note: these should get a native-speaker review before a language is relied on.
// What is NEVER translated: evidence quoted from the file (paths, commands, addresses, the call list).

const LANGS = { en: "English", es: "Español", fr: "Français" };
const RTL = new Set(["ar", "he", "fa", "ur"]);

const CAT = {
  en: {
    _name: "English",
    beta: "Beta", betanote: "malpeel is in beta. It is still being tested and can be wrong. Don't rely on it alone.",
    hero: "Drop a file you don't trust.",
    lead: "Nothing runs on your computer. Scripts and packed programs only run on a VM with no disk and no internet, which is destroyed after every scan.",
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
    a_delete: "Delete the file and empty the recycle bin.",
    a_norename: "Don't rename it or open it to check.",
    a_disconnect: "Disconnect that computer from the internet.",
    a_passwords: "From a different, clean device, change passwords. Start with email, then banking.",
    a_sessions: "Sign out of all sessions everywhere. Stolen sessions can get past passwords and 2FA.",
    a_crypto: "Move any crypto to a brand-new wallet and replace API keys.",
    a_wipe: "Back up personal files only, then wipe the drive and reinstall the system from a USB made on a clean computer.",
    a_it: "If this is a work computer, tell your IT team before you wipe it.",
    a_vt: "Look the fingerprint up on VirusTotal. This scan can miss packed malware.",
    a_trust: "Only run it if you trust where it came from.",
    a_confirm: "Download it again from the maker's own site and compare fingerprints. If you can't confirm where it came from, delete it.",
    // sections
    s_calllog: "Every call it made on the sealed PC",
    calls_fmt: "{n} calls, in the order they happened",
    showcalls: "Show the full call list (for technical readers)",
    share_h: "Add it to malpeel's public threat list (optional)",
    share_p: "This helps other people and security workers. It opens GitHub in a new tab with the details below filled in. You can read and change everything before you post, and nothing is sent unless you do. You need a free GitHub account. The file and its name are never included.",
    share_b: "Review and share on GitHub",
    s_report: "Report this malware",
    report_lead: "Reporting helps others. Pick where you are:",
    s_virtual: "What it did on the sealed PC",
    virt_ran: "This ran on a VM, with no real disk and no internet. The VM was destroyed when the scan ended.",
    s_connections: "Connections",
    s_breach: "Breach guard stopped this scan",
    breach_body: "The scan was shut down, the file was wiped from this page, and a fresh scanner was started. Don't open that file. A web page can't delete files on your computer, so delete it yourself and empty the trash.",
    net: "network", data: "data",
  },
  es: {
    _name: "Español",
    beta: "Beta", betanote: "malpeel está en beta. Todavía se está probando y puede equivocarse. No dependas solo de él.",
    hero: "Suelta un archivo en el que no confíes.",
    lead: "Nada se ejecuta en tu computadora. Los scripts y los programas comprimidos solo se ejecutan en una PC simulada, sin disco ni internet, que se destruye después de cada análisis.",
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
    a_wipe: "Respalda solo los archivos personales, luego borra el disco y reinstala el sistema desde un USB creado en una computadora limpia.",
    a_it: "Si es una computadora del trabajo, avisa a tu equipo de TI antes de borrarla.",
    a_vt: "Busca la huella en VirusTotal. Este análisis puede no detectar malware comprimido.",
    a_trust: "Ejecútalo solo si confías en su procedencia.",
    a_confirm: "Descárgalo de nuevo desde el sitio oficial del fabricante y compara las huellas. Si no puedes confirmar su origen, elimínalo.",
    s_calllog: "Cada llamada que hizo en la PC sellada",
    calls_fmt: "{n} llamadas, en el orden en que ocurrieron",
    showcalls: "Mostrar la lista completa de llamadas (para lectores técnicos)",
    share_h: "Añádelo a la lista pública de amenazas de malpeel (opcional)",
    share_p: "Esto ayuda a otras personas y a quienes trabajan en seguridad. Abre GitHub en una pestaña nueva con los datos de abajo ya escritos. Puedes leer y cambiar todo antes de publicar, y no se envía nada si no lo haces. Necesitas una cuenta gratuita de GitHub. El archivo y su nombre nunca se incluyen.",
    share_b: "Revisar y compartir en GitHub",
    s_report: "Reportar este malware",
    report_lead: "Reportar ayuda a los demás. Elige dónde estás:",
    s_virtual: "Qué hizo en la PC sellada",
    virt_ran: "Esto se ejecutó en una PC simulada hecha de matemáticas, sin disco real ni internet. La PC simulada se destruyó al terminar el análisis.",
    s_connections: "Conexiones",
    s_breach: "El guardián de brechas detuvo este análisis",
    breach_body: "El análisis se detuvo, el archivo se borró de esta página y se inició un analizador nuevo. No abras ese archivo. Una página web no puede borrar archivos de tu computadora, así que elimínalo tú y vacía la papelera.",
    net: "red", data: "datos",
  },
  fr: {
    _name: "Français",
    beta: "Bêta", betanote: "malpeel est en version bêta. Il est encore en test et peut se tromper. Ne vous fiez pas à lui seul.",
    hero: "Déposez un fichier dont vous vous méfiez.",
    lead: "Rien ne s'exécute sur votre ordinateur. Les scripts et les programmes compressés ne s'exécutent que sur un PC simulé, sans disque ni internet, détruit après chaque analyse.",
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
    a_wipe: "Sauvegardez uniquement les fichiers personnels, puis effacez le disque et réinstallez le système depuis une clé USB créée sur un ordinateur sain.",
    a_it: "Si c'est un ordinateur professionnel, prévenez votre équipe informatique avant de l'effacer.",
    a_vt: "Recherchez l'empreinte sur VirusTotal. Cette analyse peut manquer les logiciels malveillants compressés.",
    a_trust: "Ne l'exécutez que si vous faites confiance à sa provenance.",
    a_confirm: "Téléchargez-le à nouveau depuis le site officiel de l'éditeur et comparez les empreintes. Si vous ne pouvez pas confirmer son origine, supprimez-le.",
    s_calllog: "Chaque appel effectué sur le PC scellé",
    calls_fmt: "{n} appels, dans l'ordre où ils se sont produits",
    showcalls: "Afficher la liste complète des appels (pour lecteurs techniques)",
    share_h: "L'ajouter à la liste publique de menaces de malpeel (facultatif)",
    share_p: "Cela aide les autres et les professionnels de la sécurité. GitHub s'ouvre dans un nouvel onglet avec les détails ci-dessous déjà remplis. Vous pouvez tout lire et modifier avant de publier, et rien n'est envoyé sans cela. Il faut un compte GitHub gratuit. Le fichier et son nom ne sont jamais inclus.",
    share_b: "Vérifier et partager sur GitHub",
    s_report: "Signaler ce logiciel malveillant",
    report_lead: "Signaler aide les autres. Choisissez où vous êtes :",
    s_virtual: "Ce qu'il a fait sur le PC scellé",
    virt_ran: "Ceci s'est exécuté sur un PC simulé fait de mathématiques, sans disque réel ni internet. Le PC simulé a été détruit à la fin de l'analyse.",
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
    { head: t("adv_never"), steps: [t("a_delete"), t("a_norename")] },
    { head: t("adv_ran"), steps: [t("a_disconnect"), t("a_passwords"), t("a_sessions"), t("a_crypto"), t("a_wipe"), t("a_it")] }];
  if (key === "suspicious") return [{ head: t("adv_before"), steps: [t("a_vt"), t("a_confirm")] }];
  return [{ head: t("adv_before"), steps: [t("a_vt"), t("a_trust")] }];
}

globalThis.I18N = { LANGS, RTL, pickLang, setLang, cur, t, whatItIs, behavior, adviceBlocks };
