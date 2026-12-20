#!/usr/bin/env python3
"""
filescan - moteur d'analyse STATIQUE multi-formats (aucun fichier n'est jamais exécuté).

Le modèle ML ne comprend que les en-têtes d'exécutables Windows (PE). Ce moteur l'entoure pour que
N'IMPORTE QUEL fichier soit examiné :

  1. identification du vrai type par les octets magiques (pas par l'extension) ;
  2. ouverture récursive des conteneurs (zip, docx/xlsx/pptx, jar, tar, gz, bz2, xz, e-mails .eml) avec
     des garde-fous anti « bombes » (profondeur, nombre de membres, octets décompressés, durée) ;
  3. règles par format : PDF (JavaScript, Launch, fichiers embarqués...), Office (macros, modèles
     distants, DDE), scripts (PowerShell/VBS/JS/BAT/Python : suppression de copies fantômes, chiffrement
     de fichiers, téléchargement...), LNK, RTF, OLE ;
  4. règles transverses : exécutable déguisé (« facture.pdf.exe », PE dans un .pdf), PE caché dans un
     document, fichier « .docx » devenu aléatoire (signe de chiffrement), note de rançon, extension de
     ransomware connue ;
  5. les PE (y compris ceux extraits d'archives) passent par le modèle ML via `ctx.pe_scorer`.

Chaque indicateur porte un poids. risque = somme plafonnée à 100 ; >= 70 : SUSPECT, >= 30 : A_EXAMINER.
Un conteneur hérite du risque de son pire membre. Ce sont des heuristiques : voir README (limites).
"""
import bz2
import email
import gzip
import hashlib
import io
import lzma
import math
import re
import tarfile
import time
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass
from email import policy

SUSPECT_AT = 70
REVIEW_AT = 30

BTC_RE = re.compile(r"(?<![A-Za-z0-9])(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})(?![A-Za-z0-9])")


@dataclass
class Limits:
    max_depth: int = 3                  # niveaux d'archives imbriquées
    max_members: int = 5000             # fichiers examinés au total (tous conteneurs confondus)
    max_member_bytes: int = 64 << 20    # taille décompressée max d'un membre (au-delà : analyse partielle)
    max_total_bytes: int = 256 << 20    # octets décompressés max au total
    max_seconds: float = 30.0           # budget de temps
    scan_bytes: int = 32 << 20          # fenêtre de recherche de motifs (début ; la fin est ajoutée)


class Ctx:
    def __init__(self, limits=None, pe_scorer=None, allow=None):
        self.limits = limits or Limits()
        self.pe_scorer = pe_scorer      # callable(data) -> (score, threshold, features) ; ValueError si PE invalide
        self.allow = allow or frozenset()   # SHA-256 de fichiers connus et validés : jamais analysés ni signalés
        self.deadline = time.monotonic() + self.limits.max_seconds
        self.members = 0
        self.bytes = 0
        self.stopped = False            # un garde-fou global a été déclenché

    def expired(self):
        return time.monotonic() > self.deadline


# ------------------------------------------------------------------ constantes
EXEC_TYPES = {"pe", "elf", "macho"}
ARCHIVE_TYPES = {"zip", "tar", "gzip", "bzip2", "xz"}
UNINSPECTED = {"7z": "7-Zip", "rar": "RAR", "zstd": "Zstandard", "cab": "CAB", "iso": "image ISO",
               "vhd": "disque virtuel (VHD/VHDX)"}
MEDIA_MAGICS = [(b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"),
                (b"ID3", "audio"), (b"OggS", "audio"), (b"fLaC", "audio")]
SCRIPT_EXT = {"ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "sh", "bash", "py",
              "pl", "rb", "php", "reg", "sct", "vba"}
DOC_EXT = {"pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "txt", "rtf", "csv", "odt",
           "ods", "odp", "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "zip", "html", "htm"}
EXEC_EXT = {"exe", "scr", "com", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "ps1", "jar",
            "msi", "dll", "cpl", "pif"}
RISKY_FIRST = EXEC_EXT | {"docm", "xlsm", "pptm", "xlam", "sys", "ocx", "iso", "img", "sh", "py", "zip", "7z", "rar"}
DOUBLE_EXT_RE = re.compile(r"\.(?:" + "|".join(sorted(DOC_EXT)) + r")\s*\.(?:" + "|".join(sorted(EXEC_EXT)) + r")$", re.I)
# extension -> types réels acceptables (utilisé pour repérer un fichier « chiffré » qui a gardé son extension)
EXT_EXPECT = {"pdf": {"pdf"}, "png": {"png"}, "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "gif": {"gif"},
              "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"}, "odt": {"zip"}, "ods": {"zip"}, "odp": {"zip"},
              "zip": {"zip"}, "gz": {"gzip", "zlib"}, "7z": {"7z"}, "rar": {"rar"}}
# extensions ajoutées par des ransomwares connus (liste partielle, à enrichir) -> fichier probablement chiffré
RANSOM_EXT = {"locky", "zepto", "odin", "osiris", "wncry", "wcry", "wnry", "wncryt", "cerber", "cerber2", "cerber3",
              "crypz", "cryp1", "cryptolocker", "cryptowall", "ctbl", "ryk", "conti", "akira", "lockbit", "hive",
              "dharma", "phobos", "djvu", "djvuu", "gdcb", "krab", "blackcat", "lockedfile", "locked", "crypted",
              "encrypted", "crypt1", "cry", "petya", "wallet"}
RANSOM_NOTE_NAME_RE = re.compile(
    r"(?:how[-_ ]?to[-_ ]?(?:decrypt|recover|restore)|decrypt[-_ ]?(?:instruction|files|my)|restore[-_ ]?(?:my[-_ ]?)?files|"
    r"recover[-_ ]?(?:my[-_ ]?)?files|read[-_ ]?me[-_ ]?(?:to|for)[-_ ]?decrypt|help[-_ ]?decrypt|ransom|"
    r"your[-_ ]?files[-_ ]?(?:are|have)[-_ ]?(?:been[-_ ]?)?encrypted|@please_read_me@|!!!read[-_ ]?me!!!)", re.I)

# (id, ocurrences litérales minuscules, poids si exécutable/script, poids si autre contenu, message)
BEHAVIOUR = [
    ("shadow-delete", ["vssadmin delete shadows", "vssadmin.exe delete shadows", "vssadmin resize shadowstorage",
                       "wmic shadowcopy delete", "shadowcopy delete", "wbadmin delete catalog",
                       "wbadmin delete systemstatebackup", "delete shadows /all"], 55, 20,
     "suppression des copies fantômes / sauvegardes Windows (technique classique des ransomwares)"),
    ("recovery-off", ["recoveryenabled no", "bootstatuspolicy ignoreallfailures"], 45, 15,
     "désactivation de la récupération au démarrage (bcdedit)"),
    ("kill-backup", ["net stop vss", "net stop sql", "net stop veeam", "net stop backup", "net stop mysql",
                     "taskkill /f /im sql", "taskkill /f /im veeam", "taskkill /f /im oracle",
                     "taskkill /f /im mysql", "stop-service -name veeam"], 30, 0,
     "arrêt de services de base de données / sauvegarde (précède souvent le chiffrement)"),
    ("defender-off", ["disablerealtimemonitoring", "set-mppreference -disable", "add-mppreference -exclusionpath"], 25, 0,
     "désactivation ou contournement de Microsoft Defender"),
    ("clear-logs", ["wevtutil cl ", "wevtutil.exe cl ", "clear-eventlog"], 15, 0, "effacement des journaux d'événements"),
]

NOTE_CATS = {
    "files-encrypted": re.compile(
        r"(?:your|all (?:of )?your)[^.\n]{0,40}(?:files|data|documents|database|network)[^.\n]{0,50}"
        r"(?:encrypted|locked|stolen|inaccessible)|files (?:have been|are|were) (?:encrypted|locked)|"
        r"vos (?:fichiers|donn[ée]es)[^.\n]{0,40}(?:chiffr|crypt|verrouill)"),
    "decrypt": re.compile(
        r"decrypt(?:ion|or|ed|ing)?\b[^.\n]{0,40}(?:key|tool|software|service|files|data|id)|"
        r"(?:restore|recover|get back)[^.\n]{0,30}(?:your|the) (?:files|data)|d[ée]chiffr"),
    "payment": re.compile(r"\b(?:bitcoin|btc|monero|xmr|cryptocurrency|crypto-currency)\b"),
    "tor": re.compile(r"\.onion\b|tor browser|torproject\.org"),
    "pressure": re.compile(
        r"(?:within|in|before) \d+ ?(?:hours?|days?)|price (?:will )?(?:double|increase)|"
        r"do not (?:try to )?(?:rename|modify|delete|use third|contact (?:the )?(?:police|fbi))|permanently (?:lost|deleted)"),
    "leak": re.compile(r"(?:will be|to be) (?:published|leaked|sold|released)|"
                       r"(?:stole|stolen|downloaded|exfiltrated) (?:\w+ ){0,3}(?:data|files|documents)"),
    "victim-id": re.compile(r"(?:personal|unique|victim|your) (?:id|identification|key)\b"),
}

# --- scripts
RE_PS_ENC = re.compile(r"-e(?:nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}|frombase64string")
RE_PS_EXEC = re.compile(r"\biex\b|invoke-expression|assembly\]::load|assembly\.load|\[system\.reflection")
RE_DOWNLOAD = re.compile(r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient|bitsadmin.{0,30}/transfer|"
                         r"certutil.{0,50}-urlcache|start-bitstransfer|msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|"
                         r"urllib\.request|requests\.get|curl .{0,60}\|\s*(?:ba)?sh|wget .{0,60}\|\s*(?:ba)?sh")
RE_HIDDEN = re.compile(r"-executionpolicy\s+bypass|-ep\s+bypass|-windowstyle\s+hidden|-w\s+hidden|-nop\b")
RE_CRYPTO = re.compile(r"aesmanaged|aescryptoserviceprovider|rijndaelmanaged|createencryptor|rsacryptoserviceprovider|"
                       r"from cryptography|import cryptography|crypto\.cipher|fernet|aes\.new|openssl enc|nacl\.")
RE_WALK = re.compile(r"get-childitem|getfiles\(|os\.walk|glob\.glob|rglob\(|for /r |dir /s|find [/.~] .{0,20}-type f")
RE_WRITE = re.compile(r"writeallbytes|set-content|move-item|rename-item|os\.rename|os\.replace|shutil\.move|\.write\(|\bren \b|\bmv \b")
RE_WSHELL = re.compile(r"wscript\.shell|shell\.application|createobject\(\s*[\"']wscript")
RE_OBFUSC = re.compile(r"eval\(.{0,80}(?:unescape|fromcharcode)|(?:unescape|fromcharcode)\(.{0,80}eval\(|"
                       r"(?:chr\(\d+\)\s*&\s*){6,}|(?:\^\w){8,}")
RE_LOOKS_SCRIPT = re.compile(r"\bpowershell\b|wscript\.shell|createobject\(|@echo off|\binvoke-expression\b|^#!/", re.I | re.M)
RE_EML_HEAD = re.compile(rb"(?im)^MIME-Version:")

PDF_NAME_RE = re.compile(rb"/[A-Za-z0-9#]{2,30}")
PDF_KEYS = {b"JavaScript", b"JS", b"Launch", b"OpenAction", b"AA", b"EmbeddedFile", b"RichMedia", b"XFA",
            b"SubmitForm", b"ImportData", b"GoToE", b"Encrypt"}
PDF_JS_CODE_RE = re.compile(rb"app\.(?:alert|launchURL|execMenuItem)|this\.exportDataObject|util\.printf|"
                            rb"Collab\.\w+|String\.fromCharCode|unescape\(|eval\(")
PDF_JS_OBF_RE = re.compile(rb"unescape\(|String\.fromCharCode|eval\(")
STREAM_RE = re.compile(rb"stream(?:\r\n|\n|\r)")
HASHCHAR_RE = re.compile(rb"#([0-9A-Fa-f]{2})")


# ------------------------------------------------------------------ outils
def ext_of(name):
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def add(node, fid, weight, msg):
    node["findings"].append({"id": fid, "weight": weight, "msg": msg})


def window(data, limit):
    return data if len(data) <= limit else data[:limit] + data[-(4 << 20):]


def is_text(head):
    if not head:
        return True
    if head.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    if b"\x00" in head:
        return False
    return len(head.translate(None, bytes({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100))))) / len(head) < 0.30


def decode_text(data, limit):
    b = data[:limit]
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        return b.decode("utf-16", "ignore")
    return b.decode("utf-8", "ignore")


def entropy(data):
    sample = data[:1 << 20]
    if not sample:
        return 0.0
    n = len(sample)
    return -sum(c / n * math.log2(c / n) for c in Counter(sample).values())


def sniff(data, name=""):
    head = data[:8192]
    ext = ext_of(name)
    m4 = head[:4]
    if head[:2] == b"MZ" and (b"\x00" in head[:0x40] or len(head) < 0x40):
        return "pe"
    if m4 == b"\x7fELF":
        return "elf"
    if m4 in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if m4 == b"\xca\xfe\xba\xbe":
        return "macho" if int.from_bytes(head[4:8], "big") < 45 else "java-class"
    if b"%PDF-" in head[:1024]:
        return "pdf"
    if m4 in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if head.startswith(b"{\\rtf"):
        return "rtf"
    if head.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
        return "lnk"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if len(head) > 2 and head[0] == 0x78 and (head[0] * 256 + head[1]) % 31 == 0:
        return "zlib"                                  # flux zlib brut (ex. anciens fichiers joblib/pickle compressés)
    if head.startswith(b"MSCF"):
        return "cab"
    if head[257:262] == b"ustar":
        return "tar"
    if data[0x8001:0x8006] == b"CD001":
        return "iso"
    if head.startswith((b"conectix", b"vhdxfile")):
        return "vhd"
    for magic, t in MEDIA_MAGICS:
        if t and head.startswith(magic):
            return t
    if head[:4] == b"RIFF" and head[8:12] in (b"WEBP", b"WAVE", b"AVI "):
        return "media"
    if head[4:8] == b"ftyp":
        return "media"
    if is_text(head):
        txt = decode_text(head, 4096)
        if ext == "eml" or (RE_EML_HEAD.search(head[:4096]) and b"Content-Type:" in head[:8192]):
            return "eml"
        if ext in SCRIPT_EXT or RE_LOOKS_SCRIPT.search(txt):
            return "script"
        return "text"
    return "unknown"


def new_node(name, data, ftype):
    return {"name": name, "file_type": ftype, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "findings": [], "children": [], "ml_score": None, "ml_threshold": None, "features": None,
            "unparsable": None, "risk": 0}


def own_risk(node):
    return min(100, sum(f["weight"] for f in node["findings"]))


def finalize(node):
    node["risk"] = max([own_risk(node)] + [finalize(c) for c in node["children"]])
    return node["risk"]


def flatten(node, prefix=""):
    """Tous les indicateurs de l'arbre, avec le chemin du membre concerné."""
    path = f"{prefix}!/{node['name']}" if prefix else node["name"]
    out = [dict(f, where=path) for f in node["findings"] if f["weight"] > 0]
    for c in node["children"]:
        out += flatten(c, path)
    return out


def walk(node):
    yield node
    for c in node["children"]:
        yield from walk(c)


# ------------------------------------------------------------------ point d'entrée
def analyze(data, name, ctx, depth=0, partial=False):
    """Analyse un contenu (bytes) et renvoie un nœud ; les conteneurs ont des `children`."""
    ftype = sniff(data, name)
    node = new_node(name, data, ftype)
    ext = ext_of(name)
    if node["sha256"] in ctx.allow:       # liste blanche (faux positifs déjà examinés par un humain)
        node["allowlisted"] = True
        return node
    if ctx.expired():
        ctx.stopped = True
        add(node, "timeout", 30, "limite de temps atteinte : analyse incomplète de ce fichier")
        return node
    name_checks(node, name, ext)
    if partial:
        w = 30 if ftype in EXEC_TYPES | ARCHIVE_TYPES | set(UNINSPECTED) else 0
        add(node, "partial", w, "membre trop volumineux : seul son début a été analysé")
    if ftype in UNINSPECTED:
        add(node, "uninspected", 30, f"conteneur {UNINSPECTED[ftype]} : contenu non inspecté (format non pris en charge)")
    elif ftype == "pe":
        check_pe(node, data, ctx)
    elif ftype in ("elf", "macho"):
        add(node, "foreign-exec", 30, "exécutable non-Windows : non évalué par le modèle (revue recommandée)")
    elif ftype in ARCHIVE_TYPES:
        if partial:
            pass
        elif depth >= ctx.limits.max_depth:
            add(node, "too-deep", 30, "archives imbriquées trop profondément : contenu non inspecté")
        else:
            expand(node, data, ctx, depth)
    elif ftype == "pdf":
        check_pdf(node, data, ctx, depth)
    elif ftype == "ole":
        check_ole(node, data, ext)
    elif ftype == "rtf":
        if re.search(rb"\\objdata", data[:ctx.limits.scan_bytes]):
            add(node, "rtf-object", 30, "RTF avec objet OLE embarqué (\\objdata), vecteur d'exploits courant")
    elif ftype == "lnk":
        check_lnk(node, data)
    elif ftype == "eml":
        expand_eml(node, data, ctx, depth)
    generic_checks(node, data, ftype, ext, name, ctx, depth, partial)
    return node


def name_checks(node, name, ext):
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    if DOUBLE_EXT_RE.search(base):
        add(node, "double-ext", 40, f"double extension trompeuse : « {base} »")
    if ext in RANSOM_EXT:
        add(node, "ransom-ext", 40, f"extension « .{ext} » associée à des ransomwares : fichier probablement chiffré")
    if RANSOM_NOTE_NAME_RE.search(base):
        add(node, "ransom-note-name", 30, f"nom de fichier typique d'une note de rançon : « {base} »")


# ------------------------------------------------------------------ PE
def check_pe(node, data, ctx):
    if ctx.pe_scorer is None:
        return
    try:
        score, thr, feats = ctx.pe_scorer(data)
    except ValueError as e:
        node["unparsable"] = str(e)
        return
    node["ml_score"], node["ml_threshold"], node["features"] = score, thr, feats
    if score >= thr:
        add(node, "ml-suspect", 85, f"modèle ML : score {score:.3f} >= seuil {thr:.3f} (proche de ransomwares connus)")
    elif score >= thr * 0.5:
        add(node, "ml-review", 40, f"modèle ML : score {score:.3f} (entre 50 % et 100 % du seuil {thr:.3f})")


# ------------------------------------------------------------------ PDF
def unhash(b):
    return HASHCHAR_RE.sub(lambda m: bytes([int(m.group(1), 16)]), b)


def pdf_names(chunk, counter, obf):
    for tok in PDF_NAME_RE.findall(chunk):
        if b"#" in tok:
            tok = b"/" + unhash(tok[1:])
            obf[0] += 1
        counter[tok[1:]] += 1


def check_pdf(node, data, ctx, depth):
    view = window(data, ctx.limits.scan_bytes)
    names, obf, js_code, embedded = Counter(), [0], False, 0
    if b"%PDF-" not in data[:8]:
        add(node, "pdf-junk-header", 15, "octets avant l'en-tête %PDF (technique d'évasion)")
    cap = ctx.limits.max_member_bytes
    budget, nstreams, last = 64 << 20, 0, 0
    for m in STREAM_RE.finditer(view):
        if view[max(0, m.start() - 3):m.start()] == b"end" or m.start() < last:
            continue
        s = m.end()
        e = view.find(b"endstream", s)
        if e == -1:
            e = min(len(view), s + cap)
        # les corps de flux (compressés, donc aléatoires) sont exclus de la recherche de noms : faux positifs sinon
        pdf_names(view[last:s], names, obf)
        last = e
        nstreams += 1
        if nstreams > 3000 or budget <= 0 or ctx.expired():
            continue
        d0 = view.rfind(b"obj", max(0, m.start() - 4096), m.start())
        d = unhash(view[d0 if d0 != -1 else max(0, m.start() - 512):m.start()])
        raw = view[s:e]
        if b"FlateDecode" in d or b"/Fl " in d or b"/Fl/" in d:
            try:
                raw = zlib.decompressobj().decompress(raw, min(cap, budget))
            except zlib.error:
                continue
        else:
            raw = raw[:min(cap, budget)]
        budget -= len(raw)
        if b"/EmbeddedFile" in d:
            embedded += 1
            if embedded <= 20 and ctx.members < ctx.limits.max_members and depth < ctx.limits.max_depth:
                ctx.members += 1
                ctx.bytes += len(raw)
                node["children"].append(analyze(raw, f"fichier-embarque-{embedded}", ctx, depth + 1))
        elif b"/ObjStm" in d:
            pdf_names(raw, names, obf)          # les objets compressés cachent /JavaScript, /Launch...
        elif b"/Image" not in d and PDF_JS_CODE_RE.search(raw):
            js_code = True
    pdf_names(view[last:], names, obf)
    found = {k: v for k, v in names.items() if k in PDF_KEYS}
    if b"Encrypt" in found:
        add(node, "pdf-encrypted", 10, "PDF chiffré : flux non lisibles, inspection limitée")
    if b"Launch" in found:
        add(node, "pdf-launch", 70, "action /Launch : le PDF peut lancer un programme")
    if b"JavaScript" in found or b"JS" in found or js_code:
        add(node, "pdf-js", 35, "JavaScript dans le PDF")
        if PDF_JS_OBF_RE.search(view):
            add(node, "pdf-js-obf", 25, "JavaScript du PDF aux motifs d'obfuscation (eval/unescape/fromCharCode)")
    if b"OpenAction" in found or b"AA" in found:
        add(node, "pdf-auto", 10, "action exécutée à l'ouverture du PDF (/OpenAction ou /AA)")
    if b"EmbeddedFile" in found or embedded:
        add(node, "pdf-embedded", 15, "fichier(s) embarqué(s) dans le PDF (analysés séparément)")
    if b"RichMedia" in found:
        add(node, "pdf-richmedia", 25, "contenu RichMedia/Flash dans le PDF")
    if b"XFA" in found:
        add(node, "pdf-xfa", 15, "formulaire XFA (surface d'attaque historique)")
    if b"GoToE" in found or b"ImportData" in found or b"SubmitForm" in found:
        add(node, "pdf-actions", 10, "actions de formulaire/import dans le PDF")
    if obf[0]:
        add(node, "pdf-obf-names", 25, f"{obf[0]} nom(s) PDF obfusqué(s) par #xx (technique d'évasion)")


# ------------------------------------------------------------------ OLE / LNK
def check_ole(node, data, ext):
    low = data[:32 << 20]
    u = lambda s: s.encode("utf-16le")  # noqa: E731  (les noms de flux OLE sont en UTF-16)
    if u("_VBA_PROJECT") in low:
        add(node, "ole-macro", 40, "macros VBA présentes (document Office hérité)")
    if u("\x01Ole10Native") in low:
        add(node, "ole-embedded", 25, "objet OLE embarqué (\\x01Ole10Native)")
    if u("EncryptedPackage") in low:
        add(node, "ole-encrypted", 35, "document Office chiffré par mot de passe : contenu non inspectable")
    if ext == "msi":
        add(node, "msi", 30, "installeur MSI : non analysé")


def check_lnk(node, data):
    add(node, "lnk", 40, "raccourci Windows (.lnk) : vecteur de livraison très courant de malwares")
    low = data.lower()
    for tok in ("powershell", "cmd.exe", "mshta", "wscript", "rundll32", "regsvr32"):
        if tok.encode() in low or tok.encode("utf-16le") in low:
            add(node, "lnk-cmd", 40, f"le raccourci lance « {tok} »")
            break


# ------------------------------------------------------------------ conteneurs
def read_cap(fh, cap):
    raw = fh.read(cap + 1)
    return raw[:cap], len(raw) > cap


def take(ctx, node, raw, name, depth, partial):
    """Analyse un membre en respectant les budgets globaux. Retourne False pour arrêter l'expansion."""
    lim = ctx.limits
    if ctx.members >= lim.max_members or ctx.bytes + len(raw) > lim.max_total_bytes or ctx.expired():
        ctx.stopped = True
        return False
    ctx.members += 1
    ctx.bytes += len(raw)
    node["children"].append(analyze(raw, name, ctx, depth + 1, partial))
    return True


def expand(node, data, ctx, depth):
    t, cap = node["file_type"], ctx.limits.max_member_bytes
    try:
        if t == "zip":
            expand_zip(node, data, ctx, depth)
        elif t == "tar":
            expand_tar(node, data, ctx, depth)
        else:
            opener = {"gzip": lambda b: gzip.GzipFile(fileobj=b), "bzip2": bz2.BZ2File, "xz": lzma.LZMAFile}[t]
            with opener(io.BytesIO(data)) as fh:
                raw, partial = read_cap(fh, cap)
            inner = re.sub(r"\.(gz|bz2|xz|tgz)$", "", node["name"], flags=re.I) or "contenu"
            take(ctx, node, raw, inner, depth, partial)
    except (OSError, EOFError, zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile, ValueError) as e:
        add(node, "archive-unreadable", 30, f"archive illisible ou corrompue, contenu non inspecté ({type(e).__name__})")
    if ctx.stopped:
        add(node, "limits", 30, "limite d'analyse atteinte (nombre de fichiers, volume ou durée) : contenu partiellement inspecté")


def expand_zip(node, data, ctx, depth):
    zf = zipfile.ZipFile(io.BytesIO(data))
    infos = [i for i in zf.infolist() if not i.is_dir()]
    names = {i.filename.lower(): i.filename for i in zf.infolist()}
    check_ooxml(node, zf, names)
    infos.sort(key=lambda i: 0 if ext_of(i.filename) in RISKY_FIRST else 1)   # les plus risqués d'abord
    encrypted = unsupported = 0
    for info in infos:
        fn = info.filename
        if ".." in fn.replace("\\", "/").split("/") or fn.startswith(("/", "\\")):
            add(node, "zip-traversal", 35, f"chemin de membre dangereux (Zip Slip) : « {fn} »")
            continue
        if info.flag_bits & 0x1:
            encrypted += 1
            continue
        try:
            with zf.open(info) as fh:
                raw, partial = read_cap(fh, ctx.limits.max_member_bytes)
        except NotImplementedError:
            unsupported += 1
            continue
        except RuntimeError:
            encrypted += 1
            continue
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError):
            unsupported += 1
            continue
        if not take(ctx, node, raw, fn, depth, partial):
            break
    if encrypted:
        add(node, "zip-encrypted", 35, f"{encrypted} fichier(s) protégé(s) par mot de passe : contenu non inspectable")
    if unsupported:
        add(node, "zip-unsupported", 30, f"{unsupported} membre(s) illisible(s) ou à compression non prise en charge")


def check_ooxml(node, zf, names):
    if "[content_types].xml" not in names:
        return
    if any(n.endswith("vbaproject.bin") for n in names):
        add(node, "office-macro", 40, "macros VBA présentes dans le document Office")
    if any("/macrosheets/" in n for n in names):
        add(node, "office-xlm", 40, "feuilles de macros Excel 4.0 (XLM)")
    if any(n.startswith(("word/activex/", "xl/activex/", "ppt/activex/")) for n in names):
        add(node, "office-activex", 15, "contrôles ActiveX dans le document")
    for n in names:
        if n.endswith(".rels") and not n.startswith("_rels/.rels"):
            try:
                body = zf.read(names[n])[:1 << 20].lower()
            except (KeyError, RuntimeError, zipfile.BadZipFile, zlib.error, OSError):
                continue
            if b'targetmode="external"' in body and b"attachedtemplate" in body:
                add(node, "office-template", 35, "modèle de document distant (injection de modèle)")
            if b'targetmode="external"' in body and (b"/oleobject" in body or b"/frame" in body):
                add(node, "office-remote-obj", 30, "objet OLE ou cadre chargé depuis une adresse externe")
    for n in ("word/document.xml",):
        if n in names:
            try:
                if re.search(rb"\bDDE(?:AUTO)?\b", zf.read(names[n])[:8 << 20]):
                    add(node, "office-dde", 40, "champ DDE dans le document Word (exécution de commandes)")
            except (KeyError, RuntimeError, zipfile.BadZipFile, zlib.error, OSError):
                pass


def expand_tar(node, data, ctx, depth):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
        members = [m for m in tf.getmembers() if m.isreg()]
        members.sort(key=lambda m: 0 if ext_of(m.name) in RISKY_FIRST else 1)
        for m in members:
            if ".." in m.name.replace("\\", "/").split("/") or m.name.startswith("/"):
                add(node, "tar-traversal", 35, f"chemin de membre dangereux : « {m.name} »")
                continue
            fh = tf.extractfile(m)
            if fh is None:
                continue
            raw, partial = read_cap(fh, ctx.limits.max_member_bytes)
            if not take(ctx, node, raw, m.name, depth, partial):
                break


def expand_eml(node, data, ctx, depth):
    try:
        msg = email.message_from_bytes(data[:ctx.limits.max_member_bytes], policy=policy.default)
        parts = list(msg.walk())
    except Exception:  # noqa: BLE001 (le module email peut lever des erreurs variées sur un message hostile)
        add(node, "eml-unreadable", 30, "e-mail illisible : pièces jointes non inspectées")
        return
    if depth >= ctx.limits.max_depth:
        return
    for i, part in enumerate(parts):
        if part.is_multipart():
            continue
        fname = part.get_filename()
        if not fname and part.get_content_maintype() == "text":
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:  # noqa: BLE001
            continue
        if payload and not take(ctx, node, payload[:ctx.limits.max_member_bytes], fname or f"piece-jointe-{i}", depth,
                                len(payload) > ctx.limits.max_member_bytes):
            break


# ------------------------------------------------------------------ règles transverses
def generic_checks(node, data, ftype, ext, name, ctx, depth, partial):
    lim = ctx.limits
    # --- exécutable déguisé
    if ftype in EXEC_TYPES or ftype == "lnk":
        if ext in DOC_EXT:
            add(node, "disguised-exec", 40, f"exécutable ({ftype.upper()}) déguisé en fichier « .{ext} »")
        elif ftype == "pe" and ext and ext not in EXEC_EXT | {"sys", "ocx", "drv", "efi", "tmp", "bin", "dat", ""}:
            add(node, "pe-odd-ext", 10, f"exécutable PE avec l'extension inhabituelle « .{ext} »")
    if ext in {"exe", "dll", "scr", "com", "cpl", "pif", "sys"} and ftype not in EXEC_TYPES:
        add(node, "ext-no-exec", 10, f"extension « .{ext} » mais le contenu n'est pas un exécutable")

    # --- fichier « chiffré » qui a gardé son extension (victime de ransomware)
    expect = EXT_EXPECT.get(ext)
    if expect and ftype == "unknown" and entropy(data) >= 7.5:
        add(node, "encrypted-victim", 45,
            f"le fichier « .{ext} » n'a plus la structure attendue et ressemble à des données aléatoires (chiffré ?)")
    elif ftype == "unknown" and len(data) >= 4096 and entropy(data) >= 7.95:
        add(node, "high-entropy", 15, "contenu quasi aléatoire (chiffré ou compressé), format inconnu")

    win = window(data, lim.scan_bytes)
    # --- comportements typiques (chaînes) dans les exécutables, scripts et texte
    if ftype in EXEC_TYPES:
        low = win.lower()
        hits = [(fid, wx, msg) for fid, needles, wx, _wo, msg in BEHAVIOUR
                if any(n.encode() in low or n.encode("utf-16le") in low for n in needles)]
        for fid, wx, msg in hits:
            add(node, fid, wx, msg)
        note_rules(node, win.decode("latin-1"), exec_ctx=True)
    elif ftype in ("script", "text"):
        txt = decode_text(win, lim.scan_bytes)
        norm = re.sub(r"\s+", " ", txt.lower())
        script = ftype == "script"
        for fid, needles, wx, wo, msg in BEHAVIOUR:
            w = wx if script else wo
            if w and any(n in norm for n in needles):
                add(node, fid, w, msg)
        if script:
            script_rules(node, norm)
        note_rules(node, txt, exec_ctx=False, size=len(data), plain=True)
    elif ftype in ("pdf", "ole", "rtf", "unknown"):
        low = win.lower()
        for fid, needles, _wx, wo, msg in BEHAVIOUR:
            if wo and any(n.encode() in low or n.encode("utf-16le") in low for n in needles):
                add(node, fid, wo, msg)
        if ftype in ("pdf", "unknown"):
            note_rules(node, win.decode("latin-1"), exec_ctx=False, size=len(data), plain=False)

    # --- PE caché dans un contenu qui n'est pas un exécutable ni une archive
    # (un PDF dont les fichiers embarqués ont déjà été extraits n'est pas relu : même contenu, doublons)
    if (ftype not in EXEC_TYPES | ARCHIVE_TYPES and ftype not in UNINSPECTED and depth < lim.max_depth
            and not (ftype == "pdf" and node["children"])):
        stub, found = b"This program cannot be run in DOS mode", 0
        pos = win.find(stub)
        while pos != -1 and found < 5:
            start = pos - 0x4E
            if start >= 0 and win[start:start + 2] == b"MZ" and ctx.members < lim.max_members:
                found += 1
                ctx.members += 1
                sub = analyze(win[start:start + lim.max_member_bytes], f"pe-cache@{start}", ctx, depth + 1)
                node["children"].append(sub)
                add(node, "hidden-pe", 40, f"exécutable PE caché dans un fichier de type « {ftype} » (offset {start})")
            pos = win.find(stub, pos + 1)


def note_rules(node, text, exec_ctx, size=0, plain=False):
    text = text[:1 << 20]
    low = text.lower()
    hit = {k for k, rx in NOTE_CATS.items() if rx.search(low)}
    n = len(hit)
    if exec_ctx:
        if n >= 3 and "files-encrypted" in hit:
            add(node, "ransom-text-in-exec", 60, "texte de note de rançon incorporé dans l'exécutable")
        return
    if plain and size <= 64 * 1024 and "files-encrypted" in hit and n >= 3:
        extra = " avec adresse Bitcoin" if BTC_RE.search(text) else ""
        add(node, "ransom-note", 75, f"contenu typique d'une note de rançon{extra} ({n} marqueurs)")
    elif plain and size <= 64 * 1024 and n >= 2 and "files-encrypted" in hit:
        add(node, "ransom-note-weak", 35, "texte évoquant des fichiers chiffrés et une demande de paiement/déchiffrement")
    elif n >= 4:
        add(node, "ransom-words", 30, "vocabulaire dense de rançongiciel (document, article ou note intégrée ?)")


def script_rules(node, t):
    if RE_PS_ENC.search(t) and (RE_PS_EXEC.search(t) or "-enc" in t):
        add(node, "ps-encoded", 40, "PowerShell encodé en base64 / chargement dynamique de code")
    if RE_DOWNLOAD.search(t):
        add(node, "download", 25, "téléchargement de contenu distant depuis le script")
    if RE_HIDDEN.search(t):
        add(node, "hidden-run", 15, "exécution masquée / contournement de la politique d'exécution")
    if RE_CRYPTO.search(t) and RE_WALK.search(t) and RE_WRITE.search(t):
        add(node, "file-crypt-loop", 55, "routine de chiffrement de fichiers (parcours de dossiers + chiffrement + écriture)")
    if RE_WSHELL.search(t):
        add(node, "wshell", 20, "exécution de commandes via WScript.Shell / Shell.Application")
    if RE_OBFUSC.search(t):
        add(node, "obfuscated", 20, "code obfusqué (eval/unescape/fromCharCode, concaténations de chr())")
