#!/usr/bin/env python3
"""
ransomware_scanner - analyse STATIQUE de TOUT type de fichier (exe, PDF, zip, Office, scripts, ...).

Les fichiers ne sont JAMAIS exécutés. Les exécutables PE passent par le modèle ML (15 features lues
via pefile) ; tous les autres formats, et le contenu des archives, passent par le moteur de règles
`filescan.py` (voir son en-tête). Un PE trouvé dans une archive ou un document est lui aussi noté par le modèle.

Usage :
    python scanner.py CHEMIN [CHEMIN ...] [-r] [--out rapports] [--model pe_ransomware_detector.joblib]
    python scanner.py dossier_suspect -r --out rapports --formats json csv html

Code de sortie : 0 = rien de suspect, 1 = au moins un fichier SUSPECT, 2 = erreur d'usage.
"""
import argparse
import csv
import hashlib
import html
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
import pefile

import filescan

MAX_FILE_BYTES = 200 * 1024 * 1024        # on ignore les fichiers > 200 Mo
PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi"}

# Adresses Bitcoin : legacy (1.../3...) base58 et bech32 (bc1...)
BTC_RE = re.compile(rb"(?<![A-Za-z0-9])(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[ac-hj-np-z02-9]{11,71})(?![A-Za-z0-9])")

VERDICT_SUSPECT = "SUSPECT"
VERDICT_REVIEW = "A_EXAMINER"
VERDICT_OK = "PROBABLEMENT_BENIN"
VERDICT_SKIP = "NON_ANALYSABLE"


def sha256_md5(path):
    sha, md5 = hashlib.sha256(), hashlib.md5()  # md5 : seulement pour comparaison avec le dataset
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


def extract_features(path=None, data=None):
    """Retourne le dict des 15 features du modèle, ou lève ValueError si ce n'est pas un PE valide.
    Accepte un chemin ou directement le contenu (octets), pour analyser un PE extrait d'une archive."""
    try:
        pe = pefile.PE(name=str(path) if path else None, data=data, fast_load=True)
    except pefile.PEFormatError as e:
        raise ValueError(f"pas un PE valide ({e})")
    except Exception as e:  # noqa: BLE001  (pefile peut lever struct.error, IndexError... sur un PE malformé)
        raise ValueError(f"PE illisible ({type(e).__name__})")
    try:
        oh, fh, dd = pe.OPTIONAL_HEADER, pe.FILE_HEADER, pe.OPTIONAL_HEADER.DATA_DIRECTORY
        d = pefile.DIRECTORY_ENTRY
        export, resource = dd[d["IMAGE_DIRECTORY_ENTRY_EXPORT"]], dd[d["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
        debug, iat = dd[d["IMAGE_DIRECTORY_ENTRY_DEBUG"]], dd[d["IMAGE_DIRECTORY_ENTRY_IAT"]]
        feats = {
            "Machine": fh.Machine,
            "DebugSize": debug.Size,
            "DebugRVA": debug.VirtualAddress,
            "MajorImageVersion": oh.MajorImageVersion,
            "MajorOSVersion": oh.MajorOperatingSystemVersion,
            "ExportRVA": export.VirtualAddress,
            "ExportSize": export.Size,
            "IatVRA": iat.VirtualAddress,
            "MajorLinkerVersion": oh.MajorLinkerVersion,
            "MinorLinkerVersion": oh.MinorLinkerVersion,
            "NumberOfSections": fh.NumberOfSections,
            "SizeOfStackReserve": oh.SizeOfStackReserve,
            "DllCharacteristics": oh.DllCharacteristics,
            "ResourceSize": resource.Size,
        }
        feats["BitcoinAddresses"] = int(BTC_RE.search(pe.__data__) is not None)
        return feats
    except (AttributeError, IndexError, KeyError) as e:
        raise ValueError(f"PE illisible ({type(e).__name__})")
    finally:
        pe.close()


def verdict_for(score, threshold):
    if score >= threshold:
        return VERDICT_SUSPECT
    if score >= threshold * 0.5:
        return VERDICT_REVIEW
    return VERDICT_OK


def iter_files(paths, recursive):
    for p in paths:
        p = Path(p)
        if p.is_file():
            yield p
        elif p.is_dir():
            it = p.rglob("*") if recursive else p.glob("*")
            for f in sorted(it):
                if f.is_file() and not f.is_symlink():
                    yield f
        else:
            print(f"[!] introuvable : {p}", file=sys.stderr)


def make_pe_scorer(model_bundle):
    """Fabrique la fonction que le moteur appelle pour noter chaque PE (fichier ou membre d'archive)."""
    model, threshold, feat_names = model_bundle["model"], model_bundle["threshold"], model_bundle["features"]

    def scorer(data):
        feats = extract_features(data=data)
        score = float(model.predict_proba(pd.DataFrame([feats])[feat_names])[:, 1][0])
        return round(score, 4), threshold, feats
    return scorer


def verdict_from_risk(risk):
    if risk >= filescan.SUSPECT_AT:
        return VERDICT_SUSPECT
    if risk >= filescan.REVIEW_AT:
        return VERDICT_REVIEW
    return VERDICT_OK


def summarize(node):
    """Résumé lisible : les indicateurs les plus lourds de tout l'arbre (fichier + contenu des archives)."""
    flat = sorted(filescan.flatten(node), key=lambda f: -f["weight"])
    top = flat[:8]
    return flat, "; ".join(f"{f['msg']}" + (f" [{f['where']}]" if f["where"] != node["name"] else "") for f in top)


def load_allowlist(path):
    """Fichier texte : un SHA-256 (64 caractères hexadécimaux) par ligne ; '#' = commentaire."""
    out = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        h = line.split("#", 1)[0].strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", h):
            out.add(h)
    return frozenset(out)


def scan_one(path, scorer, limits=None, name=None, allow=None):
    """Analyse un fichier (n'importe quel type). `name` = nom d'origine si `path` est un fichier temporaire."""
    rec = {"path": str(path), "size": None, "sha256": None, "md5": None, "score": None, "verdict": VERDICT_SKIP,
           "detail": "", "file_type": None, "risk": 0, "findings": [], "members": 0}
    try:
        rec["size"] = Path(path).stat().st_size
        if rec["size"] > MAX_FILE_BYTES:
            rec["detail"] = "fichier trop volumineux"
            return rec
        if rec["size"] == 0:
            rec["detail"] = "fichier vide"
            return rec
        data = Path(path).read_bytes()
    except OSError as e:
        rec["detail"] = str(e)
        return rec
    rec["sha256"], rec["md5"] = hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest()  # md5 : comparaison dataset
    ctx = filescan.Ctx(limits, scorer, allow)
    node = filescan.analyze(data, name or Path(path).name, ctx)
    filescan.finalize(node)
    nodes = list(filescan.walk(node))
    ml = [n["ml_score"] for n in nodes if n["ml_score"] is not None]
    flat, detail = summarize(node)
    rec.update(file_type=node["file_type"], risk=node["risk"], findings=flat, members=len(nodes) - 1,
               score=max(ml) if ml else None, detail="fichier connu (liste blanche SHA-256)" if node.get("allowlisted") else detail)
    if node["features"]:
        rec["features"] = node["features"]
    if node["unparsable"] and node["risk"] < filescan.REVIEW_AT:
        rec["detail"] = node["unparsable"]            # PE tronqué/illisible et rien d'autre à signaler
        return rec
    rec["verdict"] = verdict_from_risk(node["risk"])
    return rec


def scan(paths, model_bundle, recursive=False, limits=None, name_hints=None, allow=None):
    """Analyse des fichiers/dossiers. `name_hints` : {chemin: nom d'origine} (extension utilisée par les règles)."""
    scorer = make_pe_scorer(model_bundle)
    hints = {str(k): v for k, v in (name_hints or {}).items()}
    rows = [scan_one(f, scorer, limits, hints.get(str(f)), allow) for f in iter_files(paths, recursive)]
    return rows, model_bundle["threshold"]


# ---------------------------------------------------------------- rapports
def write_json(rows, thr, out):
    (out / "rapport.json").write_text(json.dumps(
        {"generated_utc": datetime.now(timezone.utc).isoformat(), "threshold": thr, "results": rows},
        indent=2, ensure_ascii=False))


def csv_safe(v):
    """Neutralise l'injection de formules (Excel/LibreOffice) : les noms de fichiers viennent de sources non fiables."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def write_csv(rows, out):
    with open(out / "rapport.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["path", "size", "type", "sha256", "score_ml", "risque", "verdict", "detail"])
        for r in rows:
            w.writerow([csv_safe(v) for v in (r["path"], r["size"], r["file_type"], r["sha256"], r["score"], r["risk"],
                                              r["verdict"], r["detail"])])


def write_html(rows, thr, out):
    color = {VERDICT_SUSPECT: "#c0392b", VERDICT_REVIEW: "#e67e22", VERDICT_OK: "#27ae60", VERDICT_SKIP: "#7f8c8d"}
    order = {VERDICT_SUSPECT: 0, VERDICT_REVIEW: 1, VERDICT_OK: 2, VERDICT_SKIP: 3}
    counts = {k: sum(1 for r in rows if r["verdict"] == k) for k in order}
    trs = []
    for r in sorted(rows, key=lambda r: (order[r["verdict"]], -(r["score"] or 0))):
        score = f'{r["risk"]}' + ("" if r["score"] is None else f' (ML {r["score"]:.3f})')
        trs.append(
            f'<tr><td><span class="b" style="background:{color[r["verdict"]]}">{r["verdict"]}</span></td>'
            f'<td>{score}</td><td class="p">{html.escape(r["path"])}</td>'
            f'<td class="h">{html.escape(r["sha256"] or "")}</td><td>{html.escape(r["detail"])}</td></tr>')
    doc = f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Rapport d'analyse</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;color:#222}}table{{border-collapse:collapse;width:100%}}
td,th{{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;font-size:14px;vertical-align:top}}
.b{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px;white-space:nowrap}}
.p{{word-break:break-all}}.h{{font-family:monospace;font-size:11px;word-break:break-all;max-width:260px}}
.sum span{{margin-right:1.2rem}}</style></head><body>
<h1>Rapport d'analyse statique</h1>
<p>Généré le {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC &middot; seuil d'alerte : {thr:.3f} &middot; {len(rows)} fichier(s)</p>
<p class="sum">{''.join(f'<span><b>{counts[k]}</b> {k}</span>' for k in order)}</p>
<p><i>Analyse statique (aucune exécution) : modèle ML pour les PE, règles pour les autres formats et le contenu des archives. Un verdict SUSPECT n'est pas une preuve : à confirmer
(antivirus, sandbox, analyste). Un verdict bénin n'est pas une garantie.</i></p>
<table><tr><th>Verdict</th><th>Risque</th><th>Fichier</th><th>SHA-256</th><th>Indicateurs</th></tr>{''.join(trs)}</table>
</body></html>"""
    (out / "rapport.html").write_text(doc, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="fichiers ou dossiers à analyser")
    ap.add_argument("-r", "--recursive", action="store_true", help="parcourir les dossiers récursivement")
    ap.add_argument("--model", default=str(Path(__file__).with_name("pe_ransomware_detector.joblib")))
    ap.add_argument("--out", default="rapports")
    ap.add_argument("--allowlist", help="fichier de SHA-256 connus et validés (un par ligne) : jamais signalés")
    ap.add_argument("--formats", nargs="+", default=["json", "csv", "html"], choices=["json", "csv", "html"])
    a = ap.parse_args()

    if not Path(a.model).is_file():
        print(f"Modèle introuvable : {a.model}", file=sys.stderr)
        return 2
    bundle = joblib.load(a.model)  # n'ouvrez que des modèles dont vous maîtrisez la provenance
    allow = load_allowlist(a.allowlist) if a.allowlist else None
    rows, thr = scan(a.paths, bundle, a.recursive, allow=allow)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    if "json" in a.formats: write_json(rows, thr, out)
    if "csv" in a.formats: write_csv(rows, out)
    if "html" in a.formats: write_html(rows, thr, out)

    n = {k: sum(1 for r in rows if r["verdict"] == k) for k in (VERDICT_SUSPECT, VERDICT_REVIEW, VERDICT_OK, VERDICT_SKIP)}
    print(f"{len(rows)} fichier(s) : {n[VERDICT_SUSPECT]} suspect(s), {n[VERDICT_REVIEW]} à examiner, "
          f"{n[VERDICT_OK]} probablement bénin(s), {n[VERDICT_SKIP]} non analysable(s)")
    for r in rows:
        if r["verdict"] in (VERDICT_SUSPECT, VERDICT_REVIEW):
            print(f"  [{r['verdict']}] risque={r['risk']}  {r['path']}")
            for f in r["findings"][:5]:
                print(f"      - {f['msg']}" + (f"  [{f['where']}]" if f["where"] != Path(r["path"]).name else ""))
    print(f"Rapports dans {out}/")
    return 1 if n[VERDICT_SUSPECT] else 0


if __name__ == "__main__":
    sys.exit(main())
