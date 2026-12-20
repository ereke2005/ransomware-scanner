#!/usr/bin/env python3
"""
Service web de vérification de fichiers (ransomware / malware) - API + page publique.

Tous les types de fichiers sont acceptés (exe, PDF, zip, Office, scripts, ...). Les fichiers reçus sont
écrits dans un dossier temporaire privé, analysés STATIQUEMENT (jamais exécutés, archives ouvertes en
mémoire avec garde-fous anti-bombe), puis supprimés. Aucun contenu de fichier n'est conservé.

Configuration (variables d'environnement) :
  SCAN_API_KEY         clé requise pour /api/scan (OBLIGATOIRE : sans elle l'API répond 503)
  SCAN_POLICY          block (défaut) | strict | monitor
                         block   : refuse les fichiers SUSPECT
                         strict  : refuse SUSPECT et A_EXAMINER
                         monitor : accepte tout, journalise seulement (phase de rodage)
  MAX_UPLOAD_MB        taille max d'un fichier (défaut 50)
  ALLOWLIST_FILE       fichier de SHA-256 connus et validés (un par ligne) : jamais signalés (faux positifs revus)
  SCAN_MAX_SECONDS     budget de temps d'analyse par fichier (défaut 20) ; au-delà : A_EXAMINER
  SCAN_MAX_UNPACK_MB   volume max décompressé par fichier, archives incluses (défaut 256)
  ENABLE_PUBLIC_PAGE   1 (défaut) pour la page + /check, 0 pour les désactiver
  PUBLIC_RATE_PER_MIN  requêtes /check par IP et par minute (défaut 20)
  AUDIT_LOG            chemin du journal JSONL (défaut ./audit.jsonl)
  MODEL_PATH           chemin du modèle joblib

Lancement local :   SCAN_API_KEY=changeme python app.py
Production :        gunicorn -w 2 -b 127.0.0.1:8000 app:app   (derrière un reverse proxy HTTPS)
"""
import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

import joblib
from flask import Flask, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

import filescan
import scanner

BASE = Path(__file__).resolve().parent
MODEL_PATH = os.environ.get("MODEL_PATH", str(BASE / "pe_ransomware_detector.joblib"))
API_KEY = os.environ.get("SCAN_API_KEY", "")
POLICY = os.environ.get("SCAN_POLICY", "block").lower()
MAX_MB = int(os.environ.get("MAX_UPLOAD_MB", "50"))
PUBLIC_ENABLED = os.environ.get("ENABLE_PUBLIC_PAGE", "1") == "1"
PUBLIC_RATE = int(os.environ.get("PUBLIC_RATE_PER_MIN", "20"))
LIMITS = filescan.Limits(max_seconds=float(os.environ.get("SCAN_MAX_SECONDS", "20")),
                         max_total_bytes=int(os.environ.get("SCAN_MAX_UNPACK_MB", "256")) << 20)
AUDIT_LOG = os.environ.get("AUDIT_LOG", str(BASE / "audit.jsonl"))

if POLICY not in {"block", "strict", "monitor"}:
    raise SystemExit(f"SCAN_POLICY invalide : {POLICY}")

ALLOW = scanner.load_allowlist(os.environ["ALLOWLIST_FILE"]) if os.environ.get("ALLOWLIST_FILE") else frozenset()
BUNDLE = joblib.load(MODEL_PATH)  # n'utilisez que des modèles dont vous maîtrisez la provenance
app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024 + 4096  # marge pour l'enveloppe multipart

if os.environ.get("TRUST_PROXY") == "1":
    # Derrière UN reverse proxy de confiance (nginx...) : lit X-Forwarded-For pour l'IP réelle.
    # Ne l'activez pas si le service est directement exposé (l'en-tête serait falsifiable).
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

_log_lock = threading.Lock()
_rate_lock = threading.Lock()
_hits = defaultdict(deque)

MESSAGES = {
    scanner.VERDICT_SUSPECT: "Ce fichier (ou son contenu) présente des caractéristiques proches de ransomwares ou de "
                             "malwares connus. Il ne peut pas être accepté. S'il est légitime, contactez le support "
                             "(faux positif possible).",
    scanner.VERDICT_REVIEW: "Ce fichier présente des caractéristiques inhabituelles (ou un contenu non inspectable) "
                            "et nécessite une vérification.",
    scanner.VERDICT_OK: "Aucune caractéristique de ransomware détectée par l'analyse automatique "
                        "(ce n'est pas une garantie d'innocuité).",
    scanner.VERDICT_SKIP: "Ce fichier n'a pas pu être analysé (vide, illisible, tronqué ou trop volumineux).",
}


def decide(verdict):
    """Retourne (autorisé, raison) selon la politique configurée."""
    if POLICY == "monitor":
        return True, "monitor"
    if verdict == scanner.VERDICT_SUSPECT:
        return False, "verdict SUSPECT"
    if verdict == scanner.VERDICT_REVIEW and POLICY == "strict":
        return False, "verdict A_EXAMINER (politique strict)"
    return True, "ok"


def audit(entry):
    entry["ts"] = datetime.now(timezone.utc).isoformat()
    line = json.dumps(entry, ensure_ascii=False)
    with _log_lock, open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def analyse_upload(fs, source):
    """Sauvegarde dans un dossier temporaire privé, analyse, supprime. Retourne (résultat, features)."""
    display_name = secure_filename(fs.filename or "") or "fichier"
    with tempfile.TemporaryDirectory(prefix="scan_") as d:  # supprimé à la sortie du bloc
        p = Path(d) / "upload.bin"  # nom contrôlé : jamais le nom fourni par l'utilisateur
        fs.save(p)
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        # nom d'origine (sans dossier) : sert aux règles d'extension (« facture.pdf.exe »...), jamais pour écrire un fichier
        orig = (fs.filename or "").replace("\\", "/").rsplit("/", 1)[-1][:255] or display_name
        rows, threshold = scanner.scan([p], BUNDLE, limits=LIMITS, name_hints={p: orig}, allow=ALLOW)
    r = rows[0]
    allow, reason = decide(r["verdict"])
    result = {
        "filename": display_name,
        "size": r["size"],
        "sha256": h.hexdigest(),
        "verdict": r["verdict"],
        "score": r["score"],
        "risk": r["risk"],
        "file_type": r["file_type"],
        "threshold": round(threshold, 4),
        "allow": allow,
        "reason": reason,
        "message": MESSAGES[r["verdict"]],
        "policy": POLICY,
    }
    audit({k: result[k] for k in ("filename", "size", "sha256", "verdict", "score", "risk", "file_type", "allow", "policy")}
          | {"indicators": sorted({f["id"] for f in r["findings"]}), "source": source})
    result["findings"] = [{"msg": f["msg"], "where": f["where"], "weight": f["weight"]} for f in r["findings"][:15]]
    return result, r.get("features")


def _rate_limited(ip):
    now = time.time()
    with _rate_lock:
        q = _hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= PUBLIC_RATE:
            return True
        q.append(now)
        return False


@app.after_request
def secure_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(413)
def too_large(_):
    return jsonify(error=f"fichier trop volumineux (max {MAX_MB} Mo)"), 413


@app.get("/health")
def health():
    return jsonify(status="ok", policy=POLICY, public_page=PUBLIC_ENABLED)


@app.post("/api/scan")
def api_scan():
    """Appel serveur à serveur depuis votre site. En-tête : X-API-Key. Champ multipart : file."""
    if not API_KEY:
        return jsonify(error="SCAN_API_KEY non configurée côté serveur"), 503
    given = request.headers.get("X-API-Key", "")
    if not secrets.compare_digest(given.encode(), API_KEY.encode()):
        return jsonify(error="clé API invalide"), 401
    fs = request.files.get("file")
    if fs is None:
        return jsonify(error="champ multipart 'file' manquant"), 400
    result, feats = analyse_upload(fs, "api")
    if request.args.get("details") == "1" and feats:
        result["features"] = feats
    return jsonify(result)


if PUBLIC_ENABLED:
    @app.get("/")
    def index():
        return send_from_directory(BASE / "static", "index.html")

    @app.post("/check")
    def public_check():
        """Endpoint de la page publique : réponse réduite, limitée par IP."""
        if _rate_limited(request.remote_addr or "?"):
            return jsonify(error="trop de requêtes, réessayez dans une minute"), 429
        fs = request.files.get("file")
        if fs is None:
            return jsonify(error="aucun fichier reçu"), 400
        result, _ = analyse_upload(fs, "public")
        return jsonify({k: result[k] for k in ("filename", "sha256", "verdict", "allow", "message")})


if __name__ == "__main__":
    if not API_KEY:
        print("[!] SCAN_API_KEY non définie : /api/scan répondra 503 (la page publique reste active).")
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "8000")))
