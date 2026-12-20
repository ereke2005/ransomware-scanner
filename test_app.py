#!/usr/bin/env python3
"""
Tests du service web (sans serveur réseau : client de test Flask).

    TEST_BENIGN_PE=/chemin/benin.exe TEST_SUSPECT_PE=/chemin/suspect.exe python test_app.py

TEST_SUSPECT_PE doit être un PE que le modèle classe SUSPECT (ex. un fichier signalé par scanner.py).
(Par exemple les lanceurs distlib de pip : pip/_vendor/distlib/t64.exe = bénin, t32.exe = suspect.)
Les tests du moteur multi-formats (PDF, archives, Office, scripts...) sont dans test_filescan.py.
"""
import zipfile
import glob
import io
import json
import os
import tempfile

# configuration AVANT l'import de l'application
AUDIT = os.path.join(tempfile.mkdtemp(prefix="audit_"), "audit.jsonl")
os.environ.update(SCAN_API_KEY="testkey", SCAN_POLICY="block", MAX_UPLOAD_MB="1",
                  PUBLIC_RATE_PER_MIN="5", AUDIT_LOG=AUDIT)

import app as appmod  # noqa: E402

c = appmod.app.test_client()
H = {"X-API-Key": "testkey"}
benign = open(os.environ["TEST_BENIGN_PE"], "rb").read()
suspect = open(os.environ["TEST_SUSPECT_PE"], "rb").read()


def post(url, data, name="f.exe", headers=None):
    return c.post(url, data={"file": (io.BytesIO(data), name)}, headers=headers or {},
                  content_type="multipart/form-data")


def check(label, cond):
    print(("OK   " if cond else "ECHEC"), label)
    if not cond:
        raise SystemExit(1)


r = c.get("/health"); check("/health répond", r.status_code == 200 and r.json["status"] == "ok")
check("sans clé -> 401", post("/api/scan", benign).status_code == 401)
check("mauvaise clé -> 401", post("/api/scan", benign, headers={"X-API-Key": "nope"}).status_code == 401)
check("sans fichier -> 400", c.post("/api/scan", headers=H).status_code == 400)

r = post("/api/scan", benign, "ok.exe", H)
check("PE bénin accepté", r.status_code == 200 and r.json["allow"] is True and r.json["verdict"] == "PROBABLEMENT_BENIN")

r = post("/api/scan", suspect, "../../evil.exe", H)
check("PE suspect bloqué (allow=false)", r.json["allow"] is False and r.json["verdict"] == "SUSPECT")
check("nom de fichier assaini", "/" not in r.json["filename"] and ".." not in r.json["filename"])
check("sha256 présent", len(r.json["sha256"]) == 64)

r = post("/api/scan", b"juste du texte", "note.txt", H)
check("fichier texte : analysé, bénin, accepté", r.json["verdict"] == "PROBABLEMENT_BENIN" and r.json["allow"] is True)
check("la réponse indique le type réel et le risque", r.json["file_type"] == "text" and r.json["risk"] == 0)

zb = io.BytesIO()
with zipfile.ZipFile(zb, "w") as z:
    z.writestr("lisez-moi.txt", "bonjour")
    z.writestr("outils/setup.exe", suspect)
r = post("/api/scan", zb.getvalue(), "docs.zip", H)
check("zip contenant un PE suspect : bloqué", r.json["allow"] is False and r.json["verdict"] == "SUSPECT")
check("la réponse nomme le fichier fautif dans l'archive", any("outils/setup.exe" in f["where"] for f in r.json["findings"]))

r = post("/api/scan", b"%PDF-1.4\n1 0 obj\n<< /OpenAction << /S /Launch /F (cmd.exe) >> >>\nendobj\n", "facture.pdf", H)
check("PDF avec action /Launch : bloqué", r.json["allow"] is False and r.json["verdict"] == "SUSPECT")

r = post("/api/scan", benign, "facture.pdf.exe", H)
check("nom d'origine pris en compte (double extension) : A_EXAMINER, accepté en politique block",
      r.json["verdict"] == "A_EXAMINER" and r.json["allow"] is True)

r = post("/api/scan", b"A" * 5000 + b"\n" + b"vssadmin delete shadows /all /quiet\r\nbcdedit /set {default} recoveryenabled no\r\n", "clean.bat", H)
check("script de suppression des copies fantômes : bloqué", r.json["allow"] is False)

r = post("/api/scan", b"\x1f\x8b" + b"\x00" * 20, "casse.gz", H)
check("archive corrompue : pas d'erreur serveur", r.status_code == 200 and r.json["verdict"] in ("A_EXAMINER", "NON_ANALYSABLE"))

r = post("/api/scan", b"MZ\x90\x00tronque", "x.exe", H)
check("PE tronqué géré sans erreur serveur", r.status_code == 200 and r.json["verdict"] == "NON_ANALYSABLE")

r = post("/api/scan", b"A" * (2 * 1024 * 1024), "gros.bin", H)
check("fichier > limite -> 413", r.status_code == 413)

r = post("/api/scan?details=1", suspect, "d.exe", H)
check("details=1 renvoie les features", "features" in r.json and "Machine" in r.json["features"])

r = post("/check", suspect, "pub.exe")
check("page publique : réponse réduite", set(r.json) == {"filename", "sha256", "verdict", "allow", "message"})
check("page publique : suspect bloqué", r.json["allow"] is False)

codes = [post("/check", benign).status_code for _ in range(8)]
check("limitation de débit /check -> 429", 429 in codes)

check("page d'accueil servie", c.get("/").status_code == 200)
check("en-têtes de sécurité", c.get("/health").headers.get("X-Content-Type-Options") == "nosniff")

# aucun fichier temporaire résiduel
left = glob.glob(os.path.join(tempfile.gettempdir(), "scan_*"))
check("dossiers temporaires supprimés", not left)

lines = [json.loads(l) for l in open(AUDIT, encoding="utf-8")]
check("journal d'audit écrit", len(lines) >= 5 and all("sha256" in l and "ts" in l for l in lines))
check("journal sans contenu de fichier", all("features" not in l for l in lines))
print("\nTous les tests passent.")
