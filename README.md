# ransomware_scanner

Analyse **statique** (aucun fichier n'est jamais exécuté) de **tout type de fichier** : exécutables, PDF,
archives, documents Office, scripts, raccourcis, e-mails...

Deux couches complémentaires :

| Couche | Fichier | Rôle |
|---|---|---|
| Modèle ML | `pe_ransomware_detector.joblib` + `scanner.py` | note les **exécutables Windows (PE)** d'après 15 champs d'en-tête. C'est le seul endroit où le modèle sert. |
| Moteur de règles | `filescan.py` | identifie le vrai type, **ouvre les conteneurs** (zip, docx/xlsx/pptx, jar, tar, gz, bz2, xz, .eml), applique des règles par format, et envoie chaque PE trouvé (même dans une archive ou caché dans un document) au modèle. |

```bash
pip install -r requirements.txt # scikit-learn doit rester en 1.9.1 (version d'entraînement)
```

## Ce qui est analysé

| Type (détecté par le contenu, pas par l'extension) | Ce qui est vérifié |
|---|---|
| **PE** (.exe .dll .scr ...) | modèle ML ; chaînes typiques (suppression des copies fantômes, `bcdedit`, arrêt des services de sauvegarde...) ; texte de note de rançon incorporé |
| **PDF** | JavaScript, `/Launch`, `/OpenAction`, fichiers embarqués (extraits et analysés), RichMedia, XFA, noms obfusqués (`#xx`), objets compressés (ObjStm), octets avant l'en-tête |
| **zip / docx / xlsx / pptx / jar / apk** | ouverture récursive (3 niveaux) ; macros VBA/XLM, DDE, modèle distant, ActiveX ; membres protégés par mot de passe ; chemins `../` ; chaque membre est analysé selon son propre type |
| **tar, gz, bz2, xz, e-mail .eml** | décompression en mémoire, pièces jointes analysées |
| **Anciens Office (OLE : .doc .xls .ppt .msi)** | macros VBA, objets embarqués, document chiffré |
| **RTF, LNK** | objets OLE embarqués ; raccourcis qui lancent `powershell`/`cmd`/`mshta`... |
| **Scripts** (.ps1 .bat .vbs .js .py .sh .hta ...) | PowerShell encodé, téléchargement, exécution masquée, suppression des copies fantômes, **boucle de chiffrement de fichiers**, arrêt de services de sauvegarde |
| **Texte** | note de rançon (plusieurs marqueurs : « vos fichiers sont chiffrés », Bitcoin, .onion, délai...) |
| **Tous les fichiers** | exécutable déguisé (`facture.pdf.exe`, PE nommé `.pdf`), PE caché dans une image/un document, fichier `.pdf/.jpg/.docx...` devenu aléatoire (signe de chiffrement), extensions de ransomwares connues (`.locky`, `.wncry`...), noms de notes de rançon |
| ELF / Mach-O, 7z, RAR, ISO, CAB, VHD, zstd | **non inspectés** (pas de modèle / pas de décompresseur) : classés `A_EXAMINER`, jamais « bénin » par défaut |

### Score de risque et verdicts
Chaque indicateur a un poids ; le risque d'un fichier = somme plafonnée à 100 ; **un conteneur hérite du risque
de son pire membre**. `>= 70` : `SUSPECT` · `>= 30` : `A_EXAMINER` · sinon `PROBABLEMENT_BENIN`.
`NON_ANALYSABLE` = vide, trop gros, ou PE illisible sans autre indicateur.
Les poids sont des **réglages à ajuster** (constantes dans `filescan.py`), pas des vérités.

### Garde-fous (échec sûr)
Profondeur 3, 5 000 fichiers, 64 Mo par membre, 256 Mo décompressés, 30 s par fichier (20 s dans le service).
Dépassement = indicateur `A_EXAMINER` (jamais « bénin » silencieux). Les archives sont lues **en mémoire**
(aucune extraction sur disque, donc pas de Zip Slip).

## 1. Service web

```bash
SCAN_API_KEY="une-longue-cle-aleatoire" SCAN_POLICY=block python app.py # test local :8000
SCAN_API_KEY=... TRUST_PROXY=1 gunicorn -w 2 -b 127.0.0.1:8000 app:app # production, derrière nginx/HTTPS
```

> **Sous Windows PowerShell**, la syntaxe ci-dessus (bash) doit être remplacée par :
>
> ```powershell
> $env:SCAN_API_KEY = "votre-cle-locale-secrete"
> $env:SCAN_POLICY = "monitor"
> python app.py
> ```

| Variable | Rôle |
|---|---|
| `SCAN_API_KEY` | clé exigée par `/api/scan` (sans elle l'API répond 503) |
| `SCAN_POLICY` | `block` (refuse SUSPECT), `strict` (refuse aussi A_EXAMINER), `monitor` (accepte tout, journalise) |
| `ALLOWLIST_FILE` | fichier de SHA-256 validés (un par ligne, `#` = commentaire) : jamais signalés, même dans une archive |
| `MAX_UPLOAD_MB` | taille max (50 par défaut) |
| `SCAN_MAX_SECONDS` / `SCAN_MAX_UNPACK_MB` | budget de temps (20) et volume décompressé (256) par fichier |
| `ENABLE_PUBLIC_PAGE` | `1`/`0` : page `/` et endpoint `/check` |
| `PUBLIC_RATE_PER_MIN` | limite par IP sur `/check` (20) |
| `TRUST_PROXY` | `1` si derrière un reverse proxy de confiance (IP réelle pour la limitation) |
| `AUDIT_LOG` | journal JSONL : date, nom, taille, SHA-256, type, verdict, risque, indicateurs, décision (jamais le contenu) |

### Endpoints
- `POST /api/scan` (en-tête `X-API-Key`, champ multipart `file`, option `?details=1`) -> JSON :
  `{"filename","size","sha256","file_type","verdict","score","risk","threshold","allow","reason","message","policy","findings":[{"msg","where","weight"}]}`
  (`score` = score du modèle si un PE a été trouvé ; `findings[].where` = chemin du membre dans l'archive)
- `POST /check` : version publique réduite (utilisée par la page), limitée par IP
- `GET /health`

### Intégrer à votre site (le serveur de votre site appelle l'API AVANT d'enregistrer le fichier)
Ne mettez jamais la clé API dans le JavaScript du navigateur : l'appel se fait depuis votre backend.

Node.js (18+) :
```js
const fd = new FormData();
fd.append("file", new Blob([fileBuffer]), originalName); // gardez le vrai nom : les règles d'extension s'en servent
const r = await fetch("https://scan.votre-domaine/api/scan", { method: "POST", headers: { "X-API-Key": process.env.SCAN_API_KEY }, body: fd });
const res = await r.json();
if (!r.ok || !res.allow) return reply.status(422).json({ error: res.message || "fichier refusé" });
// sinon : enregistrer le fichier
```
PHP :
```php
$ch = curl_init("https://scan.votre-domaine/api/scan");
curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_RETURNTRANSFER => true,
  CURLOPT_HTTPHEADER => ["X-API-Key: " . getenv("SCAN_API_KEY")],
  CURLOPT_POSTFIELDS => ["file" => new CURLFile($tmpPath, $mime, $name)]]);
$res = json_decode(curl_exec($ch), true);
if (!($res["allow"] ?? false)) { http_response_code(422); exit($res["message"] ?? "Fichier refusé"); }
```
Python :
```python
import requests, os
r = requests.post("https://scan.votre-domaine/api/scan", headers={"X-API-Key": os.environ["SCAN_API_KEY"]},
                  files={"file": (name, data)}, timeout=60)
if not r.ok or not r.json()["allow"]:
    raise PermissionError(r.json().get("message", "fichier refusé"))
```
**Panne du service** : décidez à l'avance. Pour un blocage fiable, refusez (ou mettez en quarantaine) si l'API est injoignable.

### Sécurité (déjà en place)
Fichiers écrits dans un dossier temporaire privé puis supprimés, nom contrôlé, taille limitée, archives ouvertes
en mémoire avec plafonds, clé API comparée en temps constant, limitation de débit sur la route publique,
en-têtes de sécurité, rapports CSV protégés contre l'injection de formules, aucun fichier exécuté.
À faire côté déploiement : HTTPS, restreindre `/api/scan` au réseau de votre site, ne pas exposer `app.py`
directement sans proxy, exécuter le service sous un compte sans privilèges (idéalement dans un conteneur).

## 2. Ligne de commande
```bash
python scanner.py dossier_a_analyser -r --out rapports --formats html csv json
```
Pour utiliser une liste blanche SHA-256, ajouter `--allowlist hashes.txt` à la commande.
Code de sortie : 0 rien de suspect, 1 au moins un SUSPECT, 2 erreur.

## 3. Tests

Cette section décrit comment **reproduire les tests sans avoir à deviner les chemins des fichiers ou la syntaxe du terminal**. Les commandes doivent toutes être exécutées depuis le dossier contenant `app.py`, `test_app.py`, `test_filescan.py` et `requirements.txt`.

### 3.1 Installation et prérequis

Cloner le dépôt, puis se placer dans son dossier (remplacer l'URL par celle du dépôt publié) :

```bash
git clone https://github.com/ereke2005/ransomware-scanner.git
cd ransomware-scanner
```

Sous Windows PowerShell :

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Sous Linux/macOS :

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

**Remarque :** ne pas remplacer `scikit-learn==1.9.1` arbitrairement, le modèle a été entraîné avec cette version. Pour les tests PDF optionnels, installer :

```bash
python -m pip install "pypdf<7"
```

La suite actuelle appelle `PdfWriter.add_js()`, méthode supprimée dans pypdf 7. Une adaptation future des tests à `add_open_action()` est préférable. [Documentation pypdf](https://pypdf.readthedocs.io/en/7.0.0/user/add-javascript.html).

### 3.2 Tester le moteur multi-formats

```bash
python test_filescan.py
```

Le script teste notamment des fichiers ordinaires (`.txt`, `.csv`, `.png`, `.html`, `.docx`, `.zip`, `.py`, `.sh`, `.pdf`), des PDF avec actions actives, des fichiers dissimulés et des indicateurs de risque. **Si tous les contrôles aboutissent**, le message attendu est :

```text
Tous les tests passent.
```

En cas d'erreur `DeprecationError: add_js ... removed in pypdf 7.0.0`, vérifier `python -m pip show pypdf`, puis utiliser la version de test compatible indiquée ci-dessus. Ce problème affecte la **génération de PDF par les tests**, pas nécessairement la détection elle-même.

### 3.3 Tester l'API sous Windows PowerShell

Deux variables sont nécessaires pour désigner un PE accepté et un PE classé suspect **par le modèle actuel**. Les lanceurs de `pip` conviennent aux tests observés :

```powershell
$d = python -c "import pip._vendor.distlib as d, os; print(os.path.dirname(d.__file__))"
Test-Path "$d\t64.exe"
Test-Path "$d\t32.exe"
$env:TEST_BENIGN_PE = "$d\t64.exe"
$env:TEST_SUSPECT_PE = "$d\t32.exe"
python test_app.py
```

Les deux commandes `Test-Path` doivent renvoyer `True` avant l'exécution du test. Sinon, rechercher des PE de test équivalents et renseigner leurs chemins. **Important : `t32.exe` est un exécutable légitime, pas un ransomware**. Le modèle le juge suspect, ce qui révèle un faux positif et permet uniquement de contrôler la logique de blocage.

**Ne pas utiliser** la syntaxe Linux `TEST_BENIGN_PE=... TEST_SUSPECT_PE=... python test_app.py` directement dans PowerShell : elle provoque une erreur de commande inconnue.

Le test vérifie `/health`, l'authentification, les fichiers manquants, les verdicts, les archives, le traitement des PDF, les limites de taille, les journaux, le nettoyage temporaire et la limitation de débit. Sur l'environnement de développement utilisé pour ce projet, **`test_app.py` s'est terminé par `Tous les tests passent.`**

### 3.4 Tester l'interface dans un navigateur

Sous PowerShell :

```powershell
$env:SCAN_API_KEY = "remplacer-par-votre-clé-de-test"
$env:SCAN_POLICY = "monitor"
python app.py
```

Ouvrir `http://127.0.0.1:8000`, envoyer un fichier de test non sensible, puis consulter son type, son verdict et les indicateurs retournés. Le mode `monitor` permet d'observer avant d'envisager le blocage. L'URL indiquée correspond au **serveur de développement local**, pas à un déploiement public sécurisé.

### 3.5 Évaluer le modèle au-delà des tests logiciels

**Réussir les tests automatisés ne prouve pas qu'un vrai ransomware sera détecté.** Pour mesurer les performances :

1. Constituer un jeu d'évaluation **indépendant, étiqueté et autorisé**, contenant différents exécutables légitimes et échantillons malveillants ; éviter l'exécution de malwares et réserver leur manipulation à un environnement isolé et maîtrisé.
2. Enregistrer pour chaque fichier son SHA-256, son type, l'étiquette de référence, le verdict, le score et les indicateurs.
3. Distinguer les résultats du **modèle ML PE** de ceux des **règles pour les autres formats**.
4. Calculer précision, rappel, F1-score, matrice de confusion et taux de faux positifs ; documenter le nombre d'échantillons et leur provenance.
5. Documenter explicitement comment sont traités `A_EXAMINER` et `NON_ANALYSABLE` dans l'évaluation.
6. Étudier les faux positifs connus, dont les lanceurs `pip` 32 bits, avant tout blocage automatique.

Ne déduisez **aucun taux de détection** de la seule réussite de `test_app.py` ou `test_filescan.py`.

### 3.6 Erreurs fréquentes

| Message | Résolution |
|---|---|
| `requirements.txt` introuvable | Entrer dans le sous-dossier qui contient réellement ce fichier (`ls`). |
| `test_filescan.py` introuvable | Vérifier le dossier courant avant de lancer `python test_filescan.py`. |
| `add_js` supprimé dans `pypdf` | Installer temporairement `pypdf<7` pour la suite actuelle, ou mettre à jour les tests. |
| `TEST_BENIGN_PE=...` non reconnu | Utiliser `$env:TEST_BENIGN_PE = "..."` sous PowerShell. |
| `GET /favicon.ico 404` | Icône absente ; cela ne signifie pas que le scan a échoué. |

## Limites (à lire avant de bloquer de vrais utilisateurs)

**Le modèle ML (PE) :**
- Il ne regarde que 15 champs d'en-tête, dont beaucoup décrivent le *compilateur* (version de l'éditeur de liens,
  tailles de pile, présence d'un répertoire de debug), pas le comportement. Il a surtout appris les particularités
  du dataset d'entraînement.
- **Faux positifs mesurés** sur 14 exécutables Windows légitimes distincts (lanceurs pip/setuptools) : les 4 exécutables
  32 bits Intel sont signalés (2 `SUSPECT`, 2 `A_EXAMINER`), les 10 autres (64 bits, ARM) passent. Conséquence : les
  *wheels* `pip` (qui contiennent ces lanceurs) sortent `SUSPECT`. Échantillon petit et peu varié : ce n'est pas un taux,
  c'est un signal d'alarme. À corriger en élargissant le corpus bénin ; en attendant, `ALLOWLIST_FILE`.
- Un ransomware packé, recompilé ou signé peut passer.

**Le moteur de règles :**
- Ce sont des heuristiques écrites à la main, vérifiées sur des échantillons **synthétiques** inoffensifs et sur ~9 700
  fichiers légitimes (0 faux positif hors modèle PE et hors ELF non évalués). **Le taux de détection sur de vrais
  malwares n'a pas été mesuré** : il faut le faire avec un corpus étiqueté avant de communiquer un chiffre.
- Pas d'analyse des flux d'obfuscation poussée : macros VBA non décompilées (présence signalée, contenu non lu),
  PDF en flux non-Flate, JavaScript fortement obfusqué.
- Formats non ouverts : 7z, RAR, ISO, CAB, VHD (classés `A_EXAMINER`). Ajouter `py7zr`/`rarfile` est possible mais
  demande des garde-fous anti-bombe dédiés.
- Un fichier protégé par mot de passe ne peut pas être inspecté (classé `A_EXAMINER`).

**Ce que ce service n'est pas** : une analyse statique d'**envois de fichiers** ne protège pas un poste ou un
serveur déjà infecté. Le blocage d'un ransomware **en cours d'exécution** relève d'une détection comportementale
(chiffrement massif, entropie qui monte, fichiers « piège ») sur la machine ; voir plus bas.

- Le modèle est un fichier `joblib` (pickle) : ne chargez que des modèles dont vous maîtrisez la source.

## Recommandation de déploiement
`SCAN_POLICY=monitor` quelques semaines -> relire `audit.jsonl` (champ `indicators`) -> constituer la liste blanche
des faux positifs -> passer en `block`. Prévoir une voie de recours (message « contactez le support », revue manuelle).

## Avant de publier sur GitHub

- Exclure `.venv/`, `__pycache__/`, les secrets (`.env`) et `audit.jsonl` au moyen d'un `.gitignore`.
- Ne jamais committer de clé API réelle ni de fichiers personnels ou de malwares.
- Vérifier les droits de redistribution de `pe_ransomware_detector.joblib` ; le conserver si sa publication est autorisée et indispensable aux tests.
- Documenter l'état réel des tests : l'API a passé les tests observés, mais **la suite multiformat complète doit encore être relancée après correction de l'incompatibilité pypdf**.

## Étape suivante : détection sur le système
Un agent de surveillance (ex. `watchdog`) peut appeler ce service ou `scanner.py` à chaque nouveau fichier et mettre
les SUSPECT en quarantaine. Pour stopper un chiffrement *en cours*, il faut en plus des signaux comportementaux :
volume de fichiers réécrits par seconde, entropie des fichiers modifiés, changements d'extension en masse,
suppression des copies fantômes, modification de fichiers « canaris » placés dans les dossiers sensibles.
