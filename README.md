# App Store Pre-Check — MVP

Analyse statique d'un `.ipa` pour détecter, **en quelques secondes**, les causes
de rejet App Store les plus fréquentes et automatisables — avant de perdre 24-48h
à attendre la review humaine d'Apple.

## Ce que ça vérifie réellement

| Vérification | Source | Sévérité si problème |
|---|---|---|
| Métadonnées obligatoires (version, bundle ID) | `Info.plist` | Blocage |
| Export compliance (`ITSAppUsesNonExemptEncryption`) | `Info.plist` | Avertissement |
| ATS désactivé globalement | `Info.plist` | Avertissement |
| `UIWebView` (banni depuis 2020) | Binaire | Blocage |
| Secrets en dur (clés Stripe/AWS/Google, clés privées) | Binaire | Avertissement |
| Login tiers (Facebook/Google) sans Sign in with Apple | Binaire | Blocage |
| Usage d'API sensible (caméra, localisation, contacts…) sans description associée | Binaire + `Info.plist` | Blocage |
| IDFA/AdSupport utilisé sans `NSUserTrackingUsageDescription` | Binaire + `Info.plist` | Blocage |
| SDK de paiement externe (risque 3.1.1) | Binaire | Avertissement |
| Build de dev (`get-task-allow=true`) au lieu de distribution | Provisioning profile | Blocage |
| Profil de provisioning expiré | Provisioning profile | Blocage |

## Ce que ça NE vérifie PAS (et ne pourra jamais garantir)

- Qualité de design / expérience "native" perçue par un reviewer humain
- Contenu inapproprié ou sensible selon le contexte culturel
- Comportement réel des flows (un reviewer teste l'app en conditions réelles)
- Tout ce qui dépend d'une lecture subjective des guidelines

**Ce produit doit être vendu comme un filet de sécurité, jamais comme une garantie
de passage.** Le disclaimer est affiché dans chaque rapport pour cette raison.

## Historique des scans

Chaque scan est automatiquement enregistré dans Supabase (table `scans`),
ce qui permet de rouvrir un ancien rapport ou de comparer deux scans entre
eux depuis le bouton **Historique** du frontend.

- **Écriture** : faite par le backend juste après chaque `/api/analyze`,
  avec la clé `service_role` (voir `analyzer/history.py`). Un échec
  d'enregistrement ne fait jamais échouer le scan lui-même — il est juste
  loggé côté serveur.
- **Lecture** : faite directement par le frontend via `supabase-js`, avec
  la session de l'utilisateur. La Row Level Security garantit que chacun ne
  voit que ses propres scans (voir `supabase/schema.sql`).

**Mise en place (une seule fois) :**
1. Dans le Dashboard Supabase > SQL Editor, exécute `backend/supabase/schema.sql`
   pour créer la table `scans` et sa policy RLS.
2. Ajoute la variable d'environnement `SUPABASE_SERVICE_ROLE_KEY` côté backend
   (fichier `.env`, à côté de `SUPABASE_URL` et `SUPABASE_JWT_SECRET`) : on la
   trouve dans Project Settings > API > "service_role" secret.
   ⚠️ Cette clé contourne toutes les policies RLS — elle ne doit **jamais**
   être exposée côté frontend, contrairement à la clé `anon` déjà utilisée
   dans `index.html`.

## Installation

### Backend
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```
L'API dépend de deux outils système : `strings` (paquet `binutils`, présent
par défaut sur la plupart des distros Linux/macOS) et `openssl` (pour décoder
le profil de provisioning). Si l'un des deux est absent, les vérifications
correspondantes sont simplement sautées avec un message explicite dans le
rapport plutôt qu'un crash.

### Frontend
Le frontend est un fichier HTML statique sans build step. Servez-le simplement :
```bash
cd frontend
python3 -m http.server 5500
```
Puis ouvrez `http://127.0.0.1:5500`. Par défaut il appelle l'API sur
`http://127.0.0.1:8000`. Pour pointer vers une autre URL, ajoutez avant le
`<script>` principal :
```html
<script>window.APP_STORE_CHECKER_API = "https://votre-api.exemple.com";</script>
```

## Tester rapidement sans vrai .ipa

Un `.ipa` est juste un zip contenant `Payload/MonApp.app/Info.plist` (+ binaire
+ `embedded.mobileprovision`). Vous pouvez zipper n'importe quel bundle `.app`
existant en `.ipa` pour tester : `zip -r test.ipa Payload/`.

## Pistes pour transformer ça en vrai SaaS

1. **Auth + multi-tenant** : un compte par équipe, historique des scans, comparaison entre versions.
2. **Intégration CI/CD** : action GitHub Actions / plugin Fastlane qui poste l'IPA à chaque build et fait échouer le pipeline si un blocage est détecté.
3. **App Store Connect API** : connecter le compte développeur pour croiser aussi les metadata (captures d'écran, description, politique de confidentialité — vérifier que l'URL répond bien en HTTP 200).
4. **Couche LLM** (Claude) au-dessus du rapport brut pour : reformuler chaque finding en langage clair adapté au niveau technique de l'utilisateur, proposer un correctif de code, et surveiller les changements de guidelines Apple pour mettre à jour les règles automatiquement.
5. **Base de règles versionnée** : les guidelines Apple changent — externaliser `API_TO_USAGE_KEY` et les patterns dans un fichier de config mis à jour régulièrement plutôt que dans le code.
6. **Score de confiance différencié** : distinguer clairement "j'ai vérifié et c'est bon" de "je n'ai pas pu vérifier" (ex: `strings`/`openssl` absents) — actuellement fait via la sévérité `info`, mais un vrai produit doit le rendre très visible pour ne pas donner une fausse impression de sécurité.

## Structure du projet

```
backend/
  main.py                  # API FastAPI, POST /api/analyze
  analyzer/
    ipa_extract.py         # dézippage + localisation des fichiers utiles
    plist_checks.py        # règles sur Info.plist
    binary_checks.py       # scan heuristique du binaire (strings + regex)
    entitlements_checks.py # décodage du provisioning profile (openssl)
    history.py             # enregistrement de chaque scan dans Supabase
    report.py               # modèle de données + calcul du score
  supabase/
    schema.sql              # table `scans` + policy RLS, à exécuter une fois
frontend/
  index.html              # upload + rapport + historique/comparaison (aucune dépendance de build)
```