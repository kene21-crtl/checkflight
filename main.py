"""
API principale. Un seul endpoint utile : POST /api/analyze, qui accepte un
fichier .ipa et retourne un rapport JSON structuré.

Lancer en local :
    pip install -r requirements.txt
    uvicorn main:app --reload --port 8000
"""
import os
import tempfile
import traceback

from dotenv import load_dotenv
load_dotenv()

# ... reste des imports (fastapi, analyzer, etc.)

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Depends, Request, Body
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from analyzer import (
    extract_ipa, cleanup, InvalidIPAError,
    load_plist, check_plist, declared_usage_keys,
    check_binary, check_entitlements,
    ScanReport, VALID_STACKS,
    get_current_user, AuthUser,
    save_scan,
    get_scan_quota_status, enforce_scan_quota,
    create_checkout_session, create_portal_session, handle_webhook_event,
    public_plans,
)

app = FastAPI(title="App Store Pre-Check API", version="0.1.0")

# En prod, restreindre allow_origins au domaine du frontend réel.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_UPLOAD_BYTES = 500 * 1024 * 1024  # 500 Mo


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/me")
def me(user: AuthUser = Depends(get_current_user)):
    """
    Renvoie le statut premium et le quota de scans de l'utilisateur connecté.
    Utilisé par le frontend pour afficher le bon état (badge Premium, message
    de quota restant, écran d'upsell) sans avoir à tenter un scan pour le savoir.
    """
    return get_scan_quota_status(user)


@app.get("/api/billing/plans")
def billing_plans():
    """
    Renvoie les 3 plans premium disponibles (libellé + prix affiché). Les
    montants réels facturés sont toujours ceux configurés sur les Price Stripe
    correspondants (STRIPE_PRICE_MONTHLY/ANNUAL/LIFETIME côté serveur) — ce
    endpoint sert uniquement à afficher un prix cohérent dans l'UI, il ne
    déclenche aucun paiement.
    """
    return public_plans()


@app.post("/api/billing/checkout")
def billing_checkout(
    payload: dict = Body(...),
    user: AuthUser = Depends(get_current_user),
):
    """
    Crée une Stripe Checkout Session pour le plan demandé ("monthly", "annual"
    ou "lifetime") et renvoie son URL. Le frontend n'a plus qu'à rediriger
    l'utilisateur dessus (window.location.href = url).
    """
    plan = payload.get("plan")
    if not plan:
        raise HTTPException(status_code=400, detail="Le champ 'plan' est requis (monthly, annual ou lifetime).")
    url = create_checkout_session(user, plan)
    return {"url": url}


@app.post("/api/billing/portal")
def billing_portal(user: AuthUser = Depends(get_current_user)):
    """
    Crée une session du Stripe Customer Portal, pour qu'un abonné (mensuel ou
    annuel) puisse gérer/résilier son abonnement ou mettre à jour sa carte.
    Sans objet pour le plan à vie (paiement unique, rien à gérer) : le
    frontend ne doit proposer ce bouton que si /api/me renvoie
    can_manage_billing=true.
    """
    url = create_portal_session(user)
    return {"url": url}


@app.post("/api/billing/webhook")
async def billing_webhook(request: Request):
    """
    Endpoint appelé directement par Stripe (pas par le frontend). C'est le
    SEUL endroit qui fait autorité pour activer/désactiver le statut premium :
    on ne fait jamais confiance à un simple "paiement terminé" côté client.

    À configurer dans le Dashboard Stripe (Developers > Webhooks) sur cette
    URL, avec au minimum les événements : checkout.session.completed,
    customer.subscription.updated, customer.subscription.deleted.

    IMPORTANT : la vérification de signature Stripe a besoin du corps brut
    exact de la requête (pas du JSON re-sérialisé), d'où l'usage de
    `await request.body()` plutôt que d'un paramètre Pydantic.
    """
    payload = await request.body()
    sig_header = request.headers.get("stripe-signature", "")
    handle_webhook_event(payload, sig_header)
    return {"received": True}


@app.post("/api/analyze")
async def analyze_ipa(
    file: UploadFile = File(...),
    stack: str = Form("unknown"),
    user: AuthUser = Depends(get_current_user),
):
    if not file.filename.lower().endswith(".ipa"):
        raise HTTPException(status_code=400, detail="Le fichier doit avoir l'extension .ipa")

    if stack not in VALID_STACKS:
        stack = "unknown"

    # Contrôle du quota AVANT tout traitement du fichier : un utilisateur non
    # premium qui a déjà consommé son scan gratuit est bloqué ici, avant même
    # d'écrire l'upload sur disque. Lève une 402 si la limite est atteinte.
    enforce_scan_quota(user)

    # On écrit le fichier uploadé sur disque (streaming, pour ne pas tout charger en mémoire)
    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".ipa")
    total_written = 0
    try:
        with os.fdopen(tmp_fd, "wb") as tmp:
            while chunk := await file.read(1024 * 1024):
                total_written += len(chunk)
                if total_written > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Fichier trop volumineux (max 500 Mo).")
                tmp.write(chunk)

        report = _run_pipeline(tmp_path, stack)

        # Enregistrement dans l'historique (Supabase). Best-effort : un échec
        # ici ne doit jamais faire échouer la réponse d'un scan qui a marché.
        scan_id = save_scan(report, user, stack)

        payload = report.to_dict()
        payload["id"] = scan_id  # None si l'enregistrement a échoué côté serveur
        return JSONResponse(content=payload)

    except InvalidIPAError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except HTTPException:
        raise
    except Exception:
        # On ne renvoie jamais la stacktrace brute au client, mais on la garde en log serveur.
        traceback.print_exc()
        raise HTTPException(status_code=500, detail="Erreur interne pendant l'analyse.")
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def _run_pipeline(ipa_path: str, stack: str = "unknown") -> ScanReport:
    extracted = extract_ipa(ipa_path)
    report = ScanReport()

    try:
        plist = load_plist(extracted.info_plist_path)
        report.app_name = plist.get("CFBundleName", plist.get("CFBundleDisplayName", "Unknown"))
        report.bundle_id = plist.get("CFBundleIdentifier", "unknown")
        report.version = str(plist.get("CFBundleShortVersionString", "?"))
        report.build = str(plist.get("CFBundleVersion", "?"))

        usage_keys = declared_usage_keys(plist)

        report.add(check_plist(plist, stack))
        report.add(check_binary(extracted.executable_path, set(usage_keys.keys()), stack))
        report.add(check_entitlements(extracted.provision_path, stack))

    except Exception as e:
        report.errors.append(f"Erreur pendant l'analyse : {e}")
    finally:
        cleanup(extracted)

    return report