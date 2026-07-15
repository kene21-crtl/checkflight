"""
Intégration Stripe pour le premium payant : 3 plans au choix (mensuel, annuel,
à vie). Ce module ne fait AUCUNE hypothèse de confiance côté client : le seul
endroit qui fait autorité sur le statut premium d'un compte est le webhook
Stripe traité ici, qui écrit dans `profiles.is_premium` (Supabase, clé
service_role). Le frontend ne fait que déclencher un Checkout Session et
afficher ce que /api/me renvoie.

Plans (montants configurés côté Stripe Dashboard, PAS ici — ce module ne
fait que référencer les Price ID par variable d'environnement, pour pouvoir
changer un prix sans toucher au code) :

  - monthly  (abonnement, 9.99€/mois)
  - annual   (abonnement, 89.99€/an)
  - lifetime (paiement unique, 189.99€, accès à vie — pas de renouvellement,
              donc jamais révoqué par un événement d'abonnement Stripe)

Variables d'environnement requises :
  STRIPE_SECRET_KEY       clé secrète API Stripe (sk_live_... / sk_test_...)
  STRIPE_WEBHOOK_SECRET   secret de signature du endpoint webhook (whsec_...)
  STRIPE_PRICE_MONTHLY    Price ID Stripe du plan mensuel (price_...)
  STRIPE_PRICE_ANNUAL     Price ID Stripe du plan annuel (price_...)
  STRIPE_PRICE_LIFETIME   Price ID Stripe du plan à vie (price_..., type "one time")
  FRONTEND_URL            URL du frontend, pour les redirections après paiement
                          (ex: https://app.exemple.com). Fallback sur le serveur
                          local de dev si absent.

Variable déjà utilisée ailleurs dans le projet, réutilisée ici :
  SUPABASE_SERVICE_ROLE_KEY  (voir history.py / premium.py)
"""
import os
from typing import Optional, Dict, Any

import httpx
import stripe
from fastapi import HTTPException

from .auth import AuthUser, SUPABASE_URL

STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET")
stripe.api_key = STRIPE_SECRET_KEY

FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://127.0.0.1:5500").rstrip("/")

SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY")
_PROFILES_REST_URL = f"{SUPABASE_URL}/rest/v1/profiles" if SUPABASE_URL else None

# Définition des 3 plans. "display_price" est purement indicatif pour le
# frontend (GET /api/billing/plans) — le prix réel facturé est TOUJOURS celui
# configuré sur le Price Stripe correspondant, jamais une valeur codée ici.
PLANS: Dict[str, Dict[str, Any]] = {
    "monthly": {
        "label": "Mensuel",
        "price_env": "STRIPE_PRICE_MONTHLY",
        "mode": "subscription",
        "display_price": "9,99 €",
        "display_period": "/ mois",
    },
    "annual": {
        "label": "Annuel",
        "price_env": "STRIPE_PRICE_ANNUAL",
        "mode": "subscription",
        "display_price": "89,99 €",
        "display_period": "/ an",
    },
    "lifetime": {
        "label": "À vie",
        "price_env": "STRIPE_PRICE_LIFETIME",
        "mode": "payment",
        "display_price": "189,99 €",
        "display_period": "paiement unique",
    },
}


def public_plans() -> Dict[str, Dict[str, str]]:
    """Version publique (sans détails internes) pour GET /api/billing/plans."""
    return {
        key: {
            "label": p["label"],
            "display_price": p["display_price"],
            "display_period": p["display_period"],
            "mode": p["mode"],
        }
        for key, p in PLANS.items()
    }


def _price_id(plan: str) -> str:
    env_name = PLANS[plan]["price_env"]
    price_id = os.environ.get(env_name)
    if not price_id:
        raise HTTPException(
            status_code=500,
            detail=f"Configuration Stripe incomplète côté serveur : variable {env_name} manquante.",
        )
    return price_id


def _service_headers(extra: Optional[dict] = None) -> dict:
    headers = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
    }
    if extra:
        headers.update(extra)
    return headers


def _get_profile(user_id: str) -> Optional[dict]:
    if not _PROFILES_REST_URL or not SUPABASE_SERVICE_ROLE_KEY:
        print("[stripe_billing] Lecture profil sautée : config Supabase manquante côté serveur.")
        return None
    try:
        resp = httpx.get(
            _PROFILES_REST_URL,
            params={"id": f"eq.{user_id}", "select": "*"},
            headers=_service_headers(),
            timeout=10,
        )
        resp.raise_for_status()
        rows = resp.json()
        return rows[0] if rows else None
    except Exception as e:
        print(f"[stripe_billing] Echec de la lecture du profil : {e}")
        return None


def _upsert_profile(user_id: str, fields: dict) -> None:
    """
    Crée ou met à jour la ligne `profiles` de cet utilisateur. Utilise l'upsert
    PostgREST (Prefer: resolution=merge-duplicates) : fonctionne que la ligne
    existe déjà ou non, sans avoir à faire un SELECT préalable.
    """
    if not _PROFILES_REST_URL or not SUPABASE_SERVICE_ROLE_KEY:
        print("[stripe_billing] Upsert profil sauté : config Supabase manquante côté serveur.")
        return
    row = {"id": user_id, **fields}
    try:
        resp = httpx.post(
            _PROFILES_REST_URL,
            json=row,
            headers=_service_headers({
                "Content-Type": "application/json",
                "Prefer": "resolution=merge-duplicates,return=minimal",
            }),
            timeout=10,
        )
        resp.raise_for_status()
    except Exception as e:
        print(f"[stripe_billing] Echec de l'upsert du profil : {e}")


def _find_user_id_by_customer(customer_id: str) -> Optional[str]:
    if not _PROFILES_REST_URL or not SUPABASE_SERVICE_ROLE_KEY or not customer_id:
        return None
    try:
        resp = httpx.get(
            _PROFILES_REST_URL,
            params={"stripe_customer_id": f"eq.{customer_id}", "select": "id"},
            headers=_service_headers(),
            timeout=10,
        )
        resp.raise_for_status()
        rows = resp.json()
        return rows[0]["id"] if rows else None
    except Exception as e:
        print(f"[stripe_billing] Recherche du user par customer_id échouée : {e}")
        return None


def get_or_create_stripe_customer(user: AuthUser) -> str:
    """Réutilise le customer Stripe déjà associé au compte, sinon en crée un."""
    profile = _get_profile(user.id)
    existing = profile.get("stripe_customer_id") if profile else None
    if existing:
        return existing

    customer = stripe.Customer.create(
        email=user.email,
        name=user.full_name or None,
        metadata={"supabase_user_id": user.id},
    )
    _upsert_profile(user.id, {"stripe_customer_id": customer["id"]})
    return customer["id"]


def create_checkout_session(user: AuthUser, plan: str) -> str:
    """
    Crée une Checkout Session Stripe pour le plan demandé et retourne son URL.
    Le frontend redirige simplement l'utilisateur vers cette URL.
    """
    if not STRIPE_SECRET_KEY:
        raise HTTPException(status_code=500, detail="Stripe non configuré côté serveur (STRIPE_SECRET_KEY manquant).")
    if plan not in PLANS:
        raise HTTPException(status_code=400, detail="Plan inconnu. Choix possibles : monthly, annual, lifetime.")

    customer_id = get_or_create_stripe_customer(user)
    price_id = _price_id(plan)
    mode = PLANS[plan]["mode"]  # "subscription" (monthly/annual) ou "payment" (lifetime)

    session_kwargs = dict(
        customer=customer_id,
        mode=mode,
        line_items=[{"price": price_id, "quantity": 1}],
        success_url=f"{FRONTEND_URL}/?checkout=success",
        cancel_url=f"{FRONTEND_URL}/?checkout=cancel",
        client_reference_id=user.id,
        metadata={"supabase_user_id": user.id, "plan": plan},
        allow_promotion_codes=True,
    )
    # Le metadata sur la session elle-même suffit pour checkout.session.completed,
    # mais on le duplique sur l'objet créé (subscription ou payment_intent) pour
    # pouvoir retrouver l'utilisateur depuis les événements ultérieurs qui portent
    # sur CET objet (ex: customer.subscription.updated ne renvoie pas la session).
    if mode == "subscription":
        session_kwargs["subscription_data"] = {"metadata": {"supabase_user_id": user.id, "plan": plan}}
    else:
        session_kwargs["payment_intent_data"] = {"metadata": {"supabase_user_id": user.id, "plan": plan}}

    try:
        session = stripe.checkout.Session.create(**session_kwargs)
    except stripe.error.StripeError as e:
        raise HTTPException(status_code=502, detail=f"Erreur Stripe lors de la création du paiement : {e.user_message or str(e)}")

    return session.url


def create_portal_session(user: AuthUser) -> str:
    """
    Session du Stripe Customer Portal, pour qu'un abonné mensuel/annuel puisse
    gérer/résilier lui-même son abonnement ou changer sa carte. Sans objet pour
    le plan 'à vie' (paiement unique, pas d'abonnement à gérer) — le frontend
    ne doit pas proposer ce bouton dans ce cas.
    """
    if not STRIPE_SECRET_KEY:
        raise HTTPException(status_code=500, detail="Stripe non configuré côté serveur (STRIPE_SECRET_KEY manquant).")

    profile = _get_profile(user.id)
    customer_id = profile.get("stripe_customer_id") if profile else None
    if not customer_id:
        raise HTTPException(status_code=400, detail="Aucun compte de facturation Stripe associé à cet utilisateur.")

    try:
        portal = stripe.billing_portal.Session.create(customer=customer_id, return_url=f"{FRONTEND_URL}/")
    except stripe.error.StripeError as e:
        raise HTTPException(status_code=502, detail=f"Erreur Stripe lors de l'ouverture du portail : {e.user_message or str(e)}")

    return portal.url


def handle_webhook_event(payload: bytes, sig_header: str) -> None:
    """
    Vérifie la signature Stripe puis traite l'événement. Ne renvoie rien :
    lève une HTTPException 400 si la signature est invalide (Stripe considère
    alors l'appel comme un échec et retentera plus tard).
    """
    if not STRIPE_WEBHOOK_SECRET:
        raise HTTPException(status_code=500, detail="STRIPE_WEBHOOK_SECRET manquant côté serveur.")

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, STRIPE_WEBHOOK_SECRET)
    except ValueError:
        raise HTTPException(status_code=400, detail="Payload webhook Stripe illisible.")
    except stripe.error.SignatureVerificationError:
        raise HTTPException(status_code=400, detail="Signature webhook Stripe invalide.")

    event_type = event["type"]
    obj = event["data"]["object"]

    if event_type == "checkout.session.completed":
        _handle_checkout_completed(obj)
    elif event_type in ("customer.subscription.updated", "customer.subscription.deleted"):
        _handle_subscription_status_change(obj)
    # invoice.payment_failed n'est PAS traité ici pour couper l'accès : Stripe
    # retente automatiquement le paiement plusieurs jours de suite, et
    # customer.subscription.updated passera le statut à 'past_due' puis
    # 'unpaid'/'canceled' si ça persiste réellement — c'est CET événement-là
    # qui doit déclencher la révocation, pas le premier échec de paiement.


def _safe_get(obj, key: str, default=None):
    """
    Accès type dict.get() qui fonctionne aussi bien si `obj` est un dict
    Python classique qu'un objet Stripe (StripeObject). Certaines versions
    de la librairie stripe exposent __getitem__ (obj["clé"]) mais PAS .get(),
    ce qui fait planter un simple obj.get("clé") avec une AttributeError.
    On passe donc systématiquement par l'indexation + try/except plutôt que
    par .get(), pour rester compatible quelle que soit la version installée.
    """
    try:
        value = obj[key]
        return value if value is not None else default
    except (KeyError, TypeError, AttributeError):
        return default


def _handle_checkout_completed(session_obj: dict) -> None:
    metadata = _safe_get(session_obj, "metadata", {}) or {}
    user_id = _safe_get(session_obj, "client_reference_id") or _safe_get(metadata, "supabase_user_id")
    if not user_id:
        print("[stripe_billing] checkout.session.completed sans supabase_user_id identifiable, ignoré.")
        return

    plan = _safe_get(metadata, "plan", "unknown")
    fields = {
        "is_premium": True,
        "plan": plan,
        "stripe_customer_id": _safe_get(session_obj, "customer"),
    }
    subscription_id = _safe_get(session_obj, "subscription")
    if subscription_id:
        fields["stripe_subscription_id"] = subscription_id

    _upsert_profile(user_id, fields)


def _handle_subscription_status_change(subscription_obj: dict) -> None:
    status = _safe_get(subscription_obj, "status")  # active, trialing, past_due, unpaid, canceled, incomplete_expired...
    customer_id = _safe_get(subscription_obj, "customer")

    metadata = _safe_get(subscription_obj, "metadata", {}) or {}
    user_id = _safe_get(metadata, "supabase_user_id")
    if not user_id:
        user_id = _find_user_id_by_customer(customer_id)
    if not user_id:
        print(f"[stripe_billing] Impossible d'associer la subscription {_safe_get(subscription_obj, 'id')} à un utilisateur.")
        return

    # 'active'/'trialing' -> premium actif. Tout le reste (past_due persistant,
    # unpaid, canceled, incomplete_expired) -> accès révoqué. Le plan 'lifetime'
    # n'a pas d'abonnement Stripe et n'est donc jamais concerné par cet événement.
    is_active = status in ("active", "trialing")
    _upsert_profile(user_id, {
        "is_premium": is_active,
        "stripe_subscription_id": _safe_get(subscription_obj, "id"),
    })