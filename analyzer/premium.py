"""
Statut premium et quota de scans gratuits.

Un compte non premium a droit à FREE_SCAN_LIMIT scans au total, au-delà il
doit passer premium pour continuer. Cette limite est appliquée ICI, côté
backend, avant de lancer l'analyse — jamais côté frontend seul, qui n'est
qu'un affichage et peut toujours être contourné par un appel direct à l'API.

Le statut premium est lu depuis la table Supabase `profiles`
(colonne `is_premium`), avec la clé service_role : c'est volontaire, cette
colonne ne doit JAMAIS être modifiable par l'utilisateur lui-même via le
frontend (contrairement à un champ dans son user_metadata, qu'il pourrait
éditer via supabase-js). Seul un process backend (ex: webhook Stripe après
paiement confirmé) doit pouvoir la faire passer à true. Voir le schéma SQL
fourni dans la doc pour la table + sa policy RLS (lecture seule pour
l'utilisateur concerné, écriture réservée au service_role).

L'usage, lui, est compté directement à partir de la table `scans` déjà
existante : un scan enregistré avec succès = une unité de quota consommée.
Pas besoin d'un compteur séparé à maintenir en synchro.

Variable d'environnement requise : SUPABASE_SERVICE_ROLE_KEY (la même que
celle utilisée par history.py).
"""
import os
from typing import Optional

import httpx
from fastapi import HTTPException

from .auth import AuthUser, SUPABASE_URL

SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY")

# Nombre de scans gratuits accordés à un compte non premium, au total (pas par mois).
FREE_SCAN_LIMIT = 1

_PROFILES_REST_URL = f"{SUPABASE_URL}/rest/v1/profiles" if SUPABASE_URL else None
_SCANS_REST_URL = f"{SUPABASE_URL}/rest/v1/scans" if SUPABASE_URL else None


def _service_headers(extra: Optional[dict] = None) -> dict:
    headers = {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
    }
    if extra:
        headers.update(extra)
    return headers


def _premium_profile(user_id: str) -> dict:
    """
    Lit profiles.is_premium + profiles.plan pour cet utilisateur (le plan est
    renseigné par le webhook Stripe, voir stripe_billing.py). Absence de ligne
    ou erreur -> considéré comme NON premium plutôt que de débloquer par erreur.
    """
    if not _PROFILES_REST_URL or not SUPABASE_SERVICE_ROLE_KEY:
        print("[premium] Vérification du statut sautée : SUPABASE_URL et/ou "
              "SUPABASE_SERVICE_ROLE_KEY manquant(e)(s) côté serveur.")
        return {}
    try:
        resp = httpx.get(
            _PROFILES_REST_URL,
            params={"id": f"eq.{user_id}", "select": "is_premium,plan"},
            headers=_service_headers(),
            timeout=10,
        )
        resp.raise_for_status()
        rows = resp.json()
        return rows[0] if rows else {}
    except Exception as e:
        print(f"[premium] Echec de la lecture du profil : {e}")
        return {}


def _is_premium(user_id: str) -> bool:
    return bool(_premium_profile(user_id).get("is_premium"))


def _count_scans(user_id: str) -> int:
    """Compte le nombre de scans déjà enregistrés pour cet utilisateur."""
    if not _SCANS_REST_URL or not SUPABASE_SERVICE_ROLE_KEY:
        print("[premium] Comptage sauté : SUPABASE_URL et/ou "
              "SUPABASE_SERVICE_ROLE_KEY manquant(e)(s) côté serveur.")
        return 0
    try:
        resp = httpx.get(
            _SCANS_REST_URL,
            params={"user_id": f"eq.{user_id}", "select": "id"},
            # On ne veut que le total, pas les lignes : Range 0-0 + count=exact
            # renvoie le compte total dans l'en-tête Content-Range sans
            # rapatrier tout l'historique de l'utilisateur.
            headers=_service_headers({"Prefer": "count=exact", "Range": "0-0"}),
            timeout=10,
        )
        resp.raise_for_status()
        content_range = resp.headers.get("content-range", "")  # ex: "0-0/3"
        total = content_range.split("/")[-1]
        return int(total) if total.isdigit() else 0
    except Exception as e:
        print(f"[premium] Echec du comptage des scans : {e}")
        return 0


def get_scan_quota_status(user: AuthUser) -> dict:
    """Retourne l'état du quota + du plan premium, consommé par /api/me du frontend."""
    profile = _premium_profile(user.id)
    is_premium = bool(profile.get("is_premium"))
    plan = profile.get("plan") if is_premium else None

    scans_used = 0 if is_premium else _count_scans(user.id)
    limit = None if is_premium else FREE_SCAN_LIMIT
    remaining = None if is_premium else max(0, FREE_SCAN_LIMIT - scans_used)
    return {
        "is_premium": is_premium,
        "plan": plan,
        # Le Customer Portal Stripe ne gère que les abonnements (mensuel/annuel).
        # Le plan à vie est un paiement unique : rien à gérer/résilier.
        "can_manage_billing": is_premium and plan in ("monthly", "annual"),
        "scans_used": scans_used,
        "limit": limit,
        "remaining": remaining,
    }


def enforce_scan_quota(user: AuthUser) -> None:
    """
    À appeler avant de lancer une analyse. Lève une 402 Payment Required si
    l'utilisateur n'est pas premium et a déjà consommé son quota gratuit.
    """
    status = get_scan_quota_status(user)
    if not status["is_premium"] and status["scans_used"] >= FREE_SCAN_LIMIT:
        raise HTTPException(
            status_code=402,
            detail=(
                f"Tu as atteint la limite de {FREE_SCAN_LIMIT} scan(s) gratuit(s). "
                "Passe en Premium pour continuer à scanner tes builds."
            ),
        )