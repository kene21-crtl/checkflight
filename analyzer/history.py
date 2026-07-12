"""
Persistance des scans dans Supabase (table `scans`), pour pouvoir revenir
sur un ancien rapport ou comparer deux scans dans le temps.

Le backend écrit avec la clé SERVICE_ROLE (elle contourne la Row Level
Security), parce que c'est lui qui a déjà authentifié l'utilisateur via son
JWT (voir auth.py) — inutile de repasser par le JWT utilisateur pour l'écriture.

La LECTURE de l'historique, elle, ne passe PAS par ce backend : le frontend
interroge directement Supabase avec la session de l'utilisateur (anon key +
JWT), et la Row Level Security (voir supabase/schema.sql) garantit que
chacun ne voit que ses propres scans. Ça évite de dupliquer des endpoints
GET /api/scans côté backend pour un simple SELECT filtré par user_id.

Variable d'environnement requise : SUPABASE_SERVICE_ROLE_KEY
(Project Settings > API > "service_role" secret, PAS la clé "anon").
Ne JAMAIS exposer cette clé côté frontend : elle contourne toutes les
policies RLS, contrairement à la clé anon utilisée dans index.html.
"""
import os
from typing import Optional

import httpx

from .report import ScanReport
from .auth import AuthUser, SUPABASE_URL

SUPABASE_SERVICE_ROLE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY")

_SCANS_REST_URL = f"{SUPABASE_URL}/rest/v1/scans" if SUPABASE_URL else None


def save_scan(report: ScanReport, user: AuthUser, stack: str) -> Optional[str]:
    """
    Enregistre le rapport dans Supabase et retourne l'id (uuid) du scan créé.

    Ne lève JAMAIS d'exception : un problème d'enregistrement de l'historique
    ne doit jamais faire échouer un scan qui, lui, a fonctionné. En cas
    d'échec, on log côté serveur et on retourne None — le rapport est quand
    même retourné normalement au client, simplement sans id d'historique.
    """
    if not _SCANS_REST_URL or not SUPABASE_SERVICE_ROLE_KEY:
        print("[history] Enregistrement sauté : SUPABASE_URL et/ou "
              "SUPABASE_SERVICE_ROLE_KEY manquant(e)(s) côté serveur.")
        return None

    data = report.to_dict()
    row = {
        "user_id": user.id,
        "app_name": data["app_name"],
        "bundle_id": data["bundle_id"],
        "version": data["version"],
        "build": data["build"],
        "stack": stack,
        "score_pct": data["score_pct"],
        "ready_for_submission": data["ready_for_submission"],
        "summary": data["summary"],
        "report": data,  # rapport complet (findings inclus), tel que renvoyé par /api/analyze
        "scanned_at": data["scanned_at"],
    }

    try:
        resp = httpx.post(
            _SCANS_REST_URL,
            json=row,
            headers={
                "apikey": SUPABASE_SERVICE_ROLE_KEY,
                "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
                "Content-Type": "application/json",
                "Prefer": "return=representation",
            },
            timeout=10,
        )
        resp.raise_for_status()
        created = resp.json()
        return created[0]["id"] if created else None
    except Exception as e:
        print(f"[history] Echec de l'enregistrement du scan en base : {e}")
        return None