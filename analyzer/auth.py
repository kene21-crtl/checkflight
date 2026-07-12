"""
Vérification des tokens JWT émis par Supabase Auth.

Depuis la migration de Supabase vers les "JWT Signing Keys" (clés asymétriques,
ex: ECC P-256 / ES256), les tokens ne sont plus signés avec un secret partagé
(HS256) mais avec une clé privée dont seule la clé PUBLIQUE est nécessaire pour
vérifier la signature. On récupère cette clé publique via l'endpoint JWKS
standard du projet Supabase :

    https://<project_ref>.supabase.co/auth/v1/.well-known/jwks.json

PyJWT (via PyJWKClient) télécharge et met en cache ces clés automatiquement.

Variables d'environnement :
  SUPABASE_URL          requise (ex: https://osncwqljzydvldcrupar.supabase.co)
  SUPABASE_JWT_SECRET   optionnelle, fallback HS256 pour les anciens tokens
                        émis avant une rotation de clé (période de transition)
  AUTH_DEBUG            optionnelle, "true" pour renvoyer la VRAIE cause de
                        l'échec d'auth dans la réponse HTTP (utile en dev
                        local). Laisser absent/false en production : ça évite
                        de donner des indices à un attaquant qui teste des
                        tokens forgés.
"""
import os
import traceback
from dataclasses import dataclass
from typing import Optional

import jwt
from fastapi import Header, HTTPException

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_JWT_SECRET = os.environ.get("SUPABASE_JWT_SECRET")
AUTH_DEBUG = os.environ.get("AUTH_DEBUG", "").lower() in ("1", "true", "yes")

_JWKS_URL = f"{SUPABASE_URL}/auth/v1/.well-known/jwks.json" if SUPABASE_URL else None
_jwk_client: Optional["jwt.PyJWKClient"] = None


def _get_jwk_client() -> "jwt.PyJWKClient":
    global _jwk_client
    if _jwk_client is None:
        _jwk_client = jwt.PyJWKClient(_JWKS_URL, cache_keys=True)
    return _jwk_client


@dataclass
class AuthUser:
    id: str
    email: Optional[str]
    full_name: Optional[str] = None
    company_name: Optional[str] = None


def _fail(generic_msg: str, technical_reason: str, status_code: int = 401):
    """
    Log TOUJOURS la vraie cause côté serveur (terminal uvicorn), et ne
    l'expose au client que si AUTH_DEBUG est activé.
    """
    print(f"[auth] Echec d'authentification : {technical_reason}")
    detail = f"{generic_msg} (debug: {technical_reason})" if AUTH_DEBUG else generic_msg
    raise HTTPException(status_code=status_code, detail=detail)


def get_current_user(authorization: Optional[str] = Header(None)) -> AuthUser:
    """
    Dependency FastAPI à brancher sur les routes protégées.
    Attend un header `Authorization: Bearer <access_token_supabase>`.
    Lève une HTTPException 401 si le token est absent, invalide ou expiré.
    """
    if not SUPABASE_URL:
        _fail(
            "Authentification non configurée côté serveur.",
            "variable d'environnement SUPABASE_URL manquante",
            status_code=500,
        )

    if not authorization or not authorization.startswith("Bearer "):
        _fail("Connecte-toi pour lancer un scan.", "header Authorization absent ou mal formé")

    token = authorization[len("Bearer "):].strip()

    payload = None
    jwks_reason = None
    try:
        signing_key = _get_jwk_client().get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=["ES256", "RS256"],
            audience="authenticated",
        )
    except jwt.ExpiredSignatureError:
        _fail("Ta session a expiré, reconnecte-toi.", "token ES256/RS256 expiré (exp dépassé)")
    except jwt.exceptions.PyJWKClientConnectionError as e:
        jwks_reason = f"impossible de contacter l'endpoint JWKS Supabase ({_JWKS_URL}) : {e}"
    except jwt.exceptions.PyJWKClientError as e:
        jwks_reason = f"clé introuvable dans le JWKS (kid absent/inconnu) : {e}"
    except jwt.InvalidAudienceError:
        jwks_reason = "audience du token != 'authenticated'"
    except jwt.InvalidSignatureError:
        jwks_reason = "signature ES256/RS256 invalide (clé publique ne correspond pas)"
    except jwt.InvalidTokenError as e:
        jwks_reason = f"token invalide (JWKS) : {e}"

    # Fallback HS256 (secret partagé legacy) pour les tokens émis avant une
    # rotation de clé, tant que SUPABASE_JWT_SECRET est encore renseigné.
    hs256_reason = None
    if payload is None and SUPABASE_JWT_SECRET:
        try:
            payload = jwt.decode(
                token,
                SUPABASE_JWT_SECRET,
                algorithms=["HS256"],
                audience="authenticated",
            )
        except jwt.ExpiredSignatureError:
            _fail("Ta session a expiré, reconnecte-toi.", "token HS256 (legacy) expiré")
        except jwt.InvalidSignatureError:
            hs256_reason = "signature HS256 invalide (SUPABASE_JWT_SECRET ne correspond pas au projet)"
        except jwt.InvalidTokenError as e:
            hs256_reason = f"token invalide (HS256 legacy) : {e}"

    if payload is None:
        reason = jwks_reason or "cause inconnue"
        if SUPABASE_JWT_SECRET and hs256_reason:
            reason += f" | fallback HS256 a aussi échoué : {hs256_reason}"
        _fail("Session invalide, reconnecte-toi.", reason)

    user_id = payload.get("sub")
    if not user_id:
        _fail("Session invalide, reconnecte-toi.", "champ 'sub' absent du payload décodé")

    user_metadata = payload.get("user_metadata", {}) or {}
    return AuthUser(
        id=user_id,
        email=payload.get("email"),
        full_name=user_metadata.get("full_name"),
        company_name=user_metadata.get("company_name"),
    )