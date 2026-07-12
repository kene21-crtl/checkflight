"""
Scan heuristique du binaire principal via `strings`. On ne désassemble pas le
binaire (pas d'analyse de flot de contrôle) : on cherche des chaînes de
caractères qui trahissent des patterns connus pour causer des rejets.
C'est un scanner heuristique, pas un linter exhaustif : des faux positifs/négatifs
sont possibles, d'où le disclaimer dans le rapport final.
"""
import re
import subprocess
from typing import List, Set
from .report import Finding, Severity
from .plist_checks import API_TO_USAGE_KEY, usage_key_fix_snippet
from . import stack_guides

SECRET_PATTERNS = [
    (re.compile(r"sk_live_[0-9a-zA-Z]{10,}"), "Clé Stripe live en dur dans le binaire"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "Clé d'accès AWS en dur dans le binaire"),
    (re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "Clé API Google en dur dans le binaire"),
    (re.compile(r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"), "Clé privée embarquée dans le binaire"),
]

THIRD_PARTY_LOGIN_SDKS = ["FBSDKLoginKit", "GoogleSignIn", "com.google.GIDSignIn", "GTMAppAuth"]
APPLE_SIGNIN_MARKERS = ["ASAuthorizationAppleIDProvider", "AuthenticationServices"]

TRACKING_MARKERS = ["ASIdentifierManager", "AdSupport.framework"]

EXTERNAL_PAYMENT_SDKS = ["StripeTerminal", "com.stripe.checkout", "PayPalCheckout", "BraintreeDropIn"]


def run_strings(executable_path: str) -> str:
    """Exécute `strings` sur le binaire. Retourne une chaîne vide si l'outil échoue."""
    try:
        result = subprocess.run(
            ["strings", "-a", executable_path],
            capture_output=True, text=True, timeout=60
        )
        return result.stdout or ""
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def check_binary(executable_path: str, declared_usage_keys: Set[str], stack: str = "unknown") -> List[Finding]:
    findings: List[Finding] = []
    text = run_strings(executable_path)

    if not text:
        findings.append(Finding(
            "Scan binaire indisponible",
            "Impossible d'analyser le binaire (outil `strings` absent ou binaire illisible). "
            "Les vérifications de code (API privées, SDK tiers, secrets) ont été sautées.",
            Severity.INFO, "Scan technique",
            fix="Installe l'outil `strings` sur la machine qui fait tourner le backend : "
                "paquet `binutils` sur Linux (`apt install binutils`), déjà présent sur macOS, "
                "ou Sysinternals Strings sur Windows. Relance ensuite le scan."
        ))
        return findings

    # --- UIWebView (banni depuis avril 2020, Apple rejette systématiquement) ---
    if "UIWebView" in text:
        findings.append(Finding(
            "Usage de UIWebView détecté",
            "UIWebView est déprécié et interdit depuis 2020 (guideline 2.5.6). "
            "Apple rejette automatiquement les binaires qui le référencent. Migrer vers WKWebView.",
            Severity.BLOCKER, "API dépréciée",
            fix=stack_guides.uiwebview_fix(stack)
        ))

    # --- Secrets en dur ---
    for pattern, label in SECRET_PATTERNS:
        if pattern.search(text):
            findings.append(Finding(
                label,
                "Un secret semble codé en dur dans le binaire. Risque de sécurité "
                "et parfois motif de rejet si détecté par le reviewer ou un scan tiers.",
                Severity.WARNING, "Sécurité",
                fix="Retire ce secret du code source et charge-le à l'exécution depuis un "
                    "backend sécurisé (jamais depuis le bundle app). Si c'est une clé publique "
                    "légitime (ex: clé publishable Stripe pk_live_, différente de sk_live_), "
                    "vérifie que ce n'est pas la clé secrète par erreur. Révoque et régénère "
                    "immédiatement la clé si c'est bien un secret exposé."
            ))

    # --- Login tiers sans Sign in with Apple (guideline 4.8) ---
    has_third_party_login = any(sdk in text for sdk in THIRD_PARTY_LOGIN_SDKS)
    has_apple_signin = any(marker in text for marker in APPLE_SIGNIN_MARKERS)
    if has_third_party_login and not has_apple_signin:
        findings.append(Finding(
            "SDK de login tiers sans Sign in with Apple",
            "Un SDK de connexion tiers (Facebook/Google) a été détecté sans marqueur "
            "d'AuthenticationServices. Guideline 4.8 : si votre app propose un login social "
            "tiers, Sign in with Apple doit généralement être proposé en équivalent.",
            Severity.BLOCKER, "Authentification",
            fix=stack_guides.sign_in_with_apple_fix(stack)
        ))
    elif has_third_party_login and has_apple_signin:
        findings.append(Finding(
            "Login tiers + Sign in with Apple détectés",
            "Les deux sont présents, ce qui est généralement conforme à la guideline 4.8. "
            "Vérifier manuellement que Sign in with Apple est bien mis en avant, pas caché.",
            Severity.PASSED, "Authentification",
            fix="Rien à corriger côté scan automatique. Vérifie juste manuellement à l'écran "
                "que Sign in with Apple apparaît au même niveau (taille, position) que les "
                "autres options de connexion."
        ))

    # --- Tracking / IDFA sans permission déclarée ---
    uses_tracking = any(marker in text for marker in TRACKING_MARKERS)
    if uses_tracking and "NSUserTrackingUsageDescription" not in declared_usage_keys:
        findings.append(Finding(
            "IDFA utilisé sans NSUserTrackingUsageDescription",
            "Le binaire référence AdSupport/ASIdentifierManager (IDFA) mais le plist "
            "ne déclare pas NSUserTrackingUsageDescription. Rejet quasi certain (App Tracking Transparency).",
            Severity.BLOCKER, "Confidentialité",
            fix=usage_key_fix_snippet("NSUserTrackingUsageDescription", stack) +
                " Et dans le code, appelle la permission de tracking AVANT toute lecture de l'IDFA, "
                "sinon la valeur retournée sera nulle même avec la permission déclarée."
        ))
    elif uses_tracking:
        findings.append(Finding(
            "IDFA utilisé, permission déclarée",
            "AdSupport est utilisé et NSUserTrackingUsageDescription est bien présent.",
            Severity.PASSED, "Confidentialité",
            fix="Rien à corriger."
        ))

    # --- Paiement externe pour du contenu numérique (guideline 3.1.1) ---
    for sdk in EXTERNAL_PAYMENT_SDKS:
        if sdk in text:
            findings.append(Finding(
                f"SDK de paiement externe détecté ({sdk})",
                "Si ce SDK sert à vendre du contenu/fonctionnalités consommés dans l'app "
                "(pas des biens/services physiques), Apple exige StoreKit (In-App Purchase). "
                "Guideline 3.1.1. À vérifier manuellement selon l'usage réel.",
                Severity.WARNING, "Paiement",
                fix="Si le paiement concerne du contenu digital consommé DANS l'app (abonnement, "
                    "crédits, déblocage de fonctionnalité) : migre vers StoreKit / In-App Purchase "
                    "(framework StoreKit, SKProduct/StoreKit 2). Si c'est un bien physique, un "
                    "service consommé hors app, ou un don, le paiement externe reste autorisé — "
                    "dans ce cas, aucune action requise, ce warning peut être ignoré."
            ))

    # --- Corrélation API sensible <-> description d'usage dans le plist ---
    for api_symbol, required_key in API_TO_USAGE_KEY.items():
        if api_symbol in text:
            if required_key in declared_usage_keys:
                findings.append(Finding(
                    f"{api_symbol} utilisé, permission déclarée",
                    f"{required_key} est bien présent dans Info.plist.",
                    Severity.PASSED, "Permissions",
                    fix="Rien à corriger."
                ))
            else:
                findings.append(Finding(
                    f"{api_symbol} utilisé sans {required_key}",
                    f"Le binaire référence {api_symbol} mais Info.plist ne contient pas "
                    f"{required_key}. Crash quasi garanti à l'exécution + rejet en review "
                    "(guideline 5.1.1 - permissions).",
                    Severity.BLOCKER, "Permissions",
                    fix=usage_key_fix_snippet(required_key, stack) +
                        f" Si ton app n'utilise pas vraiment {api_symbol} directement, vérifie "
                        "si une dépendance/librairie l'embarque sans que tu l'utilises réellement "
                        "— dans ce cas la clé reste quand même obligatoire tant que le symbole "
                        "est présent dans le binaire."
                ))

    return findings
