"""
Le profil de provisioning embarqué (embedded.mobileprovision) est un plist
signé au format PKCS#7/CMS. On le décode avec openssl (sans vérifier la
signature - on veut juste lire le contenu, pas valider la chaîne de confiance).
"""
import subprocess
import plistlib
from typing import List, Optional, Dict, Any
from .report import Finding, Severity
from . import stack_guides


def _decode_provisioning_profile(provision_path: str) -> Optional[Dict[str, Any]]:
    try:
        result = subprocess.run(
            ["openssl", "smime", "-inform", "der", "-verify", "-noverify",
             "-in", provision_path],
            capture_output=True, timeout=30
        )
        if result.returncode != 0 or not result.stdout:
            return None
        return plistlib.loads(result.stdout)
    except (FileNotFoundError, subprocess.TimeoutExpired, plistlib.InvalidFileException):
        return None


def check_entitlements(provision_path: Optional[str], stack: str = "unknown") -> List[Finding]:
    findings: List[Finding] = []

    if not provision_path:
        findings.append(Finding(
            "Aucun profil de provisioning trouvé",
            "embedded.mobileprovision est absent du bundle. Normal pour certains builds "
            "(TestFlight via Xcode Cloud, App Store Connect API) mais empêche de vérifier "
            "get-task-allow et les entitlements ici.",
            Severity.INFO, "Signature & entitlements",
            fix=stack_guides.no_provisioning_fix(stack)
        ))
        return findings

    profile = _decode_provisioning_profile(provision_path)
    if profile is None:
        findings.append(Finding(
            "Profil de provisioning illisible",
            "openssl n'a pas pu décoder embedded.mobileprovision (outil absent ou format inattendu). "
            "Vérification des entitlements sautée.",
            Severity.INFO, "Signature & entitlements",
            fix="Installe openssl sur la machine qui fait tourner le backend : déjà présent sur "
                "macOS/Linux la plupart du temps, sur Windows installe-le via Git for Windows "
                "ou `winget install ShiningLight.OpenSSL`, puis assure-toi qu'il est accessible "
                "dans le PATH. Relance ensuite le scan. Ceci concerne uniquement la machine où "
                "tourne CE scanner — ça n'a aucun rapport avec ton pipeline de build EAS/Xcode."
        ))
        return findings

    entitlements = profile.get("Entitlements", {})

    # --- get-task-allow=true signifie un build de dev/ad-hoc, PAS un build App Store ---
    if entitlements.get("get-task-allow") is True:
        findings.append(Finding(
            "Build de développement détecté (get-task-allow=true)",
            "Ce profil autorise le débogage (get-task-allow). Ce n'est PAS un build de "
            "distribution App Store — App Store Connect le rejettera à l'upload. "
            "Il faut archiver avec un profil 'App Store' / 'Distribution', pas 'Development'.",
            Severity.BLOCKER, "Signature & entitlements",
            fix=stack_guides.dev_build_fix(stack)
        ))
    else:
        findings.append(Finding(
            "Build de distribution confirmé",
            "get-task-allow est absent ou false : profil de distribution, cohérent avec un envoi App Store.",
            Severity.PASSED, "Signature & entitlements",
            fix="Rien à corriger."
        ))

    # --- Expiration du profil ---
    expiration = profile.get("ExpirationDate")
    if expiration:
        import datetime
        now = datetime.datetime.now(expiration.tzinfo) if expiration.tzinfo else datetime.datetime.utcnow()
        if expiration < now:
            findings.append(Finding(
                "Profil de provisioning expiré",
                f"Le profil a expiré le {expiration.isoformat()}. Il faut régénérer un profil valide "
                "avant de pouvoir soumettre.",
                Severity.BLOCKER, "Signature & entitlements",
                fix=stack_guides.provisioning_expired_fix(stack)
            ))

    # --- Push notifications : cohérence aps-environment ---
    aps_env = entitlements.get("aps-environment")
    if aps_env == "development":
        findings.append(Finding(
            "Entitlement Push en mode 'development'",
            "aps-environment=development dans un binaire destiné à l'App Store. "
            "Les notifications push ne fonctionneront pas en production tant que ce n'est "
            "pas 'production'.",
            Severity.WARNING, "Signature & entitlements",
            fix=stack_guides.aps_environment_fix(stack)
        ))

    return findings
