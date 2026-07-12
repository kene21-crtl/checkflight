"""
Vérifications sur Info.plist : ce sont des règles connues et documentées des
App Store Review Guidelines qu'on peut vérifier de façon déterministe.
Les correctifs varient selon le framework (stack) : voir stack_guides.py.
"""
import plistlib
from typing import Any, Dict, List
from .report import Finding, Severity
from . import stack_guides

# Mapping symbole d'API (trouvé par le scan binaire) -> clé Info.plist requise.
# C'est la base de la corrélation "tu utilises cette permission mais tu n'as pas
# la description utilisateur associée" -> rejet quasi garanti (guideline 5.1.1).
API_TO_USAGE_KEY = {
    "AVCaptureDevice": "NSCameraUsageDescription",
    "AVAudioSession": "NSMicrophoneUsageDescription",
    "CLLocationManager": "NSLocationWhenInUseUsageDescription",
    "CNContactStore": "NSContactsUsageDescription",
    "EKEventStore": "NSCalendarsUsageDescription",
    "PHPhotoLibrary": "NSPhotoLibraryUsageDescription",
    "CBCentralManager": "NSBluetoothAlwaysUsageDescription",
    "HKHealthStore": "NSHealthShareUsageDescription",
    "CMMotionManager": "NSMotionUsageDescription",
    "SFSpeechRecognizer": "NSSpeechRecognitionUsageDescription",
    "NFCNDEFReaderSession": "NFCReaderUsageDescription",
    "INPreferences": "NSSiriUsageDescription",
    "LAContext": "NSFaceIDUsageDescription",
}

# Un exemple de phrase-type par clé, pour que le correctif proposé soit copiable
# directement plutôt qu'un "à toi de rédiger quelque chose".
USAGE_KEY_EXAMPLE_TEXT = {
    "NSCameraUsageDescription": "Cette app utilise la caméra pour [action précise, ex: scanner un document].",
    "NSMicrophoneUsageDescription": "Cette app utilise le micro pour [action précise, ex: enregistrer un mémo vocal].",
    "NSLocationWhenInUseUsageDescription": "Cette app utilise votre position pour [action précise, ex: afficher les lieux à proximité].",
    "NSContactsUsageDescription": "Cette app accède à vos contacts pour [action précise, ex: retrouver vos amis déjà inscrits].",
    "NSCalendarsUsageDescription": "Cette app accède à votre calendrier pour [action précise, ex: ajouter vos rendez-vous].",
    "NSPhotoLibraryUsageDescription": "Cette app accède à vos photos pour [action précise, ex: importer une image de profil].",
    "NSBluetoothAlwaysUsageDescription": "Cette app utilise le Bluetooth pour [action précise, ex: se connecter à un capteur].",
    "NSHealthShareUsageDescription": "Cette app lit vos données de santé pour [action précise, ex: afficher votre activité].",
    "NSMotionUsageDescription": "Cette app utilise les capteurs de mouvement pour [action précise, ex: détecter l'orientation].",
    "NSSpeechRecognitionUsageDescription": "Cette app utilise la reconnaissance vocale pour [action précise, ex: dicter du texte].",
    "NFCReaderUsageDescription": "Cette app utilise le NFC pour [action précise, ex: lire un tag].",
    "NSSiriUsageDescription": "Cette app utilise Siri pour [action précise, ex: lancer une commande vocale].",
    "NSFaceIDUsageDescription": "Cette app utilise Face ID pour [action précise, ex: sécuriser la connexion].",
}


def usage_key_fix_snippet(key: str, stack: str = "unknown") -> str:
    example = USAGE_KEY_EXAMPLE_TEXT.get(key, "Décris ici pourquoi l'app a besoin de cette permission.")
    return stack_guides.usage_key_fix(key, example, stack)


def load_plist(path: str) -> Dict[str, Any]:
    with open(path, "rb") as f:
        return plistlib.load(f)


def check_plist(plist: Dict[str, Any], stack: str = "unknown") -> List[Finding]:
    findings: List[Finding] = []
    is_expo = stack == "expo"

    # --- Métadonnées de base ---
    if not plist.get("CFBundleShortVersionString"):
        findings.append(Finding(
            "CFBundleShortVersionString manquant",
            "La version affichée aux utilisateurs (marketing version) n'est pas définie.",
            Severity.BLOCKER, "Métadonnées",
            fix=("Dans app.json/app.config.js, vérifie la clé \"version\" (ex: \"1.0.1\") "
                 "à la racine de la config expo. EAS Build l'utilise pour renseigner "
                 "CFBundleShortVersionString automatiquement."
                 if is_expo else
                 "Dans Xcode : sélectionne la target > onglet 'General' > champ 'Version'. "
                 "Renseigne un numéro type '1.0'.")
        ))
    if not plist.get("CFBundleVersion"):
        findings.append(Finding(
            "CFBundleVersion manquant",
            "Le numéro de build n'est pas défini.",
            Severity.BLOCKER, "Métadonnées",
            fix=("Dans app.json/app.config.js, vérifie expo.ios.buildNumber (string, ex: \"1\"). "
                 "Avec `\"ios\": {\"autoIncrement\": true}` dans eas.json (submit section) ou en "
                 "gérant `expo.ios.buildNumber` manuellement, incrémente-le à chaque nouvel upload."
                 if is_expo else
                 "Dans Xcode : sélectionne la target > onglet 'General' > champ 'Build'. "
                 "Renseigne un entier type '1', et incrémente-le à chaque nouvel upload.")
        ))
    if not plist.get("CFBundleIdentifier"):
        findings.append(Finding(
            "CFBundleIdentifier manquant",
            "L'identifiant du bundle est requis pour la soumission.",
            Severity.BLOCKER, "Métadonnées",
            fix=("Dans app.json/app.config.js, vérifie expo.ios.bundleIdentifier "
                 "(ex: \"com.tonstudio.globe\"), doit correspondre exactement à l'App ID "
                 "créé sur App Store Connect."
                 if is_expo else
                 "Dans Xcode : target > 'General' > 'Bundle Identifier', doit correspondre "
                 "exactement à l'App ID créé sur App Store Connect.")
        ))

    # --- Export compliance (obligatoire à chaque soumission) ---
    if "ITSAppUsesNonExemptEncryption" not in plist:
        findings.append(Finding(
            "Export compliance non déclarée",
            "La clé ITSAppUsesNonExemptEncryption est absente. App Store Connect "
            "posera la question à la soumission ; autant la pré-renseigner dans le plist "
            "pour éviter un blocage manuel à chaque build.",
            Severity.WARNING, "Conformité légale",
            fix=('Dans app.json/app.config.js, ajoute sous expo.ios.infoPlist :\n'
                 '"ITSAppUsesNonExemptEncryption": false\n'
                 "si ton app n'utilise QUE le chiffrement standard HTTPS/TLS (cas le plus "
                 "fréquent). Reconstruis avec `eas build`."
                 if is_expo else
                 "Ajoute dans Info.plist : <key>ITSAppUsesNonExemptEncryption</key><false/> "
                 "si ton app n'utilise QUE le chiffrement standard HTTPS/TLS fourni par iOS.")
        ))

    # --- App Transport Security ---
    ats = plist.get("NSAppTransportSecurity", {})
    if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads"):
        findings.append(Finding(
            "ATS désactivé globalement (NSAllowsArbitraryLoads)",
            "Autoriser tout le trafic non chiffré est un signal négatif fort en review. "
            "Apple demande une justification précise si ce n'est pas limité à des domaines ciblés.",
            Severity.WARNING, "Sécurité",
            fix=('Dans app.json/app.config.js, sous expo.ios.infoPlist, remplace '
                 '"NSAllowsArbitraryLoads": true par une exception ciblée via '
                 'NSExceptionDomains pour les seuls domaines qui en ont besoin, ou '
                 "retire NSAllowsArbitraryLoads si aucun domaine n'en a besoin."
                 if is_expo else
                 "Remplace NSAllowsArbitraryLoads=true par une exception ciblée sur les "
                 "domaines concernés via NSExceptionDomains, ou supprime-le si inutile.")
        ))

    # --- Politique de confidentialité / tracking ---
    if "NSUserTrackingUsageDescription" not in plist:
        findings.append(Finding(
            "Pas de NSUserTrackingUsageDescription",
            "Absent du plist. Ce n'est un problème QUE si l'app utilise l'IDFA/AdSupport "
            "(vérifié dans le scan binaire). Sinon, ignorer.",
            Severity.INFO, "Confidentialité",
            fix=("Si le rapport signale par ailleurs un usage d'IDFA/AdSupport : installe "
                 "`npx expo install expo-tracking-transparency`, ajoute "
                 "NSUserTrackingUsageDescription sous expo.ios.infoPlist dans app.json, et "
                 "appelle requestTrackingPermissionsAsync() avant toute lecture de l'IDFA. "
                 "Si l'app ne fait pas de tracking, ignore ce point."
                 if is_expo else
                 "Si le rapport signale un usage d'IDFA/AdSupport, ajoute "
                 "NSUserTrackingUsageDescription dans Info.plist et appelle "
                 "ATTrackingManager.requestTrackingAuthorization avant toute lecture de l'IDFA.")
        ))

    # --- UIRequiredDeviceCapabilities ---
    caps = plist.get("UIRequiredDeviceCapabilities", [])
    if isinstance(caps, list) and "arm64" not in caps and len(caps) > 0:
        findings.append(Finding(
            "UIRequiredDeviceCapabilities inhabituel",
            f"Valeurs déclarées : {caps}. Vérifier que ça ne restreint pas l'app à des "
            "appareils obsolètes ou n'exclut pas des devices actuels par erreur.",
            Severity.INFO, "Compatibilité",
            fix="Généralement généré automatiquement par le framework, à ne modifier "
                "manuellement que si tu sais pourquoi. Si présent, retire les entrées "
                "inutiles via expo.ios.infoPlist (Expo) ou directement dans Info.plist."
        ))

    # --- Partage de fichiers ---
    if plist.get("UIFileSharingEnabled") and plist.get("LSSupportsOpeningDocumentsInPlace"):
        findings.append(Finding(
            "Partage de fichiers activé",
            "UIFileSharingEnabled + LSSupportsOpeningDocumentsInPlace exposent le "
            "bac à sable de l'app dans Fichiers. Vérifier que c'est voulu et documenté.",
            Severity.INFO, "Confidentialité",
            fix="Si ce n'est pas volontaire, mets ces deux clés à false sous "
                "expo.ios.infoPlist (Expo) ou directement dans Info.plist. Si c'est voulu, "
                "mentionne cette fonctionnalité dans la description App Store."
        ))

    return findings


def declared_usage_keys(plist: Dict[str, Any]) -> Dict[str, str]:
    """Retourne les clés NS*UsageDescription présentes -> leur texte."""
    return {k: v for k, v in plist.items() if k.endswith("UsageDescription")}
