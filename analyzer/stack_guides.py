"""
Les correctifs concrets dépendent fortement du framework utilisé : un développeur
Expo sans Mac ne passe jamais par Xcode, alors qu'un projet React Native bare ou
Flutter génère un vrai projet Xcode qui doit être compilé/signé quelque part.
Ce module centralise ces différences pour que chaque Finding produise un
correctif qui parle au bon workflow plutôt qu'un conseil générique "ouvre Xcode".
"""
from typing import Optional

VALID_STACKS = ["expo", "react_native_bare", "flutter", "capacitor", "native", "unknown"]

# Où se trouve/se configure Info.plist selon le framework.
INFOPLIST_LOCATION = {
    "expo": "app.json (ou app.config.js) à la racine du projet, sous la clé expo.ios.infoPlist",
    "react_native_bare": "ios/<NomDuProjet>/Info.plist (fichier XML natif du projet)",
    "flutter": "ios/Runner/Info.plist",
    "capacitor": "ios/App/App/Info.plist",
    "native": "Info.plist du projet Xcode (onglet 'Info' des réglages de la target)",
    "unknown": "Info.plist de ton projet iOS — son emplacement dépend du framework : "
               "app.json pour Expo, ios/Runner/Info.plist pour Flutter, "
               "ios/<Projet>/Info.plist pour React Native bare ou Capacitor",
}

# Rappel sur le besoin (ou non) d'un Mac pour compiler/signer, qui est une
# contrainte Apple et pas quelque chose que ce scanner peut contourner.
BUILD_MAC_NOTE = {
    "expo": "Avec Expo/EAS Build, aucun Mac n'est nécessaire : la compilation et la "
            "signature se font dans le cloud d'Expo. Après modification, relance "
            "`eas build --platform ios --profile production`.",
    "react_native_bare": "React Native bare génère un vrai projet Xcode : il faut un Mac "
            "(le tien) ou un service de build cloud (Codemagic, GitHub Actions runner "
            "macOS, Bitrise) pour compiler/signer après cette modification.",
    "flutter": "Flutter nécessite Xcode pour l'étape finale de build iOS : un Mac, ou un "
            "service cloud compatible Flutter comme Codemagic.",
    "capacitor": "Capacitor génère un projet Xcode natif : il faut un Mac ou un service "
            "cloud (Codemagic, Bitrise, GitHub Actions macOS) pour compiler/signer.",
    "native": "Nécessite Xcode sur un Mac (ou un Mac loué/cloud type MacStadium) pour "
            "compiler et signer l'archive.",
    "unknown": "La compilation/signature finale d'une app iOS nécessite Xcode, donc un "
            "Mac d'une manière ou d'une autre — sauf si ton framework a un service de "
            "build cloud dédié (ex: EAS Build pour Expo).",
}


def usage_key_fix(key: str, example: str, stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    location = INFOPLIST_LOCATION[stack]
    mac_note = BUILD_MAC_NOTE[stack]

    if stack == "expo":
        json_snippet = (
            '{\n'
            '  "expo": {\n'
            '    "ios": {\n'
            '      "infoPlist": {\n'
            f'        "{key}": "{example}"\n'
            '      }\n'
            '    }\n'
            '  }\n'
            '}'
        )
        return (
            f"Ouvre {location} et ajoute (fusionne avec ce qui existe déjà) :\n{json_snippet}\n"
            f"Remplace le texte par ce que fait VRAIMENT ton app — Apple rejette les "
            f"descriptions génériques. {mac_note}"
        )

    xml_snippet = f"<key>{key}</key>\n<string>{example}</string>"
    return (
        f"Ouvre {location} (un simple fichier XML, éditable avec n'importe quel éditeur "
        f"de texte — pas besoin de Mac pour cette étape-là) et ajoute dans le dict racine :\n"
        f"{xml_snippet}\n"
        f"Remplace le texte par ce que fait VRAIMENT ton app — Apple rejette les descriptions "
        f"génériques. {mac_note}"
    )


def uiwebview_fix(stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    if stack == "expo":
        return (
            "Ce n'est presque jamais TON code en Expo managé — c'est généralement une "
            "dépendance obsolète (ancienne version de react-native-webview, un SDK "
            "publicitaire, ou un plugin tiers). Vérifie ton package.json et mets à jour "
            "avec `npx expo install react-native-webview` pour avoir la version compatible "
            "avec ton SDK Expo. Si un SDK tiers (pub, analytics) l'embarque encore, "
            "cherche s'il a une version plus récente, ou envisage de le remplacer."
        )
    return (
        "Remplace toute utilisation de UIWebView par WKWebView (import WebKit). "
        "Si c'est une dépendance tierce qui l'utilise en interne, mets-la à jour vers "
        "sa dernière version. Cherche 'UIWebView' dans tout le projet, y compris dans "
        "les dépendances (Pods / node_modules), avec `grep -r UIWebView .` en terminal."
    )


def sign_in_with_apple_fix(stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    if stack == "expo":
        return (
            "Installe `npx expo install expo-apple-authentication`, puis implémente le "
            "bouton avec AppleAuthentication.signInAsync (voir la doc Expo "
            "'expo-apple-authentication'). Active ensuite la capacité 'Sign In with Apple' "
            "sur ton App ID via developer.apple.com (ça se fait entièrement dans le "
            "navigateur, pas besoin de Mac), puis relance "
            "`eas build --platform ios --profile production` — EAS régénère les "
            "credentials automatiquement."
        )
    return (
        "Ajoute le bouton Sign in with Apple : import AuthenticationServices, utilise "
        "ASAuthorizationAppleIDButton et implémente ASAuthorizationController. "
        "Place-le au même niveau visuel que les autres boutons de connexion."
    )


def dev_build_fix(stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    if stack == "expo":
        return (
            "Ce build a été fait avec un profil de développement/preview dans eas.json. "
            "Ouvre eas.json et vérifie que ton profil de production ressemble à :\n"
            '{\n  "build": {\n    "production": {\n      "distribution": "store"\n    }\n  }\n}\n'
            "Puis lance `eas build --platform ios --profile production` (pas "
            "--profile development ni preview) pour générer un vrai build de distribution "
            "App Store. Aucun Mac requis, tout se passe côté serveur EAS."
        )
    return (
        "Dans Xcode : Product > Archive (pas 'Run'), puis dans l'Organizer choisis "
        "'Distribute App' > 'App Store Connect'. Vérifie que le profil de signature "
        "est de type 'App Store', pas 'Development' ni 'Ad Hoc'."
    )


def provisioning_expired_fix(stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    if stack == "expo":
        return (
            "EAS gère normalement le renouvellement automatiquement. Lance "
            "`eas credentials` dans ton terminal (aucun Mac requis), choisis iOS, puis "
            "'Remove' sur le profil de provisioning expiré et relance un build — EAS en "
            "régénère un nouveau automatiquement via ton compte Apple Developer."
        )
    return (
        "Sur developer.apple.com > Certificates, Identifiers & Profiles > Profiles, "
        "régénère le profil de distribution pour cet App ID, puis ré-archive dans Xcode."
    )


def aps_environment_fix(stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    if stack == "expo":
        return (
            "Ce détail est déterminé par le profil de build EAS (voir le correctif "
            "'build de développement' ci-dessus si présent) : un build avec "
            "`\"distribution\": \"store\"` dans eas.json force automatiquement "
            "aps-environment à 'production'. Reconstruis avec le bon profil."
        )
    return (
        "Vérifie dans Signing & Capabilities que le build de distribution utilise bien "
        "un profil de provisioning de type App Store, qui force aps-environment à "
        "'production'. Réarchive après correction."
    )


def no_provisioning_fix(stack: str) -> str:
    stack = stack if stack in VALID_STACKS else "unknown"
    if stack == "expo":
        return (
            "Normal avec EAS Build : le profil de provisioning est géré côté serveur "
            "et n'est pas forcément visible dans l'IPA téléchargé de la même façon. "
            "Rien à faire de particulier ici tant que `eas build` se termine sans erreur "
            "de credentials."
        )
    return (
        "Vérifie dans Xcode que 'Automatically manage signing' est activé et qu'un "
        "profil de distribution valide est bien sélectionné avant l'archive."
    )
