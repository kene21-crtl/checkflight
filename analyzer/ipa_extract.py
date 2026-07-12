"""
Extraction d'un fichier .ipa (qui est un simple zip) vers un dossier temporaire,
et localisation des éléments utiles : le bundle .app, l'Info.plist,
le binaire exécutable principal, et le profil de provisioning embarqué.
"""
import os
import zipfile
import tempfile
import shutil
from dataclasses import dataclass
from typing import Optional


class InvalidIPAError(Exception):
    pass


@dataclass
class ExtractedApp:
    temp_dir: str          # dossier temporaire racine (à nettoyer après usage)
    app_path: str          # chemin vers le .app
    info_plist_path: str   # chemin vers Info.plist
    executable_path: str   # chemin vers le binaire principal
    provision_path: Optional[str]  # chemin vers embedded.mobileprovision (si présent)


def extract_ipa(ipa_bytes_path: str) -> ExtractedApp:
    """
    Dézippe l'IPA et retourne les chemins vers les fichiers utiles.
    Lève InvalidIPAError si la structure n'est pas celle attendue.
    """
    if not zipfile.is_zipfile(ipa_bytes_path):
        raise InvalidIPAError("Le fichier fourni n'est pas une archive .ipa valide (zip).")

    temp_dir = tempfile.mkdtemp(prefix="asc_scan_")

    try:
        with zipfile.ZipFile(ipa_bytes_path, "r") as z:
            # Sécurité anti zip-slip : on vérifie que chaque membre reste dans temp_dir
            for member in z.namelist():
                member_path = os.path.normpath(os.path.join(temp_dir, member))
                if not member_path.startswith(os.path.abspath(temp_dir)):
                    raise InvalidIPAError("Archive suspecte (chemin hors du dossier d'extraction).")
            z.extractall(temp_dir)
    except zipfile.BadZipFile as e:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise InvalidIPAError(f"Impossible de lire l'archive : {e}")

    payload_dir = os.path.join(temp_dir, "Payload")
    if not os.path.isdir(payload_dir):
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise InvalidIPAError("Structure invalide : dossier 'Payload' introuvable dans l'IPA.")

    app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
    if not app_dirs:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise InvalidIPAError("Aucun bundle .app trouvé dans Payload/.")

    app_path = os.path.join(payload_dir, app_dirs[0])
    info_plist_path = os.path.join(app_path, "Info.plist")

    if not os.path.isfile(info_plist_path):
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise InvalidIPAError("Info.plist introuvable dans le bundle .app.")

    # Le nom du binaire exécutable est déclaré dans Info.plist (CFBundleExecutable),
    # mais on lit ça plus tard avec plistlib. Ici on fait une résolution simple :
    # on cherchera le vrai nom dans plist_checks, on donne un fallback par défaut.
    executable_path = _guess_executable(app_path, app_dirs[0])

    provision_path = os.path.join(app_path, "embedded.mobileprovision")
    if not os.path.isfile(provision_path):
        provision_path = None

    return ExtractedApp(
        temp_dir=temp_dir,
        app_path=app_path,
        info_plist_path=info_plist_path,
        executable_path=executable_path,
        provision_path=provision_path,
    )


def _guess_executable(app_path: str, app_dir_name: str) -> str:
    """Fallback : devine le binaire principal si jamais CFBundleExecutable est absent."""
    app_name = app_dir_name.replace(".app", "")
    candidate = os.path.join(app_path, app_name)
    if os.path.isfile(candidate):
        return candidate
    # sinon on prend le plus gros fichier exécutable du dossier (heuristique)
    best, best_size = None, -1
    for entry in os.listdir(app_path):
        full = os.path.join(app_path, entry)
        if os.path.isfile(full) and os.access(full, os.X_OK):
            size = os.path.getsize(full)
            if size > best_size:
                best, best_size = full, size
    return best or candidate


def cleanup(extracted: ExtractedApp) -> None:
    shutil.rmtree(extracted.temp_dir, ignore_errors=True)
