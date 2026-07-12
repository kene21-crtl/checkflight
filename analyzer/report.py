"""
Modèle du rapport final : chaque vérification produit un Finding (constat),
classé par sévérité. Le rapport agrège tout et calcule un score indicatif.
"""
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import List, Dict, Any
import datetime


class Severity(str, Enum):
    BLOCKER = "blocker"   # rejet quasi certain si non corrigé
    WARNING = "warning"   # risque réel, dépend du contexte / de l'app
    INFO = "info"         # à vérifier manuellement, pas un signal fort seul
    PASSED = "passed"     # vérification effectuée, rien à signaler


@dataclass
class Finding:
    title: str
    detail: str
    severity: Severity
    category: str
    fix: str = ""  # correctif concret et actionnable ("quoi faire, où, comment")


@dataclass
class ScanReport:
    app_name: str = "Unknown"
    bundle_id: str = "unknown"
    version: str = "?"
    build: str = "?"
    findings: List[Finding] = field(default_factory=list)
    scanned_at: str = field(default_factory=lambda: datetime.datetime.utcnow().isoformat() + "Z")
    errors: List[str] = field(default_factory=list)  # erreurs techniques du scan lui-même

    def add(self, findings: List[Finding]):
        self.findings.extend(findings)

    def to_dict(self) -> Dict[str, Any]:
        blockers = [f for f in self.findings if f.severity == Severity.BLOCKER]
        warnings = [f for f in self.findings if f.severity == Severity.WARNING]
        infos = [f for f in self.findings if f.severity == Severity.INFO]
        passed = [f for f in self.findings if f.severity == Severity.PASSED]

        total_checked = len(blockers) + len(warnings) + len(passed)
        # Score indicatif : un blocker pèse plus qu'un warning. Purement informatif,
        # ce n'est PAS une prédiction de décision d'Apple.
        penalty = len(blockers) * 2 + len(warnings) * 1
        max_penalty = max(total_checked * 2, 1)
        score_pct = max(0, round(100 * (1 - penalty / max_penalty)))

        ready = len(blockers) == 0

        return {
            "app_name": self.app_name,
            "bundle_id": self.bundle_id,
            "version": self.version,
            "build": self.build,
            "scanned_at": self.scanned_at,
            "score_pct": score_pct,
            "ready_for_submission": ready,
            "summary": {
                "blockers": len(blockers),
                "warnings": len(warnings),
                "info": len(infos),
                "passed": len(passed),
            },
            "blockers": [asdict(f) for f in blockers],
            "warnings": [asdict(f) for f in warnings],
            "info": [asdict(f) for f in infos],
            "passed": [asdict(f) for f in passed],
            "scan_errors": self.errors,
            "disclaimer": (
                "Ce rapport détecte les causes de rejet connues et automatisables "
                "(métadonnées, permissions, entitlements, API dépréciées/privées). "
                "La review humaine d'Apple couvre aussi des critères subjectifs "
                "(qualité de design, contenu, comportement réel de l'app) qu'aucun "
                "outil automatique ne peut garantir à 100%."
            ),
        }
