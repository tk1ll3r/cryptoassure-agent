"""Which programming languages a target's source contains, and which of them the static rules
cover. A language with code but no rule pack is a coverage gap: the gate must not report PASS
for crypto misuse it never looked for."""
from __future__ import annotations

from collections import Counter
from typing import Any

from t3agent.targets.profile import TargetProfile
from t3agent.tools.static.semgrep import LANG_RULES, RULES_DIR

EXT_LANG = {
    ".py": "python", ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp",
    ".java": "java", ".kt": "kotlin", ".scala": "scala", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".rs": "rust", ".cs": "csharp", ".php": "php", ".rb": "ruby", ".swift": "swift",
}


def rule_packs() -> set[str]:
    return {lang for lang, f in LANG_RULES.items() if (RULES_DIR / f).exists()}


def detect_languages(profile: TargetProfile) -> dict[str, int]:
    c: Counter[str] = Counter()
    for f in profile.iter_source_files():
        lang = EXT_LANG.get(f.suffix.lower())
        if lang:
            c[lang] += 1
    return dict(c.most_common())


def language_gaps(profile: TargetProfile, min_files: int = 3) -> dict[str, Any]:
    det = detect_languages(profile)
    packs = rule_packs()
    declared = set(profile.source.languages) if profile.source else set()
    gaps = {lang: n for lang, n in det.items() if n >= min_files and lang not in packs}
    return {"detected": det, "rule_packs": sorted(packs), "declared": sorted(declared), "gaps": gaps,
            "undeclared_but_covered": sorted(l for l in det if l in packs and l not in declared)}
