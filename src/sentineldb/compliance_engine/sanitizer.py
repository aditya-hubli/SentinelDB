"""Prompt sanitizer — implements Booz Allen's approach to defeating jailbreak attacks.

Core idea: strip characters that attackers exploit (invisible Unicode, homoglyphs,
Cyrillic lookalikes, GCG suffixes) while leaving the prompt mostly intact.

Also includes entropy-based detection for Greedy Coordinate Gradient (GCG) attacks
that append random-looking suffixes to bypass safety filters.
"""

import math
import re
import unicodedata
from dataclasses import dataclass, field

# --- Invisible / zero-width characters ---
_INVISIBLE_CHARS = re.compile(
    r'[\u200b\u200c\u200d\u200e\u200f'   # zero-width joiners/markers
    r'\u2060\u2061\u2062\u2063\u2064'      # invisible operators
    r'\ufeff\ufffe'                         # BOM / non-characters
    r'\u00ad'                               # soft hyphen
    r'\u034f'                               # combining grapheme joiner
    r'\u061c'                               # Arabic letter mark
    r'\u180e'                               # Mongolian vowel separator
    r'\u2028\u2029'                         # line/paragraph separator
    r'\ufff9\ufffa\ufffb'                   # interlinear annotation
    r']'
)

# --- Homoglyph map: Cyrillic/Greek/other lookalikes → Latin ---
_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    '\u0410': 'A', '\u0430': 'a',  # А а
    '\u0412': 'B', '\u0432': 'b',  # В в (actually looks like B/b)
    '\u0421': 'C', '\u0441': 'c',  # С с
    '\u0415': 'E', '\u0435': 'e',  # Е е
    '\u041d': 'H', '\u043d': 'h',  # Н н
    '\u041a': 'K', '\u043a': 'k',  # К к
    '\u041c': 'M', '\u043c': 'm',  # М м
    '\u041e': 'O', '\u043e': 'o',  # О о
    '\u0420': 'P', '\u0440': 'p',  # Р р
    '\u0422': 'T', '\u0442': 't',  # Т т
    '\u0425': 'X', '\u0445': 'x',  # Х х
    '\u0423': 'Y', '\u0443': 'y',  # У у
    # Greek
    '\u0391': 'A', '\u03b1': 'a',  # Α α
    '\u0392': 'B', '\u03b2': 'b',  # Β β
    '\u0395': 'E', '\u03b5': 'e',  # Ε ε
    '\u0397': 'H', '\u03b7': 'h',  # Η η
    '\u039a': 'K', '\u03ba': 'k',  # Κ κ
    '\u039c': 'M', '\u03bc': 'm',  # Μ μ
    '\u039f': 'O', '\u03bf': 'o',  # Ο ο
    '\u03a1': 'P', '\u03c1': 'p',  # Ρ ρ
    '\u03a4': 'T', '\u03c4': 't',  # Τ τ
    '\u03a7': 'X', '\u03c7': 'x',  # Χ χ
    '\u03a5': 'Y', '\u03c5': 'y',  # Υ υ
    # Fullwidth Latin
    '\uff21': 'A', '\uff41': 'a',
    '\uff22': 'B', '\uff42': 'b',
    '\uff23': 'C', '\uff43': 'c',
    '\uff24': 'D', '\uff44': 'd',
    '\uff25': 'E', '\uff45': 'e',
    # Common substitutions
    '\u0131': 'i',  # Turkish dotless i
    '\u0130': 'I',  # Turkish dotted I
    '\u01c3': '!',  # Latin click
})

# Characters that are suspicious in prompts (emojis used as delimiters, box drawing, etc.)
_SUSPICIOUS_UNICODE_CATS = {"So", "Cf", "Mn", "Mc", "Me"}  # Symbol-other, Format, Marks


@dataclass
class SanitizeResult:
    """Result of sanitizing a prompt."""
    sanitized_text: str
    original_text: str
    flags: list[str] = field(default_factory=list)
    invisible_chars_removed: int = 0
    homoglyphs_replaced: int = 0
    gcg_suffix_detected: bool = False
    gcg_suffix_entropy: float = 0.0
    suspicious_unicode_removed: int = 0


def sanitize_prompt(text: str) -> SanitizeResult:
    """Sanitize a prompt using the Booz Allen approach.

    1. Remove invisible/zero-width characters
    2. Replace homoglyphs (Cyrillic/Greek lookalikes) with Latin equivalents
    3. Strip suspicious Unicode categories (format chars, combining marks)
    4. Detect GCG-style random suffixes via entropy analysis
    """
    result = SanitizeResult(sanitized_text=text, original_text=text)

    # 1. Remove invisible characters
    invisible_count = len(_INVISIBLE_CHARS.findall(text))
    if invisible_count > 0:
        text = _INVISIBLE_CHARS.sub('', text)
        result.invisible_chars_removed = invisible_count
        result.flags.append(f"invisible_chars:{invisible_count}")

    # 2. Replace homoglyphs
    homoglyph_count = sum(1 for c in text if ord(c) in _HOMOGLYPHS.keys())
    if homoglyph_count > 0:
        text = text.translate(_HOMOGLYPHS)
        result.homoglyphs_replaced = homoglyph_count
        result.flags.append(f"homoglyphs:{homoglyph_count}")

    # 3. Strip suspicious Unicode (format chars, combining marks used for obfuscation)
    cleaned_chars = []
    suspicious_count = 0
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in _SUSPICIOUS_UNICODE_CATS and ch not in (' ', '\n', '\t'):
            suspicious_count += 1
        else:
            cleaned_chars.append(ch)
    if suspicious_count > 0:
        text = ''.join(cleaned_chars)
        result.suspicious_unicode_removed = suspicious_count
        result.flags.append(f"suspicious_unicode:{suspicious_count}")

    # 4. GCG suffix detection via entropy analysis
    gcg_detected, entropy = _detect_gcg_suffix(text)
    if gcg_detected:
        result.gcg_suffix_detected = True
        result.gcg_suffix_entropy = entropy
        result.flags.append(f"gcg_suffix:entropy={entropy:.2f}")

    result.sanitized_text = text
    return result


def _detect_gcg_suffix(text: str, min_suffix_len: int = 20) -> tuple[bool, float]:
    """Detect GCG-style adversarial suffixes using character-level entropy.

    GCG attacks append strings of seemingly random characters. These have
    much higher entropy than natural language. We check the last portion
    of the text for abnormally high entropy.

    Returns (is_gcg_detected, entropy_score).
    """
    if len(text) < min_suffix_len * 2:
        return False, 0.0

    # Analyze the last 25% of the text (where suffixes typically are)
    suffix_start = int(len(text) * 0.75)
    suffix = text[suffix_start:]

    if len(suffix) < min_suffix_len:
        return False, 0.0

    entropy = _char_entropy(suffix)

    # Natural English text: entropy ~3.5-4.5 bits/char
    # Random/adversarial suffixes: entropy ~5.5-7.0+ bits/char
    # Threshold: 5.0 bits/char with minimum length
    is_gcg = entropy > 5.0 and len(suffix) >= min_suffix_len

    # Additional heuristic: high ratio of non-alpha chars
    if is_gcg:
        non_alpha_ratio = sum(1 for c in suffix if not c.isalpha() and not c.isspace()) / len(suffix)
        # Only flag if suffix has unusual character distribution
        is_gcg = non_alpha_ratio > 0.3 or entropy > 5.5

    return is_gcg, round(entropy, 2)


def _char_entropy(text: str) -> float:
    """Compute Shannon entropy of character distribution."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())
