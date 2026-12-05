import math
import re

SECRET_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9_]{36}",
    "Stripe Live Key": r"sk_live_[0-9a-zA-Z]{24}",
    "Generic API / Secret Assignment": r"(?i)(api_key|secret|token|password|passwd|pwd|auth|private_key)\s*[:=]\s*['\"]([A-Za-z0-9_\-\/+=]{12,})['\"]",
    "Database Connection URI": r"(postgres|mysql|mongodb(\+srv)?):\/\/[^:\s]+:[^@\s]+@[^\s'\"]+"
}

def calculate_shannon_entropy(data: str) -> float:
    """Calculates Shannon entropy of a string to measure randomness."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        p_x = data.count(char) / length
        entropy -= p_x * math.log2(p_x)
    return round(entropy, 3)

def extract_candidates(code_text: str, file_path: str = "snippet.py", entropy_threshold: float = 3.5) -> list[dict]:
    """Scans code line-by-line, extracts suspicious strings, and captures surrounding context."""
    lines = code_text.splitlines()
    candidates = []

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "/*")) and "://" not in stripped:
            continue

        matched_type = None
        secret_value = None

        for label, pattern in SECRET_PATTERNS.items():
            match = re.search(pattern, line)
            if match:
                matched_type = label
                secret_value = match.group(match.lastindex) if match.lastindex else match.group(0)
                break

        if not secret_value:
            quoted_strings = re.findall(r"['\"]([A-Za-z0-9_\-\/+=]{16,})['\"]", line)
            for q_str in quoted_strings:
                if calculate_shannon_entropy(q_str) >= entropy_threshold:
                    matched_type = "High Entropy String"
                    secret_value = q_str
                    break

        if secret_value:
            entropy = calculate_shannon_entropy(secret_value)
            start_line = max(0, idx - 2)
            end_line = min(len(lines), idx + 3)
            context_snippet = "\n".join(lines[start_line:end_line])

            candidates.append({
                "file": file_path,
                "line_number": idx + 1,
                "type": matched_type,
                "candidate": secret_value,
                "entropy": entropy,
                "context": f"File: {file_path}\n{context_snippet}"
            })

    return candidates