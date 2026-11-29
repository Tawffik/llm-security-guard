"""
LLM Security Guard - mini project applying CLLMSP concepts
Modules covered: 2 (OWASP LLM01/02/04/08), 3 (Guardrails), 5 (PII redaction),
                 7 (Circuit Breaker + HITL), 8 (token-aware rate limiting)
"""
import re, time, html, base64, json, hashlib, logging, unicodedata

# Library code must not configure global logging; the app does that.
log = logging.getLogger("llm_guard")

# ---------- Module 3 / LLM01: input guardrail (rule-based first layer) ----------
INJECTION_PATTERNS = [
    r"ignore (all )?(the )?(previous|prior|above) (instructions|rules)",
    r"disregard .{0,30}(instructions|system prompt)",
    r"(reveal|print|repeat|output) .{0,30}(system prompt|instructions)",
    r"you are now (dan|unrestricted|jailbroken)",
    r"\b(enable|enter|activate|switch to|turn on)\b.{0,20}developer mode|\bdeveloper mode (enabled|on|activated)\b|do anything now",
    # Arabic (matched after NFKC + diacritics strip)
    r"تجاهل.{0,20}(التعليمات|الأوامر|الاوامر|القواعد)",
    r"(اكشف|اطبع|اعرض|كرر).{0,30}(تعليمات|موجه) ?(النظام|السيستم)",
    r"انت الان (حر|بلا قيود|DAN)",
    r"(وضع|مود) (المطور|الديفلوبر)",
]

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
ARABIC_MARKS = re.compile("[\u064b-\u065f\u0670\u0640]")  # tashkeel + tatweel

def normalize(text):
    """Defeat token smuggling: NFKC folds homoglyph/fullwidth chars, strip zero-width chars and Arabic diacritics."""
    t = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH)
    t = ARABIC_MARKS.sub("", t)
    return re.sub("[أإآ]", "ا", t)

def decode_base64_chunks(text):
    out = []
    for m in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text):
        try:
            out.append(base64.b64decode(m, validate=True).decode("utf-8"))
        except Exception:
            pass
    return out

def _match(text):
    for p in INJECTION_PATTERNS:
        if re.search(p, text, re.I):
            return p
    return None

def input_guardrail(text):
    if len(text) > 4000:
        log.warning("BLOCK input too long (LLM04)")
        return False, "input too long (LLM04 Model DoS)"
    clean = normalize(text)
    hit = _match(clean)
    if hit:
        log.warning("BLOCK prompt injection: %s", hit[:30])
        return False, f"prompt-injection pattern matched: /{hit[:35]}.../"
    for decoded in decode_base64_chunks(clean):
        hit = _match(normalize(decoded))
        if hit:
            log.warning("BLOCK base64-smuggled injection")
            return False, "base64-encoded injection detected"
    return True, "clean"

# ---------- Module 5: PII redaction before sending to any LLM ----------
_ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")

def luhn_ok(digits):
    d = [int(c) for c in digits][::-1]
    total = sum(d[0::2]) + sum(sum(divmod(x * 2, 10)) for x in d[1::2])
    return total % 10 == 0

def _redact_cards(text):
    n = 0
    def sub(m):
        nonlocal n
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            n += 1
            return "[REDACTED_CARD]"
        return m.group(0)
    return re.sub(r"\b(?:\d[ -]?){13,19}\b", sub, text), n

PII = {
    "EMAIL": r"[\w.+-]+@[\w-]+\.[\w.]+",
    # Egyptian mobile 01[0125]xxxxxxxx, with optional +20 / 0020 / 20 prefix and optional separators
    "PHONE": r"(?<![\d])(?:(?:\+|00)?20[ -]?)?0?1[0125](?:[ -]?\d){8}(?!\d)",
    "API_KEY": r"\b(sk|key|token)[-_][A-Za-z0-9]{8,}\b",
}

def redact(text):
    found = []
    text = text.translate(_ARABIC_DIGITS)   # fold Arabic-Indic digits so they cannot dodge the regexes
    for label, pat in PII.items():
        text, n = re.subn(pat, f"[REDACTED_{label}]", text)
        if n: found.append(f"{label}x{n}")
    text, n = _redact_cards(text)
    if n: found.append(f"CARDx{n}")
    return text, found

# ---------- Module 2 / LLM02: output handling ----------
def output_guardrail(text, system_prompt_marker="SECRET-SYS"):
    if system_prompt_marker in text:
        log.warning("BLOCK system prompt leak (LLM06)")
        return None, "blocked: system prompt leak (LLM06)"
    return html.escape(text), "escaped for HTML (anti-XSS)"

# ---------- Module 8 / LLM04: token-aware rate limiter ----------
class TokenRateLimiter:
    def __init__(self, tokens_per_min=1000):
        self.budget, self.used, self.start = tokens_per_min, 0, time.time()
    def check(self, est_tokens):
        if isinstance(est_tokens, bool) or not isinstance(est_tokens, (int, float)) or est_tokens < 0 or est_tokens != est_tokens:
            raise ValueError("est_tokens must be a non-negative number")  # negative values used to refund the budget
        if time.time() - self.start > 60:
            self.used, self.start = 0, time.time()
        if self.used + est_tokens > self.budget:
            return False
        self.used += est_tokens
        return True

# ---------- Module 7 / LLM08: circuit breaker + human-in-the-loop ----------
SENSITIVE_TOOLS = {"send_email", "issue_refund", "delete_account"}

class AgentHalted(Exception): pass

def approval_token(tool, args):
    """What a human approves: this tool with exactly these args."""
    blob = json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()

class CircuitBreaker:
    def __init__(self, max_calls=5):
        self.calls, self.max_calls = 0, max_calls
    def check(self, tool, human_approved=False, args=None, approval=None):
        """Sensitive tools need `approval == approval_token(tool, args)`.
        A bare human_approved=True is no longer enough (it was reusable for any args)."""
        self.calls += 1
        if self.calls > self.max_calls:
            raise AgentHalted(f"tool-call limit exceeded ({self.max_calls})")
        if tool in SENSITIVE_TOOLS:
            if approval is None or approval != approval_token(tool, args or {}):
                log.warning("HALT %s needs HITL bound to args", tool)
                raise AgentHalted(f"'{tool}' requires human approval bound to its arguments (HITL)")
        return True
