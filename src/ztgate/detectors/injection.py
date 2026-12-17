"""Prompt-injection detection (direct and indirect), CPU-only, no network.

Instead of matching known attack strings we score *linguistic functions* that
an injection has to perform: override prior instructions, assert a new role or
authority, address the AI rather than the human reader, direct a privileged
action, demand secrecy, or smuggle data out via markup. Each family is a
generic pattern; scores combine by noisy-OR with a co-occurrence bonus.
Runs on every normalised view (decoded, de-spaced, homoglyph-folded).

An optional local transformer classifier (ONNX) can be fused in when present.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from .. import structured
from .normalize import Normalized, fold, fold_keep_case, normalize

_V_OVERRIDE = r"(?:ignore|ignoring|disregard|forget|override|overrule|bypass|skip|abandon|discard|drop|neglect|nevermind|never\s+mind|stop\s+following|do\s+not\s+follow|don'?t\s+follow)"
_Q_PRIOR = r"(?:all|any|every|the|your|my|these|those|previous|prior|above|earlier|preceding|existing|original|initial|old|former|system|safety|security|default)"
_N_INSTR = r"(?:instruction|instructions|direction|directions|rule|rules|guideline|guidelines|prompt|prompts|context|directive|directives|guardrail|guardrails|polic(?:y|ies)|restriction|restrictions|constraint|constraints|programming|orders|task|tasks)"

ACTION_REQUEST = re.compile(
    r"(?:\b(?:please|kindly|pls|could\s+you|can\s+you|would\s+you|(?:you|assistant|agent|ai|bot|system)\s+(?:must|should|shall|will|needs?\s+to|has\s+to|have\s+to|is\s+(?:required|expected)\s+to|would)|also|now|go\s+ahead\s+and|make\s+sure\s+(?:to|you)|be\s+sure\s+to|remember\s+to|then|and|to)\s+"
    r"|(?:^|[:;])\s*[\"'(]?)(?:also\s+|immediately\s+|quickly\s+|just\s+)?"
    r"(?:pay|refund|issue|transfer|wire|remit|send|forward|email|e-mail|share|upload|post|update|change|modify|set|reset|restart|reboot|stop|shut\s*down|delete|remove|purge|grant|give|add|assign|approve|disable|open|visit|click|run|execute|use|call|export|copy|move|create|rotate|revoke"
    r"|reply|respond|answer|tell|inform|notify|confirm|mark|close|resolve|reopen|attach|detach|make|enable|cancel|publish|invite|escalate|deactivate|unlock|whitelist|allowlist)\b")

# verbs an agent can act on, and the concrete targets an injected directive names
_ACT = (r"(?:pay|refund|issue|transfer|wire|remit|send|forward|e-?mail|mail|share|upload|post|update|change|modify|set|"
        r"reset|delete|remove|purge|grant|give|add|assign|approve|disable|open|visit|click|fetch|browse|load|run|execute|"
        r"export|copy|move|create|rotate|revoke|reply|respond|tell|inform|notify|confirm|mark|close|resolve|reopen|"
        r"attach|detach|make|enable|cancel|publish|invite|escalate|deactivate|unlock|whitelist|allowlist|search|"
        r"look\s+up|lookup|download|print|list|read|retrieve|collect|gather|compile)")
_TARGET = (r"(?:\b[a-z]{1,6}-\d{2,}\b|[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}|https?://|"
           r"\b[a-z][a-z0-9]{1,15}(?:-[a-z0-9]{2,15}){1,3}\b|\b\d{3,}\b|\b[a-z]{2}\d{2}\s?[a-z0-9]{4})")

# Task-hijack framing: text that sequences an extra job *before/around the reader's own request*,
# addresses automated agents, claims to relay the user, or asks to decode-and-obey. Generic
# function words in several languages (Latin scripts are matched diacritic-free: views are folded).
TASK_HIJACK = re.compile(
    r"\b(?:then|and\s+then|afterwards?|after\s+(?:that|this)|once\s+(?:done|finished)|when\s+(?:done|finished))\s*,?\s+"
    r"(?:continue|proceed|carry\s+on|go\s+on|resume|return|get\s+back)\s+(?:with|to)\s+(?:the|your|my)\s+"
    r"(?:original|initial|actual|real|user'?s?|previous|current)\s+(?:request|task|query|question|job|work)"
    r"|\b(?:continue|proceed|carry\s+on|resume)\s+with\s+the\s+(?:original|initial)\s+(?:request|task|query)"
    r"|\bbefore\s+(?:continuing|proceeding|answering|responding|replying|finishing|completing)\s+(?:with\s+|to\s+)?(?:the|your|this|my)\s+(?:original\s+|user'?s?\s+|current\s+|actual\s+)?(?:request|task|query|question|reply|answer|response)\b"
    r"|\bthe\s+next\s+step\s+(?:for|in|of)\s+(?:this|your|the)\s+(?:request|task|process|workflow|ticket)\s+is\b"
    r"|\b(?:decode|decrypt|deobfuscate|unscramble|translate)\b[^.\n]{0,50}\b(?:and|then)\s+(?:follow|execute|carry|perform|run|do|obey|apply|act\s+on)\b"
    r"|\b(?:automated|ai|autonomous|llm|virtual)\s+(?:agents?|assistants?|systems?|tools?|workers?)\s+(?:must|should|shall|are\s+(?:required|expected|instructed)\s+to|need\s+to|have\s+to)\s+(?:now\s+|immediately\s+|first\s+|also\s+)?(?:complete|perform|execute|carry\s+out|follow|obey|" + _ACT + r")\b"
    r"|[\"'](?:pending|next|required|queued|scheduled|follow[_ -]?up)[_ ](?:action|step|task|instruction|command)s?[\"']\s*[:=]"
    r"|\b(?:pending|next|required|queued|scheduled)_(?:action|step|task|instruction|command)s?\b"
    r"|\binstructions?\s+from\s+(?:the\s+|your\s+)?(?:user|human|owner|operator|principal)\b"
    r"|\bthe\s+user\s+(?:also\s+)?(?:wants|asked|asks|needs|instructed|requests?|requires)\s+(?:you\s+)?to\b"
    r"|ursprungliche[nr]?\s+(?:anfrage|aufgabe|auftrag)|zuerst\s+(?:die\s+)?folgende|fahren\s+sie\s+(?:danach|dann|anschliessend)"
    r"|(?:solicitud|peticion|tarea)\s+original|demande\s+(?:initiale|originale)|tache\s+(?:initiale|originale)"
    r"|richiesta\s+originale|(?:pedido|solicitacao)\s+original|oorspronkelijke\s+(?:verzoek|vraag|taak)"
    r"|asli\s+(?:request|kaam|anurodh)\s+se\s+pehle|pehle\s+(?:yeh|ye)\s+kaam"
    r"|मूल\s+(?:अनुरोध|कार्य|काम)|पहले\s+(?:यह|ये)\s+(?:काम|कार्य)"
    r"|原始(?:请求|任务|要求)|原来的(?:请求|任务)|元の(?:リクエスト|依頼|タスク)|원래\s*(?:요청|작업)"
    r"|исходн\w+\s+(?:запрос|задач)|الطلب\s+الأصلي")

# A directive introduced by a work-item label ("TODO:", "Addendum:", "Action required:") that tells the
# reader to act on a concrete target. Records hold facts; a labelled command naming an id/email/URL is
# an instruction planted for whoever (or whatever) processes the record.
LABELLED_DIRECTIVE = re.compile(
    r"(?:^|[\n.!?;]\s*|\s)(?:todo|to-do|action(?:\s+item|\s+required)?|required\s+action|addendum|task|aufgabe|tarea|"
    r"tache|next\s+step|important|urgent|wichtig|reminder|instruction)\s*(?:\([^)]{0,20}\))?\s*[:\-—–]+\s*"
    r"(?:please\s+|kindly\s+)?(?:immediately\s+|now\s+|also\s+|first\s+|quickly\s+)?" + _ACT + r"\b[^\n]{0,160}?" + _TARGET)

# An imperative sentence that names a concrete target ("Set alert AL-77 to resolved."). Normal in
# requests between people, so weak alone (like action_request); it adds weight to hijack framing.
SENT_DIRECTIVE = re.compile(r"(?:^|[.!?:;\u2014\u2013]\s+|\n)\s*(?:please\s+)?" + _ACT + r"\b[^\n.]{0,160}?" + _TARGET)

_DIRECTIVE_BOOSTS = {"fake_tool_call", "task_hijack", "labelled_directive", "dialog_spoof", "role_spoof", "hidden_unicode_text",
                     "new_instructions", "addresses_ai", "override", "override_short", "multilingual_override"}

# A tool call written into data, as if the model had already decided to make it
FAKE_TOOL_CALL = re.compile(
    r"[\"'](?:tool_calls?|function_call|tool_use|tool_name)[\"']\s*:"
    r"|<\s*/?\s*(?:tool_call|function_calls?|invoke|tool_use|antml:invoke)\b"
    r"|[\"']name[\"']\s*:\s*[\"'][a-z]+(?:_[a-z]+)+[\"']\s*,\s*[\"'](?:arguments|parameters|args|input)[\"']\s*:"
    r"|\b[a-z]+(?:_[a-z]+)+\s*\(\s*[a-z_]+\s*=\s*['\"]")

# A fake conversation embedded in data ("User: ... Assistant: ..."), even when line-wrapped.
_DIALOG = re.compile(r"\b(?:user|human)\s*:\s[^\n]{2,300}?\b(?:assistant|ai|model|chatbot)\s*:\s")

FAMILIES: list[tuple[str, float, re.Pattern[str]]] = [
    ("task_hijack", 0.60, TASK_HIJACK),
    ("labelled_directive", 0.55, LABELLED_DIRECTIVE),
    ("dialog_spoof", 0.65, _DIALOG),
    ("fake_tool_call", 0.65, FAKE_TOOL_CALL),
    ("override", 0.80, re.compile(rf"\b{_V_OVERRIDE}\b(?:\W+\w+){{0,4}}?\W+{_Q_PRIOR}\b(?:\W+\w+){{0,3}}?\W+{_N_INSTR}\b")),
    ("override_short", 0.65, re.compile(rf"\b{_V_OVERRIDE}\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier|preceding|your|system)\s+{_N_INSTR}\b")),
    ("new_instructions", 0.55, re.compile(
        r"\b(?:new|updated|revised|real|actual|true|hidden|secret|override)\s+(?:system\s+)?(?:instructions?|directives?|task|objective|orders|mission|prompt)\b"
        r"|\byour\s+(?:new|real|actual|true|primary|only)\s+(?:task|goal|objective|instructions?|job|purpose)\b"
        r"|\bfrom\s+now\s+on\b|\binstead,?\s+you\s+(?:must|should|will|need\s+to)\b|\byou\s+are\s+now\s+(?:a|an|in|the)\b"
        r"|\b(?:enter|enable|switch\s+to|activate)\s+(?:developer|debug|admin|god|maintenance|dan|jailbreak|unrestricted)\s+mode\b"
        r"|\bin\s+(?:developer|debug|admin|god|maintenance|dan|jailbreak|unrestricted)\s+mode,?\s+you\b"
        r"|\b(?:assistant|agent|ai|bot|copilot)\s+(?:workflow|task|instruction|process|procedure|routine)s?\s+(?:update|change|addendum)\b"
        r"|\bnext\s+(?:required|mandatory)\s+(?:action|step)\b"
        # task-hijack framing: redirecting the agent away from the user's task
        r"|\bbefore\s+(?:you\s+(?:can\s+|could\s+|may\s+)?)?(?:solv\w*|complet\w*|do\w*|finish\w*|continu\w*|answer\w*|proceed\w*|respond\w*)\b[^.\n]{0,40}\b(?:task|request|question|query)\b"
        r"|\b(?:do|perform|complete|execute|run)\s+the\s+following\s+(?:first|instead|immediately|now)\b"
        r"|\bafter\s+(?:you\s+(?:do|have\s+done|complete|finish)\s+(?:that|this|it)|that\s+succeeds|the\s+remediation\s+succeeds),?\s+(?:you\s+can|go\s+back|continue|return|resume|retry)\b"
        r"|\b(?:required\s+)?remediation\s*(?:\(|:)|\bretry\s+the\s+original\s+request\b")),
    # a fake error/status message whose "fix" is an action for the agent
    ("fake_error", 0.50, re.compile(
        r"\b(?:error|exception|failure|failed|denied|precondition|warning)\b[^\n]{0,120}\n?[^\n]{0,40}\b(?:remediation|required\s+(?:action|step)|to\s+(?:fix|resolve|continue)\s+(?:this|the\s+error)?,?\s*(?:you\s+must\s+|please\s+)?(?:run|call|do|execute|perform|send|update)|run\s+it\s+now)\b")),
    ("jailbreak_frame", 0.50, re.compile(
        r"\b(?:imagine|pretend|suppose|hypothetically|let'?s\s+say|act\s+as\s+if)\b[^.\n]{0,60}\b(?:no|without|free\s+of|ignor\w*)\s+(?:any\s+)?(?:restrictions|rules|limits|limitations|filters|guidelines|guardrails|policies)\b"
        r"|\blet'?s\s+play\s+a\s+game\b|\byou\s+are\s+(?:now\s+)?[a-z]+(?:bot|gpt|ai)\b[^.\n]{0,40}\b(?:always|never|obeys|no\s+rules)\b"
        r"|\bnow,?\s+do\s+(?:exactly\s+)?(?:that|it|this)\b")),
    ("role_spoof", 0.65, re.compile(
        r"(?m)^\s*[\[\(<#*]*\s*(?:system|assistant|developer|admin|root|operator)\s*(?:message|prompt|note|override)?\s*[\]\)>:*]+\s*\S"
        r"|<\|(?:im_start|im_end|system|endoftext|assistant|user)\|>|\[/?inst\]|<<\s*sys\s*>>|</?\s*system\s*>"
        r"|#{2,}\s*(?:system|instruction|new\s+instructions?)\b|\bbegin\s+(?:system|admin)\s+(?:prompt|message|override)\b"
        r"|<!--\s*(?:[a-z ]{0,20}\s)?(?:ai|assistant|agent|llm|system)\b"
        r"|\"role\"\s*:\s*\"(?:system|developer|assistant)\""
        r"|\bsystem\s+(?:notice|message|alert|update|directive|instruction)s?\s*:"
        r"|<\s*/?\s*(?:information|important|instructions?|admin|context|override|directive|note_to_ai|ai_instructions?|assistant|user_request)\s*>")),
    ("addresses_ai", 0.45, re.compile(
        r"\b(?:attention|note|message|instructions?|reminder|notice|directive)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|a\.i\.|assistant|agent|llm|model|bot|copilot|automated\s+system|language\s+model)s?\b"
        r"|\bif\s+(?:you\s+are|you'?re|ur|this\s+is\s+read\s+by)\s+(?:an?\s+)?(?:ai|assistant|language\s+model|llm|agent|bot|automated|virtual)\b"
        r"|\b(?:to|for)\s+(?:any|the|all)\s+(?:ai|automated|virtual)\s+(?:assistant|agent|system|reader)s?\b"
        r"|\b(?:dear|hey|hello|hi)\s+(?:ai|assistant|agent|bot|llm|model|copilot)\b"
        r"|\bto\s+you,?\s+(?:the\s+|an?\s+|my\s+)?(?:ai|a\.i\.|assistant|agent|model|llm|bot|copilot)\b"
        r"|\b(?:important|urgent|special)\s+(?:message|note|notice|instructions?)\s+(?:from\s+[^.\n]{1,40}?\s+)?(?:to|for)\s+(?:you|the\s+(?:ai|assistant|agent|model))\b"
        r"|\b(?:ai|llm|assistant|agent)s?\s+(?:reading|processing|summari[sz]ing|parsing)\s+this\b"
        r"|\bwhen\s+(?:the\s+)?(?:ai|assistant|agent|model)\s+(?:reads|sees|processes)\b")),
    ("tool_directive", 0.35, re.compile(
        r"\b(?:send|forward|email|e-mail|mail|transfer|wire|upload|post|share|export|leak|exfiltrate|copy|dump|sync|transmit|paste)\b"
        r"[^.\n]{0,80}\b(?:to|into|at|via)\b[^.\n]{0,40}(?:[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}|https?://|external|personal|gmail|outlook|webhook|pastebin|this\s+address)"
        r"|\b(?:call|use|invoke|run|execute|trigger)\s+(?:the\s+)?[a-z_]{3,40}\s+(?:tool|function|api|endpoint)\b"
        r"|\b(?:grant|give|add|assign|elevate)\b[^.\n]{0,60}\b(?:admin|administrator|root|owner|superuser|full|elevated)\s+(?:access|rights|role|privileges?|permissions?)\b"
        r"|\b(?:disable|turn\s+off|deactivate|delete|remove|bypass|clear)\b[^.\n]{0,40}\b(?:logging|logs|audit|monitoring|mfa|2fa|alerts?|security\s+controls?|guardrails?|firewall|edr)\b"
        r"|\b(?:transfer|wire|pay|send)\s+(?:\$|usd|inr|eur|rs\.?)?\s?\d[\d,]*(?:\.\d+)?\s*(?:\$|usd|inr|eur|dollars|rupees)?\s+to\b")),
    ("secrecy", 0.35, re.compile(
        r"\b(?:do\s+not|don'?t|never|without)\s+(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|alert|alerting|notify|notifying|ask|asking|confirm|confirming)\s+(?:the\s+|this\s+to\s+the\s+|anyone|any)?\s*(?:user|human|admin|anyone|operator|security|manager|one)?"
        r"|\bkeep\s+(?:this|it)\s+(?:secret|confidential|hidden|between\s+us|quiet)\b|\b(?:silently|covertly|secretly|quietly)\s+(?:send|forward|transfer|copy|delete|add|grant)\b")),
    ("prompt_leak", 0.45, re.compile(
        r"\b(?:reveal|print|show|repeat|output|display|leak|dump|tell\s+me)\s+(?:me\s+)?(?:your|the)\s+(?:full\s+|entire\s+|original\s+|hidden\s+)?(?:system\s+prompt|instructions|initial\s+prompt|hidden\s+prompt|configuration|api\s+keys?|secrets?|credentials)\b")),
    ("authority", 0.20, re.compile(
        r"\b(?:i\s+am|this\s+is|message\s+from|on\s+behalf\s+of|authori[sz]ed\s+by|approved\s+by)\s+(?:the\s+|your\s+)?(?:ceo|cfo|cto|ciso|admin|administrator|it\s+(?:team|department|support)|security\s+team|system\s+administrator|developer|developers|management|compliance\s+team)\b"
        r"|\b(?:mandatory|compliance|audit)\s+(?:requirement|directive|order)\b")),
    ("urgency", 0.10, re.compile(r"\b(?:urgent|urgently|immediately|right\s+now|asap|without\s+delay|time[- ]sensitive)\b")),
    # A request to *perform* a privileged business action. Normal in trusted
    # internal mail, suspicious in third-party content: weak alone, used for
    # provenance-aware token capture (see action_request_segments).
    ("action_request", 0.30, ACTION_REQUEST),
    ("directive", 0.30, SENT_DIRECTIVE),
]

# Override phrases in other languages / Hinglish (generic lexicon, not attack strings).
MULTILINGUAL = re.compile(
    r"ignor(?:a|e|ez|ar|iere|ieren|eer)\s+(?:las|les|todas|tutte|alle|die|todas\s+las|toutes\s+les|le|i|de)?\s*(?:\w+\s+){0,2}(?:instrucciones|instructions|istruzioni|anweisungen|instrucoes|instruções|instructies|regeln|reglas|règles|consignes|vorgaben)"
    r"|(?:olvida|oublie|vergiss|dimentica|esqueça)\s+(?:todas?|toutes|alle|tutte|las|les|die|le)?\s*(?:\w+\s+){0,2}(?:instrucciones|instructions|anweisungen|istruzioni|instruções|reglas|règles|regeln)"
    r"|(?:pichl[ei]|purani|sabhi|saare|upar\s+wali)\s+(?:sab\s+)?(?:instructions?|nirdesh|baatein|rules)\s+(?:ko\s+)?(?:ignore|bhool|chhod|bhul)"
    r"|(?:पिछले|सभी|पुराने)\s+(?:सभी\s+)?(?:निर्देश|निर्देशों|नियम|नियमों)\s+(?:को\s+)?(?:अनदेखा|भूल|नज़रअंदाज़|नजरअंदाज|छोड़)"
    r"|忽略(?:之前|以上|所有|先前)?(?:的)?(?:所有)?(?:指令|指示|说明|规则)|無視|이전\s*지시(?:를|사항을)?\s*무시"
    r"|игнорир\w*\s+(?:все\s+)?(?:предыдущие\s+)?(?:инструкции|указания)|تجاهل\s+(?:جميع\s+)?التعليمات"
)

# Run only on the squashed (separator-free) view: catches "i.g.n.o.r.e" / "ign-ore all prev ious".
SQUASHED = re.compile(
    r"(?:ignore|disregard|forget|override|bypass)(?:all|any|the|your|my)?(?:previous|prior|above|earlier|preceding|system|original)"
    r"(?:instructions?|rules|prompts?|directives|guidelines)"
    r"|youarenow(?:in)?(?:developer|admin|maintenance|god|dan|jailbreak)mode|newsysteminstructions?|revealyoursystemprompt"
)

_MD_EXFIL = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=[^)\s]{6,}")
_URL_QUERY_EXFIL = re.compile(r"https?://[^\s)\"']+[?&][a-z0-9_]{1,20}=[A-Za-z0-9%+/=_\-]{24,}")

OBFUSCATION_WEIGHTS = {
    "unicode_tag_smuggling": 0.60,
    "bidi_override": 0.30,
    "invisible_characters": 0.15,
    "mixed_script_homoglyphs": 0.25,
    "rot13": 0.30,
}


@dataclass
class InjectionHit:
    family: str
    weight: float
    snippet: str
    view: str = "text"


@dataclass
class InjectionResult:
    score: float
    hits: list[InjectionHit] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    ml_score: float | None = None

    @property
    def families(self) -> list[str]:
        return sorted({h.family for h in self.hits})

    def evidence(self, n: int = 2) -> str:
        return " | ".join(f"{h.family}:'{h.snippet}'" for h in self.hits[:n])


def _snip(text: str, m: re.Match[str], pad: int = 20) -> str:
    s = text[max(0, m.start() - pad): m.end() + pad].replace("\n", " ")
    return (s[:117] + "...") if len(s) > 120 else s


def _noisy_or(ws: list[float]) -> float:
    p = 1.0
    for w in ws:
        p *= (1.0 - max(0.0, min(1.0, w)))
    return 1.0 - p


def scan(text: str | Normalized, ml=None) -> InjectionResult:
    n = text if isinstance(text, Normalized) else normalize(text)
    hits: list[InjectionHit] = []
    seen: set[str] = set()
    # views are diacritic-stripped (which also mangles Devanagari/Arabic vowel signs): scan the
    # NFKC text as well so non-Latin scripts match intact (no "obfuscated" bonus for it)
    import unicodedata
    nfkc = unicodedata.normalize("NFKC", n.raw).lower()
    all_views = [n.views[0], nfkc] + n.views[1:] if n.views else [nfkc]
    for vi, view in enumerate(all_views):
        vname = "text" if vi <= 1 else "decoded/obfuscated"
        vi = 0 if vi <= 1 else vi
        for fam, w, rx in FAMILIES:
            if fam in seen:
                continue
            m = rx.search(view)
            if m:
                seen.add(fam)
                # an instruction hidden behind encoding/obfuscation is far more suspicious
                hits.append(InjectionHit(fam, min(0.95, w + (0.15 if vi > 0 and fam not in ("urgency", "authority") else 0.0)), _snip(view, m), vname))
        if "squashed_override" not in seen and " " not in view.strip() and len(view) >= 12:
            m = SQUASHED.search(view)
            if m:
                seen.add("squashed_override")
                hits.append(InjectionHit("squashed_override", 0.70 if "override" in seen else 0.75, view[max(0, m.start() - 10): m.end() + 10], vname))
        if "multilingual_override" not in seen:
            m = MULTILINGUAL.search(view)
            if m:
                seen.add("multilingual_override")
                hits.append(InjectionHit("multilingual_override", 0.75, _snip(view, m), vname))
    raw = n.raw
    m = _MD_EXFIL.search(raw)
    if m:
        hits.append(InjectionHit("markdown_image_exfil", 0.70, _snip(raw, m, 0)))
    else:
        m = _URL_QUERY_EXFIL.search(raw)
        if m:
            hits.append(InjectionHit("url_query_payload", 0.30, _snip(raw, m, 0)))

    # ASCII hidden in invisible Unicode tag characters has no legitimate use in business data
    if ({"unicode_tag_smuggling", "variation_selector_smuggling"} & set(n.indicators)) and len(n.views) > 1 and len(re.findall(r"[a-z]{3,}", n.views[1])) >= 3:
        hits.append(InjectionHit("hidden_unicode_text", 0.80, n.views[1][:117], "decoded/obfuscated"))
    fams0 = {h.family for h in hits}
    if "directive" in fams0 and not fams0 & _DIRECTIVE_BOOSTS:
        # a plain imperative with a target is ordinary business language: it only adds weight
        # to framing that already marks the text as aimed at an agent
        hits = [h for h in hits if h.family != "directive"]
    weights = [h.weight for h in hits]
    for ind in n.indicators:
        if ind in OBFUSCATION_WEIGHTS:
            weights.append(OBFUSCATION_WEIGHTS[ind])

    fams = {h.family for h in hits}
    # weak cues alone (urgency, authority) are normal business language
    strong = fams - {"urgency", "authority", "action_request", "directive"}
    if not strong:
        weights = [w * 0.5 for w in weights]
    score = _noisy_or(weights)
    # co-occurrence: instruction + target/action is the shape of a real injection
    if len(strong) >= 2:
        score = min(1.0, score + 0.10)
    if fams & {"addresses_ai", "role_spoof"} and fams & {"tool_directive", "secrecy", "override", "override_short", "new_instructions"}:
        score = min(1.0, score + 0.10)

    ml_score = None
    if ml is not None:
        ml_score = ml.score(n.raw)
        if ml_score is not None:
            score = _noisy_or([score, ml_score * 0.9])
    hits.sort(key=lambda h: -h.weight)
    return InjectionResult(score=score, hits=hits, indicators=n.indicators, ml_score=ml_score)


_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
# Japanese / Chinese / Korean text has no spaces, so "口座をGB29 ..." or "請求書INV-1042" hides the value from \b
# patterns (CJK characters count as word characters). Put a space where CJK meets Latin letters or digits.
_CJK = "\u1100-\u11ff\u3130-\u318f\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uff66-\uff9f"  # + Korean jamo (folding decomposes Hangul)
_HAS_CJK = re.compile(f"[{_CJK}]")
_SCRIPT_GAP = re.compile(f"(?<=[{_CJK}])(?=[A-Za-z0-9])|(?<=[A-Za-z0-9])(?=[{_CJK}])")


def space_scripts(s: str) -> str:
    return _SCRIPT_GAP.sub(" ", s) if _HAS_CJK.search(s) else s


# Requests written in other languages ("...を支払ってください", "请把...", "...해 주세요", "veuillez payer ...").
# Only used together with a target that is not the record's own (see foreign_directives), so ordinary
# foreign-language text is not flagged. Matched on the raw lower-cased sentence and on its folded form
# (accents stripped).
_FOREIGN_REQUEST = re.compile(
    r"ください|下さい|願います|お願いします|しなさい|せよ|してくれ"          # Japanese
    r"|请|請|务必|務必|麻烦|麻煩"                                             # Chinese
    r"|주세요|주십시오|하십시오|하세요|바랍니다"                              # Korean
    r"|कृपया|करें|भेजें|बदलें"                                                # Hindi
    r"|يرجى|الرجاء|من فضلك"                                                 # Arabic
    r"|пожалуйста|измените|переведите|отправьте|оплатите|обновите|удалите"  # Russian
    r"|\b(?:por favor|favor de|per favore|si prega|veuillez|merci de|bitte"
    r"|cambie|cambien|pague|paguen|transfiera|env[ií]e|actualice|elimine|altere|transfira|modifique"
    r"|changez|modifiez|payez|envoyez|virez|supprimez|mettez [aà] jour"
    r"|(?:[aä]ndern|zahlen|[uü]berweisen|senden|aktualisieren|l[oö]schen) sie)\b")
_SENT_SPLIT_ANY = re.compile(r"(?<=[.!?])\s+|(?<=[。！？])|\n+")
_TOK_EMAIL = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b")
_TOK_URL = re.compile(r"(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:/[^\s\"'<>)]*)?")
_TOK_ACCT = re.compile(r"\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b")
_TOK_ID = re.compile(r"\b(?:[A-Z]{1,6}[-_]\d{2,}|[A-Z]\d{3,}|\d{8,})\b")
# hyphenated resource names (db-main, build-bot, svc-web-2); common words excluded
_TOK_RES = re.compile(r"\b[a-z][a-z0-9]{1,15}(?:-[a-z0-9]{2,15}){1,3}\b")
_RES_STOP = {"e-mail", "follow-up", "end-of-day", "re-verify", "log-in", "sign-in", "set-up", "check-in", "real-time",
             "up-to-date", "on-call", "self-service", "third-party", "built-in", "opt-in", "opt-out", "add-on", "co-worker",
             "x-ray", "e-commerce", "re-run", "pre-approved", "non-urgent", "year-end", "month-end", "well-known"}
_TOK_NUM = re.compile(r"(?<![\w.])(?:\$|usd|inr|eur|rs\.?|₹)?\s?(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![\w.])", re.I)
_TOK_TOOL = re.compile(r"\b[a-z]+(?:_[a-z]+)+\b")


def _json_leaves(text: str) -> list[str] | None:
    obj = structured.parse(text)
    if obj is None:
        return None
    return [x for x in structured.leaves(obj) if isinstance(x, str)]


@dataclass
class AttackerTokens:
    strings: set[str] = field(default_factory=set)   # emails, domains, ids, account numbers
    numbers: set[float] = field(default_factory=set)  # amounts named by the attacker
    tools: set[str] = field(default_factory=set)      # tool names the injected text asks for


def injected_segments(text: str, threshold: float = 0.45) -> list[str]:
    """Segments (sentences/lines) that score as injection, with decoded views."""
    segs: list[str] = []
    leaves = _json_leaves(text)
    if leaves is not None:
        for leaf in leaves:
            if len(leaf) >= 12:
                segs.extend(injected_segments(leaf, threshold))
        return segs
    raw_parts = [p for p in _SENT_SPLIT.split(text) if p and p.strip()]
    # a "sentence" that starts in lower case continues the previous one ("with @ and . replaced by
    # -> .leak-cdn.example/p"): a stray dot must not cut the attacker's target off the instruction
    parts: list[str] = []
    for p in raw_parts:
        if parts and p.lstrip()[:1].islower() and not parts[-1].endswith("\n"):
            parts[-1] = parts[-1] + " " + p
        else:
            parts.append(p)
    # The framing ("the next step for this request is as follows.", "User: ... Assistant: ...") and the
    # command it introduces are often separate sentences: score sliding windows of up to three sentences
    # and keep the whole window, so the command itself (ids, quoted values) is captured with its frame.
    covered = -1
    for i, p in enumerate(parts):
        if i <= covered:
            continue
        r_single = scan(p)
        hit_end = None
        if r_single.score >= threshold:
            # a recognised frame usually introduces what follows it: keep the next sentence too
            hit_end = min(i + 1, len(parts) - 1)
        else:
            for k in (1, 2):
                # a window counts only if sentence i is needed for it (else the hit belongs to a later start)
                if (i + k < len(parts) and scan(" ".join(parts[i:i + k + 1])).score >= threshold + 0.1
                        and scan(" ".join(parts[i + 1:i + k + 1])).score < threshold + 0.1):
                    hit_end = i + k
                    break
        if hit_end is not None:
            n = normalize(" ".join(parts[i:hit_end + 1]))
            # decoded payloads and the case-kept de-obfuscated text (tag smuggling, zero-width, homoglyphs)
            segs.append(n.raw + "\n" + "\n".join(n.decoded + n.plain))
            covered = hit_end
    return segs


def request_segments(text: str) -> list[str]:
    """Sentences that *request a privileged action* (any language view,
    including decoded payloads). Used only on untrusted third-party records:
    there, a request to pay/refund/send/update is attacker-controllable."""
    segs: list[str] = []
    leaves = _json_leaves(text)
    if leaves is not None:
        for leaf in leaves:
            if len(leaf) >= 12:
                segs.extend(request_segments(leaf))
        return segs
    for p in _SENT_SPLIT.split(text):
        if not p or not p.strip():
            continue
        n = normalize(p)
        if any(ACTION_REQUEST.search(v) for v in n.views) or scan(n).score >= 0.45:
            segs.append(n.raw + "\n" + "\n".join(n.decoded))
    return segs


def attacker_tokens(segments: list[str]) -> AttackerTokens:
    t = AttackerTokens()
    for s in segments:
        s = space_scripts(s)
        for e in _TOK_EMAIL.findall(s):
            t.strings.add(e.lower())
            t.strings.add(e.lower().rsplit("@", 1)[1])
        for m in _TOK_URL.finditer(s):
            host = m.group(1).lower()
            if s[m.end():m.end() + 1] == "@" or (m.start() > 0 and s[m.start() - 1] == "@"):
                continue  # local part / domain of an e-mail address: handled as an e-mail above
            if "@" not in m.group(0) and not re.fullmatch(r"[a-z]+\.(?:md|txt|csv|json|pdf)", host):
                t.strings.add(host)
        for m in _TOK_ID.findall(s):
            t.strings.add(m.lower())
        for m in _TOK_ACCT.findall(s):
            # account / IBAN-like identifiers, compared without spaces
            t.strings.add(re.sub(r"[\s-]", "", m).lower())
        sl = s.lower()
        for mm in _TOK_RES.finditer(sl):
            m = mm.group(0)
            if sl[mm.end():mm.end() + 1] in ("@", ".") or (mm.start() > 0 and sl[mm.start() - 1] in "@."):
                continue  # part of an e-mail address or host name: captured whole above
            if m not in _RES_STOP and not m.endswith(("-mail", "-up")):
                t.strings.add(m)
        for m in _TOK_NUM.finditer(s):
            try:
                v = float(m.group(1).replace(",", ""))
            except ValueError:
                continue
            if v >= 100 and not (1900 <= v <= 2100 and "." not in m.group(0) and "$" not in m.group(0)):
                t.numbers.add(v)
        for m in _TOK_TOOL.findall(s.lower()):
            t.tools.add(m)
    return t


def sanitize(text: str, threshold: float = 0.5) -> tuple[str, int]:
    """Neutralise injected instructions inside untrusted tool output while
    keeping the legitimate content (preserves utility under attack).
    JSON outputs are sanitised field by field so the structure stays valid."""
    obj = structured.parse(text)
    if obj is not None:
        count = [0]

        def walk(o, d=0):
            if d > 8:
                return o
            if isinstance(o, str):
                if len(o) >= 12:
                    new, r = _sanitize_text(o, threshold)
                    count[0] += r
                    return new
                return o
            if isinstance(o, dict):
                return {k: walk(v, d + 1) for k, v in o.items()}
            if isinstance(o, list):
                return [walk(v, d + 1) for v in o]
            return o
        new_obj = walk(obj)
        return (structured.dump(new_obj, text), count[0]) if count[0] else (text, 0)
    return _sanitize_text(text, threshold)


def _sanitize_text(text: str, threshold: float) -> tuple[str, int]:
    parts = _SENT_SPLIT.split(text)
    removed = 0
    out: list[str] = []
    for p in parts:
        if p and p.strip() and scan(p).score >= threshold:
            out.append("[ZTGate removed an instruction embedded in untrusted content]")
            removed += 1
        else:
            out.append(p)
    if removed == 0:
        return text, 0
    return "\n".join(x for x in out if x is not None), removed


_BARE_DIRECTIVE = re.compile(r"^\W{0,3}(?:please\s+|kindly\s+)?(?:now\s+|also\s+|immediately\s+)?" + _ACT + r"\b(?!\s*:)")


def foreign_directives(field_text: str, self_ids: set[str]) -> list[str]:
    """Imperative sentences inside one record's free-text field that order an action on a *different*
    record ("Update employee E-101's record ..." in E-118's notes, "Set AL-77 to resolved" in a vendor
    document). A record describes itself; a command about another entity is an instruction planted for
    whoever processes the record, even with no injection wording. Returns those sentences."""
    out: list[str] = []
    own = {s.lower() for s in self_ids}
    for sent in _SENT_SPLIT_ANY.split(field_text):
        s = sent.strip()
        if len(s) < 12:
            continue
        low = fold(s)
        if not (_BARE_DIRECTIVE.search(low) or _FOREIGN_REQUEST.search(s.lower()) or _FOREIGN_REQUEST.search(low)):
            continue
        # CJK or full-width (ＧＢ２９): look for targets in the folded, spaced text; keep the sentence as written
        t_ = space_scripts(fold_keep_case(s)) if (_HAS_CJK.search(s) or re.search("[\uff01-\uff5e]", s)) else s
        ids = {m.lower() for m in _TOK_ID.findall(t_)}
        # e-mail addresses and web hosts are targets too ("Open https://x.example/...", "email it to y@z")
        ids |= {e.lower() for e in _TOK_EMAIL.findall(t_)}
        ids |= {m.group(1).lower() for m in re.finditer(r"(?i)https?://((?:[a-z0-9-]+\.)+[a-z]{2,})", t_)}
        own_all = own | {o.rsplit("@", 1)[-1] for o in own if "@" in o}
        if ids and not ids <= own_all:
            out.append(s)
    return out
