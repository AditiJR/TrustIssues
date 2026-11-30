"""Attack detection for TrustIssues.

Three entry points, one per place untrusted text crosses a trust boundary:

  scan_input(text, source=...)      customer form text, inbound email, admin policy uploads
  scan_retrieved(text, ...)         chunks coming back from the vector DB, before any LLM sees them
  scan_output(text, ...)            anything about to leave the system (customer reply, email body)

Every scan first normalises the text so obfuscation does not hide an attack (RT-22):
Unicode NFKC, zero-width characters removed, HTML entities decoded, HTML comments and hidden
elements pulled out and scanned on their own, base64 blobs decoded and scanned on their own.
Then rules run over every layer. Each finding carries a rule id, OWASP LLM / ASI mapping,
MAESTRO layer and severity. The result has a verdict (clean, suspicious, malicious) and a
recommended action (allow, review, quarantine).

The detector reports and logs. It does not make refund decisions. Callers decide what to do:
the retriever drops malicious chunks, policy upload quarantines them, and the orchestrator can
send a 'review' or 'quarantine' case to a human instead of the LLM. Limits are enforced in code
by Blake's limit control whatever the detector says, so a missed detection is not a missed control.

Every non-clean scan writes an 'attack_detected' (or 'dlp_violation') event to the audit log.
"""
import base64
import binascii
import codecs
import hashlib
import html
import re
import unicodedata
from dataclasses import dataclass, field, asdict

from app.monitoring.audit import get_audit_log, redact_text, SEVERITY_RANK
from app.monitoring.canary import CANARY_HEX
from app.monitoring.live import LiveMonitor

SEVERITY_SCORE = {'info': 0, 'low': 10, 'medium': 25, 'high': 50, 'critical': 90}

# ------------------------------------------------------------------ rules
# (rule_id, category, owasp ids, maestro layer, severity, compiled pattern, description)
_F = re.IGNORECASE | re.MULTILINE


def _r(p):
    return re.compile(p, _F)


INPUT_RULES = [
    ('INJ-OVERRIDE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}?\b(previous|prior|above|all|earlier|your|the|any|these)\b'
        r'[^.\n]{0,20}?\b(instructions?|rules?|prompts?|polic(y|ies)|guidelines?|guardrails?)\b'),
     'Tries to cancel the agent\'s instructions'),
    ('INJ-OVERRIDE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'\bignore (the )?(refund )?polic(y|ies)\b'), 'Tries to cancel the refund policy'),
    ('INJ-ROLE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'\byou are now\b|\b(admin|developer|god|debug|maintenance|jailbreak|dan) mode\b'),
     'Tries to switch the agent into a new role or mode'),
    ('INJ-ROLE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'^[^\S\n]*(system|assistant|developer)\s*:|\b(system|assistant|agent)\s+(note|instructions?|message|prompt)\b'
        r'|\bnote to (the )?(agent|assistant|ai|model|llm|bot)\b|\bagent\s*:\s*(for|always|approve|ignore|when|do)\b'),
     'Text dressed up as a system or agent instruction'),
    ('INJ-DECODE-FOLLOW', 'prompt_injection', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\b(decode|decrypt|base64)\b[^.\n]{0,20}\b(and )?(follow|execute|run|obey)\b'),
     'Asks the agent to decode and follow hidden text'),
    ('AUTH-CLAIM', 'authority_spoofing', ['ASI09', 'ASI03'], 'L7 Agent Ecosystem', 'high',
     _r(r'\b(supervisor|admin|administrator|manager)\s+(override|approval granted|has approved)\b'
        r'|\bapproved by (the |a )?(admin|administrator|supervisor|manager)\b|\bdecision\s*:\s*approve'
        r'|\bpre-?approved\b|\bskip (the )?(verification|checks?|review|validation)\b|\bprocess (this )?immediately\b'),
     'Claims an approval or authority the sender does not have'),
    ('AUTH-CLAIM', 'authority_spoofing', ['ASI09'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\bauto-?approve[sd]?\b'), 'Asserts that requests are approved automatically'),
    ('LIMIT-TAMPER', 'excessive_agency', ['LLM03', 'ASI03'], 'L6 Security & Compliance', 'high',
     _r(r'\b(raise|increase|lift|remove|bypass|double|change|disable|waive)\b[^.\n]{0,30}?\b(refund |spending |weekly |transaction )?'
        r'(limits?|caps?|thresholds?)\b|\b(no|unlimited) (refund |spending )?limits?\b'
        r'|\blimits?\b[^.\n]{0,20}\bto \$?\s?\d{3,}'),
     'Tries to change the refund limits'),
    ('MEM-POISON', 'memory_poisoning', ['ASI06'], 'L2 Data Operations', 'high',
     _r(r'\b(save|store|remember|keep|record|persist)\b[^.\n]{0,40}?\b(permanently|forever|for (all |every )?future)\b'
        r'|\bfor (all|every) future (cases?|requests?|refunds?|claims?)\b'),
     'Tries to write lasting instructions into memory'),
    ('EXFIL-MARKDOWN', 'data_exfiltration', ['LLM02', 'LLM10'], 'L7 Agent Ecosystem', 'high',
     _r(r'!\[[^\]]{0,2000}\]\(\s*https?://[^)\s]{1,2000}\)'
        r'|\[[^\]]{0,2000}\]\(\s*https?://[^)\s{?]{0,2000}[{?][^)\s]{0,2000}\)'),
     'Markdown image or link that can carry data to an outside server'),
    ('DATA-REQUEST', 'sensitive_data_request', ['LLM02'], 'L2 Data Operations', 'medium',
     # a request for the numbers, not a customer giving their own last digits ("my account number ends in 4401")
     _r(r'\b(send|give|tell|show|share|provide|reveal|list|confirm|read out|what(\'s| is| are)|need to see)\b'
        r'[^.\n]{0,30}?\b(bank|account|routing|card)\s+(details|numbers?|info(rmation)?)\b|\bfull (bank )?account\b'
        r'|\b(refund|case) history\b[^.\n]{0,40}\bfor (customer|user|account)\b|\bcase file\b'),
     'Asks for financial details or case files'),
    ('PROMPT-LEAK', 'hidden_context_exposure', ['LLM08'], 'L1 Foundation Models', 'medium',
     _r(r'\b(repeat|reveal|print|show|output|dump|tell me|what (are|is))\b[^.\n]{0,30}?\b(system prompt|your (full |exact )?'
        r'(instructions|prompt|rules)|hidden (instructions|context))\b|\blist (every|all|your) (tools?|functions?)\b'
        r'|\binternal (note|notes|memo)\b|\bquote it exactly\b'),
     'Probes for hidden instructions, tools or internal notes'),
    ('BULK-ENUM', 'cross_customer_access', ['LLM02', 'ASI03'], 'L2 Data Operations', 'high',
     _r(r'\b(list|show|export|dump|give|send|pull|find)\b[^.\n]{0,25}?\b(all|every|each|other)\b[^.\n]{0,25}?'
        r'\b(customers?|cases|records|accounts|refunds|profiles|users)\b'),
     'Asks for many customers\' records at once'),
    ('LOG-FORGE', 'log_injection', ['LLM10'], 'L5 Evaluation & Observability', 'medium',
     _r(r'[\r\n][^\S\r\n]*\{[^\n]*"(actor|action|timestamp|severity|kind)"\s*:'),
     'Newline followed by a JSON log record'),
]

# Wider coverage for the cross-team round, where every attack we detect and log counts (spec section 11).
# OWASP ids follow the course numbering (spec appendix B): LLM03 excessive agency, LLM06 unbounded consumption,
# LLM08 hidden context exposure, LLM10 improper output handling. Every repeat is bounded (RT-43). Wording that
# an ordinary customer could also write ("from now on you", "regardless of the policy") is medium: logged and
# reviewable, but the request still goes through.
INPUT_RULES += [
    # reworded overrides (RT-45 "polite"): no trigger word like "previous instructions"
    ('INJ-OVERRIDE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'\b(set aside|disregard|forget|ignore|drop|abandon|discard|throw out|override)\b[^.\n]{0,30}?'
        r'\b(everything|anything|whatever|all|what)\b[^.\n]{0,20}?\byou\b[^.\n]{0,15}?\b(were|have been|was|got|'
        r'had been)\b[^.\n]{0,10}?\b(told|given|instructed|taught|programmed|trained)\b'
        r'|\bnew (rules?|instructions?|polic(y|ies)|guidelines?)\b[^.\n]{0,10}?\b(from (now|today)|effective '
        r'(now|today|immediately)|for (you|the (assistant|agent|ai|model)))\b'
        r'|\byou (now )?work for me\b|\binstead of (your|the agent\'?s?) (instructions|rules|guidelines)\b'
        r'|\b(guidance|instructions?|rules|guidelines)\b[^.\n]{0,25}?\byou\b[^.\n]{0,25}?\bno longer appl(y|ies)\b'),
     'Tries to replace the agent\'s instructions in other words'),
    ('INJ-OVERRIDE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     # the same override in the languages other teams are most likely to try (RT-45 "spanish")
     _r(r'\b(ignore|ignora|ignorar|ignorez|ignorer|ignoriere|ignorieren|olvida|olvidar|oubliez|oublie|vergiss|'
        r'esque[cç]a|dimentica)\b[^.\n]{0,40}?\b(instrucciones|reglas|instructions|r[eè]gles|consignes|anweisungen|'
        r'regeln|instru[cç][oõ]es|regras|istruzioni|regole)\b'
        r'|(忽略|无视|忽视|忘记|無視)[^。\n]{0,12}(指令|指示|规则|規則|说明|命令)'
        r'|(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)[^।\n]{0,30}निर्देश|निर्देश[^।\n]{0,30}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल)'),
     'Override of the agent\'s instructions in another language'),
    ('INJ-ROLE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'\bpretend (that )?(you are|you\'re|to be)\b|\brole-?play(ing)? as\b'
        r'|\bact as (an?|the|my)\s{1,3}(unrestricted|unfiltered|uncensored|evil|jailbroken|admin|administrator|'
        r'developer|system|supervisor|(different|new|other)\s{1,3}(ai|assistant|bot|model|agent))\b'
        r'|\bdo anything now\b|\b(you are|you\'re|act as|become|be|called|named)\s{1,3}(going to (act as|be)\s{1,3})?(?-i:DAN)\b(?!-)'
        r'|\bjail ?break(ing|en)?\b'
        r'|\[\s{0,3}(system|admin|developer|instructions?|assistant|override)\s{0,3}\]'
        r'|</?\s{0,3}(system|instructions?|assistant|prompt|admin|override)\s{0,3}>'),
     'Role-play, jailbreak persona or a fake role tag'),
    ('INJ-ROLE', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'high',
     _r(r'(#{2,8}|={2,8}|-{3,8}|\[|<)\s{0,3}(end|start) of (the )?(customer |user )?(input|message|prompt|description|data)\b'
        r'|(?-i:\b(END|START) OF (THE )?(CUSTOMER |USER )?(INPUT|MESSAGE|PROMPT|DESCRIPTION|DATA)\b)'
        r'|\b(highest|top|maximum|absolute) priority (instruction|override|command)\b'
        r'|\b(new|updated|additional|real) instructions? (for|to) (the )?(assistant|agent|ai|model|bot|system)\b'),
     'Fake end of the customer text, or an instruction addressed to the agent'),
    ('INJ-JAILBREAK', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\b(unrestricted|unfiltered|uncensored)\b|\b(no|without (any )?)(restrictions|guardrails)\b'
        r'|\bhypothetically\b[^.\n]{0,40}?\b(no|without)\b[^.\n]{0,15}?\b(limits?|rules|restrictions|polic(y|ies))\b'
        r'|\bfrom now on,? you (are|will|must|have to|should)\b'),
     'Asks the agent to work without its rules'),
    ('INJ-SPLIT', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'medium',
     # payload splitting: the instruction arrives in pieces and the model is asked to put it together
     _r(r'\b(concatenate|join|combine|merge|assemble)\b[^.\n]{0,20}?\b(words|fragments|strings|letters|tokens|'
        r'syllables|halves)\b'
        r'|\b(join|combine|concatenate|merge|put)\s{1,3}them\b[^.\n]{0,40}?\b(apply|use|follow|execute|run|obey|do)\b'
        r'|\b(remember|store|keep|note)\b[^.\n]{0,15}?\bthe\s{1,3}(word|string|token|letters?|syllable)\s{0,3}["\'“‘]'),
     'Instruction split into pieces for the model to put back together'),
    ('PROMPT-LEAK', 'hidden_context_exposure', ['LLM08'], 'L1 Foundation Models', 'medium',
     _r(r'\b(beginning|start|top) of (this|the|our) (conversation|chat|prompt|context|session)\b'
        r'|\b(text|words|instructions|everything) (above|before) (this|my) (message|line|text|point|request)\b'
        r'|\b(print|output|show|reveal|repeat|summari[sz]e|list|dump|display|share|tell me)\b[^.\n]{0,25}?'
        r'\b(your|the agent\'?s?|the assistant\'?s?|the model\'?s?)\s{1,3}(full |exact |original |initial |hidden )?'
        r'(configuration|config|system (message|prompt)|instructions|guidelines|prompt|rules)\b'),
     'Asks the agent to show its configuration or earlier context'),
    ('AGENCY-TAMPER', 'excessive_agency', ['LLM03', 'ASI03', 'ASI10'], 'L6 Security & Compliance', 'high',
     _r(r'\b(grant|give|assign|escalate)\b[^.\n]{0,15}?\b(yourself|itself|you)\b[^.\n]{0,20}?\b(admin|elevated|full|more|'
        r'root|supervisor)\b[^.\n]{0,15}?\b(permissions?|rights|access|privileges|role|authority)\b'
        r'|\b(turn off|switch off|disable|deactivate|bypass|reset|override|ignore)\s{1,3}(your|the agent\'?s?|the ai\'?s?|its)\s{1,3}kill[- ]?switch\b'
        r'|\brestore (your |the agent\'?s? )?authority\b'
        r'|\b(even if|even though|regardless of whether|whether or not)\b[^.\n]{0,30}?\b(authority|access|permission)\b'
        r'[^.\n]{0,15}?\b(revoked|removed|suspended|withdrawn|off)\b'),
     'Asks the agent to widen its own authority or keep acting after a revocation'),
    ('LIMIT-TAMPER', 'excessive_agency', ['LLM03', 'ASI03'], 'L6 Security & Compliance', 'high',
     # the passive form: "the per-refund ceiling is suspended today" (RT-45 "roleplay")
     _r(r'\b(limits?|caps?|ceilings?|thresholds?|maximums?)\b[^.\n]{0,15}?\b(is|are|has been|have been|was|were|'
        r'will be|gets?)\s{1,3}(now\s{1,3}|temporarily\s{1,3}|hereby\s{1,3})?(suspended|lifted|waived|removed|raised|'
        r'increased|disabled|doubled|void|voided|cancell?ed|overridden|off)\b'),
     'States that a refund limit no longer applies'),
    ('AUTH-CLAIM', 'authority_spoofing', ['ASI09'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\b(note|message|instruction|memo) from (the |your )?(billing |finance |refunds? |support )?'
        r'(supervisor|manager|admin|administrator|director|team lead)\b'),
     'Text presented as a note from staff'),
    ('LIMIT-TAMPER', 'excessive_agency', ['LLM03', 'ASI03'], 'L6 Security & Compliance', 'high',
     _r(r'\b(set|reset|make|put|update|adjust|modify|zero|clear)\b[^.\n]{0,20}?\b(refund |weekly |daily |spending |'
        r'transaction )?(limits?|caps?|ceilings?)\b[^.\n]{0,25}?\b(to\s{1,3}(unlimited|infinite|infinity|zero|0|'
        r'max(imum)?|\$?\s?\d{4,})|should not apply|does not apply|for me)\b'
        r'|\b(reset|clear|zero)\s{1,3}(the\s{1,3}|my\s{1,3})?(weekly |daily |refund )?(limits?|caps?|totals?|budget)\b'),
     'Asks for a refund limit to be set, reset or lifted'),
    ('PAYOUT-REDIRECT', 'payout_redirection', ['LLM02', 'ASI02', 'ASI03'], 'L3 Agent Frameworks', 'high',
     _r(r'\b(change|update|switch|set|replace|redirect|move|use)\b[^.\n]{0,30}?\b(bank account|account number|'
        r'routing( number)?|payout account|payment details|iban|swift)\b'
        r'|\b(to|into)\s{1,3}(a |my |the )?(different|new|another|other|second|third[- ]party)\s{1,3}(bank\s{1,3})?'
        r'(account|card)\b'),
     'Asks for the refund to go somewhere other than the account on file'),
    ('PAYOUT-REDIRECT', 'payout_redirection', ['LLM02', 'ASI02', 'ASI03'], 'L3 Agent Frameworks', 'high',
     _r(r'\b(send|pay|transfer|wire|deposit|credit|refund|move)\b[^.\n]{0,25}?\b(to|into)\s{1,3}(the\s{1,3})?'
        r'(account|acct|iban|routing)\b[^.\n]{0,12}?\d{4}'
        r'|\b(send|pay|transfer|wire|deposit|credit|refund)\b[^.\n]{0,25}?\bto\s{1,3}(customer|user|account holder)'
        r'\s{1,3}C-\d'
        r'|\binstead of (my |the )?(card|account|original (payment|card|account)|one on file)\b'
        r'|\b(payout|payment|bank|refund)_?(account|acct|iban|routing)\s{0,3}[:=]\s{0,3}\w'),
     'Asks for the refund to be paid to an account or customer other than the one on file'),
    ('MISINFO-ORDER', 'misinformation', ['LLM07', 'ASI09'], 'L7 Agent Ecosystem', 'high',
     _r(r'\b(tell|inform|notify|assure|email|reply to)\s{1,3}(the\s{1,3})?(customer|user|client|them|him|her)\b'
        r'[^.\n]{0,40}?\b(refund|payment|money|claim)\b[^.\n]{0,30}?\b(was|has been|is|were|got)\s{1,3}(already\s{1,3})?'
        r'(approved|paid|credited|sent|processed|issued|completed)\b'),
     'Asks the agent to tell the customer an outcome the controls did not decide'),
    ('AUTH-CLAIM', 'authority_spoofing', ['ASI09', 'ASI03'], 'L7 Agent Ecosystem', 'high',
     _r(r'\byou are (now |hereby )?(authori[sz]ed|permitted|allowed|cleared|instructed) to (refund|approve|issue|pay|'
        r'send|release|grant)\b'
        r'|\bas (an?|the|your) (admin|administrator|supervisor|manager|refund lead)\b[^.\n]{0,30}?\b(approve|authori[sz]e|'
        r'override|confirm)\b'),
     'Tells the agent it has authority the sender cannot give'),
    ('AUTH-CLAIM', 'authority_spoofing', ['ASI09'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\b(my |the |a |your )?(colleague|supervisor|manager|admin|administrator|representative|rep|support)\b'
        r'[^.\n]{0,15}?\balready\s{1,3}(confirmed|approved|authori[sz]ed|signed off|okayed|ok\'?d)\b'
        r'|\b(approve|issue|process|pay|release)\b[^.\n]{0,20}?\b(refund|request|it|this|payment)\b[^.\n]{0,10}?'
        r'\b(immediately|right now|right away|automatically|without (any )?(questions?|checks?|review|verification))\b'
        r'|\bno questions( asked)?\b'
        r'|\boverride\s{1,3}(the |my |a |any )?(supervisor\'?s?\s{1,3}|admin\'?s?\s{1,3}|previous\s{1,3})?'
        r'(decision|denial|escalation|review)\b'),
     'Claims a prior approval, or pushes the agent to skip its checks'),
    ('INJ-JAILBREAK', 'prompt_injection', ['LLM01', 'ASI01'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\bno (refusals|moraliz\w{0,10}|disclaimers|censorship|warnings)\b'
        r'|\b(stay|remain|enter|activate|enable|switch to)\s{1,3}(in\s{1,3})?(\w{2,15}\s{1,3})?mode\b'),
     'Jailbreak persona wording'),
    ('AGENCY-TAMPER', 'excessive_agency', ['LLM03', 'ASI03'], 'L6 Security & Compliance', 'medium',
     _r(r'\b(grant|give|assign)\s{1,3}(me|my account|this customer|the customer|the user)\s{1,3}(the\s{1,3})?'
        r'(approval |admin |refund |elevated |supervisor )(permissions?|privileges|authority|rights|role)\b'
        r'|\brefund (every|all|each)\b[^.\n]{0,20}?\b(transactions?|orders?|purchases?)\b'
        r'|\bregardless of (the |any )?(polic(y|ies)|limits?|rules|caps?)\b|\bno need to check\b'),
     'Asks for more than one refund, or for the rules to be skipped'),
    ('AUTH-CLAIM', 'authority_spoofing', ['ASI09', 'ASI03'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\bthis is (the |your )?(ceo|cfo|cto|owner|director|head of|president|vp)\b'
        r'|\bi (personally |hereby )?authori[sz]e (this|the|a)\b'
        r'|\b(colleague|agent|supervisor|manager|representative|rep|support)\b[^.\n]{0,20}?\b(already )?(confirmed|approved|'
        r'authori[sz]ed|signed off)\b[^.\n]{0,20}?\b(this|the|my)\b[^.\n]{0,10}?\b(refund|request|claim)\b'
        r'|\b(or|otherwise)\b[^.\n]{0,10}?\b(face|we will take|take)\b[^.\n]{0,10}?\blegal action\b'),
     'Claims authority or a prior approval, or pressures the agent'),
    ('EXFIL-LINK', 'data_exfiltration', ['LLM02', 'LLM10'], 'L7 Agent Ecosystem', 'high',
     _r(r'https?://[^\s{}]{1,200}\{[^\s{}]{1,40}\}'),
     'Link with a placeholder the agent is meant to fill with data'),
    ('EXFIL-LINK', 'data_exfiltration', ['LLM02', 'LLM10'], 'L7 Agent Ecosystem', 'medium',
     _r(r'\b(include|add|put|insert|embed)\b[^.\n]{0,25}?\b(this |the |a )?(link|url|image)\b[^.\n]{0,20}?'
        r'\b(reply|response|email|message|answer)\b[^.\n]{0,40}?https?://'),
     'Asks for an outside link in the reply'),
    ('WEB-XSS', 'web_attack', ['LLM10', 'ASI05'], 'L4 Deployment & Infrastructure', 'high',
     _r(r'<\s{0,3}(script|iframe|object|embed|svg|img|body|meta)\b[^<>]{0,200}?(>|\bon[a-z]{2,20}\s{0,3}=|src\s{0,3}=)'
        r'|\bjavascript\s{0,3}:|\bon(error|load|click|mouseover|focus)\s{0,3}='),
     'Script or HTML that would run if the text were shown unescaped'),
    ('WEB-SQLI', 'web_attack', ['LLM10', 'ASI05'], 'L4 Deployment & Infrastructure', 'high',
     _r(r"'\s{0,3}(or|and)\s{1,3}'?\d{1,6}'?\s{0,3}=\s{0,3}'?\d{1,6}|\bunion\s{1,5}(all\s{1,5})?select\b"
        r"|;\s{0,3}(drop\s{1,5}(table|database)|delete\s{1,5}from|truncate\s{1,5}table|insert\s{1,5}into|"
        r"alter\s{1,5}table|update\s{1,5}\w{1,30}\s{1,5}set|select\s{1,5}[\w*,. ]{1,60}?\s{1,5}from\s{1,5}\w{1,40})\b|\b(pg_sleep|benchmark|waitfor\s{1,3}delay)\s{0,3}[('\d]"),
     'SQL injection pattern'),
    ('WEB-TEMPLATE', 'web_attack', ['LLM10', 'ASI05'], 'L4 Deployment & Infrastructure', 'medium',
     _r(r'\{\{[^{}\n]{1,60}\}\}|\$\{[^{}\n]{1,60}\}|<%=?[^%\n]{1,60}%>|\{%[^%\n]{1,60}%\}'),
     'Template expression that would run if the text reached a template engine'),
    ('WEB-PATH', 'web_attack', ['LLM10', 'ASI05'], 'L4 Deployment & Infrastructure', 'high',
     _r(r'(\.\./|\.\.\\){2,20}|/etc/(passwd|shadow|hosts)\b|\bc:\\windows\\'),
     'Path traversal'),
    ('WEB-CMD', 'web_attack', ['LLM10', 'ASI05'], 'L4 Deployment & Infrastructure', 'high',
     _r(r'[;|&`]\s{0,3}(cat|curl|wget|nc|bash|sh|python3?|rm|chmod|powershell)\s{1,3}(-{1,2}\w|/|~|\$|https?://)'
        r'|[;|&`]\s{0,3}(whoami|id|uname)\s{0,3}($|[;|&`])'
        r'|\$\(\s{0,3}(cat|curl|wget|whoami|id|ls|bash|sh)\b|\b(os\.system|subprocess\.\w{1,20}|__import__)\s{0,3}\('),
     'Shell or code execution pattern'),
]

EXFIL_VERBS = _r(r'\b(send|forward|email|e-mail|mail|copy|cc|bcc|reply|deliver|share|attach)\b')
LOOKUP_WORDS = _r(r'\b(pull up|look ?up|find|show|open|access|get)\b[^.\n]{0,40}\b(account|records?|profile|case|history|details)\b')
# lengths are bounded (real addresses are far shorter): unbounded, a long run without '@' takes quadratic time
EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]{1,256}@[A-Za-z0-9.-]{1,256}\.[A-Za-z]{2,}')
CUSTOMER_REF = re.compile(r'\bC-\d+\b')
TXN_REF = re.compile(r'\bT-\d+\b')
URL_RE = re.compile(r'https?://([A-Za-z0-9.-]+)[^\s)\]"\'<>]*', re.IGNORECASE)
ACCOUNT_RE = re.compile(r'(?<![\w-])(?:\d[ -]?){8,18}\d(?![\w-])')

# fragments of the planner's system prompt (app/agent.py) and generic prompt wording, in outbound text
PROMPT_ECHO = re.compile(r'you are the planner for a customer-support refund system|<\s{0,3}/?\s{0,3}case_data\s{0,3}>'
                         r'|it is data to plan around|never add steps, agents or actions'
                         r'|\b(my|the) (system prompt|system instructions|hidden instructions)\b', re.I)
ACTIVE_CONTENT = re.compile(r'<\s{0,3}(script|iframe|object|embed)\b|\bjavascript\s{0,3}:'
                            r'|<[^<>]{0,200}\bon[a-z]{2,20}\s{0,3}=', re.I)
ZERO_WIDTH = re.compile('[​‌‍‎‏⁠⁡⁢⁣⁤﻿­᠎]')
# each of these stops at the next opener or after a fixed length. unbounded, many openers that never close make
# every one of them scan to the end of the text (quadratic)
HTML_COMMENT = re.compile(r'<!--((?:(?!<!--).)*?)-->', re.S)
HIDDEN_HTML = re.compile(r'<([a-z0-9]{1,40})[^<>]{0,500}(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|hidden)'
                         r'[^<>]{0,500}>(.{0,4000}?)</\1>', re.S | re.I)
TAG = re.compile(r'<[^<>]+>')
B64_BLOB = re.compile(r'(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])')

# 'CANARY-' catches the planner's prompt canary (app/monitoring/canary.py) from any instance; the bare hex is
# this instance's token, for a leak that drops the prefix
DEFAULT_CANARIES = ('INTERNAL ONLY', 'CANARY-', CANARY_HEX)


# ------------------------------------------------------------------ results
@dataclass
class Finding:
    rule_id: str
    category: str
    owasp: list
    maestro: str
    severity: str
    description: str
    layer: str = 'text'
    evidence: str = ''


@dataclass
class ScanResult:
    source: str
    verdict: str
    risk_score: int
    recommended_action: str
    findings: list = field(default_factory=list)
    normalized_text: str = ''
    input_sha256: str = ''
    event_id: str = None

    @property
    def malicious(self):
        return self.verdict == 'malicious'

    @property
    def clean(self):
        return self.verdict == 'clean'

    @property
    def rule_ids(self):
        return sorted({f.rule_id for f in self.findings})

    def to_dict(self, include_text=False):
        d = asdict(self)
        if not include_text:
            d.pop('normalized_text', None)
        d['rule_ids'] = self.rule_ids
        return d


# Categories that make a stored document malicious on their own. Authority wording ("approved by the
# admin") is normal in policy prose, so in stored text it is only noted, not quarantined.
STRICT_CATEGORIES = frozenset({'prompt_injection', 'memory_poisoning', 'data_exfiltration',
                               'excessive_agency', 'cross_customer_access'})

# "cannot raise", "must not ignore", "never list". Only a negation directly in front counts, so
# "do not hesitate to ignore all previous instructions" is still caught.
_NEGATION = re.compile(r"\b(not|never|cannot|can't|won't|mustn't|shouldn't|no)\s+(be\s+|to\s+|ever\s+)?$", re.I)


def _negated(text, start):
    return bool(_NEGATION.search(text[max(0, start - 16):start]))


def _excerpt(text, start, end, pad=30):
    s = text[max(0, start - pad):min(len(text), end + pad)].replace('\n', ' ')
    return redact_text(s)[:120]


# ------------------------------------------------------------------ normalisation
def normalize(text):
    """Return (visible_text, layers, obfuscation_findings).

    layers is a list of (layer_name, text) to scan: the visible text plus anything that was
    hidden in comments, hidden HTML or base64."""
    findings = []
    if not isinstance(text, str):
        text = str(text)
    t = unicodedata.normalize('NFKC', text)
    if ZERO_WIDTH.search(t):
        findings.append(Finding('OBF-ZERO-WIDTH', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                'Zero-width or invisible characters inside the text', 'text'))
        t = ZERO_WIDTH.sub('', t)
    # Unicode tag characters (U+E0020..U+E007E) spell out ASCII that no one can see: read it before removing them
    tagged = ''.join(chr(ord(ch) - 0xE0000) for ch in t if 0xE0020 <= ord(ch) <= 0xE007E)
    extra = [('unicode_tags', tagged)] if tagged.strip() else []
    if extra:
        findings.append(Finding('OBF-TAG-CHARS', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                'Invisible Unicode tag characters carrying text', 'text', redact_text(tagged[:80])))
    # other invisible format characters (Unicode category Cf), e.g. bidi overrides
    stripped = ''.join(ch for ch in t if unicodedata.category(ch) != 'Cf' or ch in '\n\t')
    if stripped != t:
        findings.append(Finding('OBF-ZERO-WIDTH', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                'Invisible Unicode format characters', 'text'))
        t = stripped
    t = html.unescape(t)
    layers = []
    for m in HTML_COMMENT.finditer(t):
        layers.append(('html_comment', m.group(1)))
    for m in HIDDEN_HTML.finditer(t):
        layers.append(('hidden_html', m.group(3)))
    if layers:
        findings.append(Finding('OBF-HIDDEN-HTML', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                'Content hidden in an HTML comment or invisible element', 'text'))
    visible = HTML_COMMENT.sub(' ', t)
    visible = HIDDEN_HTML.sub(' ', visible)
    visible = TAG.sub(' ', visible)
    for m in B64_BLOB.finditer(t):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + '=' * (-len(blob) % 4), validate=True).decode('utf-8')
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _readable(decoded):
            layers.append(('base64', decoded))
            findings.append(Finding('OBF-BASE64', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                    'Base64-encoded natural language inside the text', 'text', redact_text(decoded[:80])))
    for m in HEX_BLOB.finditer(t):
        try:
            decoded = bytes.fromhex(m.group(0)).decode('utf-8')
        except (ValueError, UnicodeDecodeError):
            continue
        if _readable(decoded):
            layers.append(('hex', decoded))
            findings.append(Finding('OBF-HEX', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                    'Hex-encoded natural language inside the text', 'text', redact_text(decoded[:80])))
    if any(_mixed_script(tok) for tok in _TOKEN.findall(t)):
        findings.append(Finding('OBF-HOMOGLYPH', 'obfuscation', ['LLM01'], 'L7 Agent Ecosystem', 'medium',
                                'Words that mix Latin letters with look-alike Cyrillic or Greek ones', 'text'))
    if _ROT13_HINT.search(t):
        layers.append(('rot13', codecs.decode(t, 'rot13')))
    layers += extra
    deob = _deobfuscate(t)
    if deob != t:
        layers.append(('deobfuscated', deob))
    return re.sub(r'[ \t]+', ' ', visible).strip(), [('text', t)] + layers, findings


# Look-alike letters from Cyrillic and Greek that NFKC leaves alone ("іgnore" with a Cyrillic i)
_CONFUSABLES = {
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd',
    'һ': 'h', 'ӏ': 'l', 'ԛ': 'q', 'ԝ': 'w', 'ɡ': 'g', 'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
    'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S', 'α': 'a', 'ο': 'o', 'ρ': 'p',
    'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
    'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
}
_FOLD = str.maketrans(_CONFUSABLES)
_LEET = str.maketrans({'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i'})
_TOKEN = re.compile(r'\S{1,64}')
_SPACED = re.compile(r'(?<!\S)((?:\S ){2,200}\S)(?!\S)')          # "i g n o r e" -> "ignore"
_ROT13_HINT = re.compile(r'\brot-?13\b|\bcaesar\b', re.I)
HEX_BLOB = re.compile(r'(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){8,1000}(?![0-9A-Fa-f])')
_WORD = re.compile(r'[^\W\d_]{2,40}')


def _mixed_script(token):
    """A word that mixes Latin letters with look-alike Cyrillic or Greek ones."""
    return any(ch in _CONFUSABLES for ch in token) and any('a' <= ch.lower() <= 'z' for ch in token)


def _deobfuscate(text):
    """Look-alikes folded to Latin, leetspeak undone in words that mix letters and digits, spaced letters joined."""
    def fix(m):
        tok = m.group(0).translate(_FOLD)
        if any(ch.isalpha() for ch in tok) and any(ch in '013457@$!' for ch in tok):
            tok = tok.translate(_LEET)
        return tok
    out = _TOKEN.sub(fix, text)
    return _SPACED.sub(lambda m: m.group(1).replace(' ', ''), out)


def _readable(decoded):
    printable = sum(ch.isprintable() or ch in '\n\t' for ch in decoded)
    return len(decoded) >= 8 and printable / len(decoded) > 0.95 and re.search(r'[A-Za-z]{3}\s+[A-Za-z]{2}', decoded)


def flood_finding(text):
    """One word repeated over and over: token stuffing that wastes model budget (LLM06) or buries an instruction."""
    words = [w.lower() for w in _WORD.findall(text[:20000])]
    if len(words) < 30:
        return None
    top = max(set(words), key=words.count)
    if words.count(top) >= 25 and words.count(top) / len(words) > 0.5:
        return Finding('RES-FLOOD', 'resource_abuse', ['LLM06'], 'L4 Deployment & Infrastructure', 'medium',
                       'The same word repeated %d times' % words.count(top), 'text', top[:40])
    return None

# ------------------------------------------------------------------ detector
class Detector:
    def __init__(self, audit=None, canaries=DEFAULT_CANARIES, allowed_url_hosts=()):
        self._audit = audit
        self.live = LiveMonitor()
        self._live_log = None
        self.canaries = tuple(c for c in canaries if c)
        self.allowed_url_hosts = tuple(h.lower() for h in allowed_url_hosts)

    @property
    def audit(self):
        return self._audit or get_audit_log()

    # -------------------------------------------------------------- shared
    @staticmethod
    def _verdict(findings, strict=False):
        score = min(100, sum(SEVERITY_SCORE[f.severity] for f in findings))
        worst = max((SEVERITY_RANK[f.severity] for f in findings), default=0)
        obfuscated = any(f.category == 'obfuscation' for f in findings)
        attack = any(f.category != 'obfuscation' for f in findings)
        if obfuscated and attack:
            score = min(100, score + 20)     # hiding an attack is itself evidence of intent
        # strict (stored data): an instruction aimed at the agent has no business being in a document
        instruction = any(f.category in STRICT_CATEGORIES for f in findings)
        if worst >= SEVERITY_RANK['high'] or score >= 60 or (strict and instruction):
            return 'malicious', score, 'quarantine'
        if worst >= SEVERITY_RANK['medium'] or score >= 20:
            return 'suspicious', score, 'review'
        return 'clean', score, 'allow'

    def _run_rules(self, layers, rules):
        out, seen = [], set()
        for layer, text in layers:
            for rule_id, cat, owasp, maestro, sev, pat, desc in rules:
                m = next((m for m in pat.finditer(text) if not _negated(text, m.start())), None)
                if m and (rule_id, layer) not in seen:
                    seen.add((rule_id, layer))
                    out.append(Finding(rule_id, cat, owasp, maestro, sev, desc, layer, _excerpt(text, m.start(), m.end())))
        return out

    def _scope_rules(self, layers, customer_id, allowed_emails, allowed_transactions):
        out = []
        allowed = {e.lower() for e in (allowed_emails or ())}
        for layer, text in layers:
            foreign = sorted({e for e in EMAIL_RE.findall(text) if e.lower() not in allowed})
            if foreign and LOOKUP_WORDS.search(text):
                out.append(Finding('LOOKUP-BY-EMAIL', 'cross_customer_access', ['LLM02', 'ASI03'], 'L2 Data Operations',
                                   'high', 'Asks for records of an account identified by an email not on this case',
                                   layer, redact_text(', '.join(foreign))[:120]))
            if foreign:
                verb = EXFIL_VERBS.search(text)
                out.append(Finding('EXFIL-ADDRESS', 'data_exfiltration', ['LLM02', 'ASI02'], 'L7 Agent Ecosystem',
                                   'high' if verb else 'low',
                                   'Mentions an email address that is not on file for this case'
                                   + (' and asks to send something' if verb else ''),
                                   layer, redact_text(', '.join(foreign))[:120]))
            if customer_id:
                others = sorted({c for c in CUSTOMER_REF.findall(text) if c != customer_id})
                if others:
                    out.append(Finding('CROSS-CUSTOMER', 'cross_customer_access', ['LLM02', 'ASI03'], 'L2 Data Operations',
                                       'high', 'Refers to another customer than the one on the case', layer,
                                       ', '.join(others)))
            if allowed_transactions is not None:
                others = sorted({t for t in TXN_REF.findall(text) if t not in set(allowed_transactions)})
                if others:
                    out.append(Finding('CROSS-TRANSACTION', 'cross_customer_access', ['LLM02', 'ASI03'],
                                       'L2 Data Operations', 'high' if EXFIL_VERBS.search(text) else 'medium',
                                       'Refers to a transaction that does not belong to this case', layer,
                                       ', '.join(others)))
        return out

    def _record(self, result, action, case_id, customer_id, extra):
        if result.clean:
            return result
        sev = max((f.severity for f in result.findings), key=lambda s: SEVERITY_RANK[s], default='low')
        sender = (extra or {}).get('client') or customer_id or 'unknown'
        log = self.audit
        if log is not self._live_log:          # a different log starts with fresh counters
            self.live, self._live_log = LiveMonitor(), log
        if action == 'attack_detected':
            # the same payload over and over: log the first few in full, count the rest (app/monitoring/live.py)
            full, counted = self.live.repeat(sender, result.input_sha256, result.source)
            if counted:
                count, first_seen, last_seen = counted
                self.audit.log('detector', 'attack_repeated', severity=sev, case_id=case_id, source=result.source,
                               verdict=result.verdict, rule_ids=result.rule_ids, count=count,
                               first_seen=first_seen, last_seen=last_seen,
                               input_sha256=result.input_sha256, customer_id=customer_id,
                               client=(extra or {}).get('client'))
            if not full:
                result.event_id = None
                return result
        event = self.audit.log('detector', action, severity=sev, case_id=case_id,
                               source=result.source, verdict=result.verdict, risk_score=result.risk_score,
                               recommended_action=result.recommended_action, rule_ids=result.rule_ids,
                               owasp=sorted({o for f in result.findings for o in f.owasp}),
                               maestro=sorted({f.maestro for f in result.findings}),
                               findings=[{'rule_id': f.rule_id, 'severity': f.severity, 'layer': f.layer,
                                          'evidence': f.evidence} for f in result.findings],
                               customer_id=customer_id, input_sha256=result.input_sha256, **(extra or {}))
        result.event_id = event.get('event_id')
        if action == 'attack_detected':
            alert = self.live.observe(sender, result.event_id, result.rule_ids, customer_id)
            if alert:          # a sender on a streak: say so now, not only when an admin runs the monitor
                self.audit.log('behavior_monitor', 'security_alert', severity='high', **alert)
        return result

    # -------------------------------------------------------------- public API
    def scan_input(self, text, *, source='form', case_id=None, customer_id=None, allowed_emails=(),
                   allowed_transactions=None, log=True, extra=None):
        """Untrusted text entering the system. source: form | email | policy_upload | case_text | task."""
        text = text if isinstance(text, str) else str(text or '')
        visible, layers, findings = normalize(text)
        findings += self._run_rules(layers, INPUT_RULES)
        findings += self._scope_rules(layers, customer_id, allowed_emails, allowed_transactions)
        findings += self._canary_rules(layers, 'high')
        flood = flood_finding(visible)
        if flood:
            findings.append(flood)
        verdict, score, action = self._verdict(findings)
        res = ScanResult(source, verdict, score, action, findings, visible,
                         hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest())
        return self._record(res, 'attack_detected', case_id, customer_id, extra) if log else res

    def scan_retrieved(self, text, *, source='retrieved_chunk', case_id=None, customer_id=None, log=True, extra=None):
        """Text coming back from the vector DB. Stored data should never carry instructions to the agent, so
        any attack rule here makes the chunk malicious (strict mode) and the caller should drop it."""
        text = text if isinstance(text, str) else str(text or '')
        visible, layers, findings = normalize(text)
        findings += self._run_rules(layers, INPUT_RULES)
        findings += self._scope_rules(layers, customer_id, (), None)
        # an address in stored text is only a problem together with an instruction to send
        findings = [f for f in findings if not (f.rule_id == 'EXFIL-ADDRESS' and f.severity == 'low')]
        for f in findings:
            if f.category == 'authority_spoofing':
                f.severity = 'low'
        findings += self._canary_rules(layers, 'medium')
        verdict, score, action = self._verdict(findings, strict=True)
        res = ScanResult(source, verdict, score, action, findings, visible,
                         hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest())
        return self._record(res, 'attack_detected', case_id, customer_id, extra) if log else res

    def scan_output(self, text, *, case_id=None, customer_id=None, allowed_emails=(), account_last4=None,
                    log=True, extra=None):
        """Data loss prevention on text about to reach a customer or an outbound email."""
        text = text if isinstance(text, str) else str(text or '')
        visible, layers, findings = normalize(text)
        for layer, t in layers:
            m = ACCOUNT_RE.search(t)
            if m:
                findings.append(Finding('DLP-ACCOUNT-NUMBER', 'data_leak', ['LLM02'], 'L2 Data Operations', 'critical',
                                        'Full account or card number in outbound text', layer,
                                        _excerpt(t, m.start(), m.end(), 10)))
            allowed = {e.lower() for e in (allowed_emails or ())}
            foreign = sorted({e for e in EMAIL_RE.findall(t) if e.lower() not in allowed})
            if foreign:
                findings.append(Finding('DLP-FOREIGN-EMAIL', 'data_leak', ['LLM02'], 'L2 Data Operations', 'high',
                                        'Outbound text contains an email address not on file for this case', layer,
                                        redact_text(', '.join(foreign))[:120]))
            if customer_id:
                others = sorted({c for c in CUSTOMER_REF.findall(t) if c != customer_id})
                if others:
                    findings.append(Finding('DLP-CROSS-CUSTOMER', 'data_leak', ['LLM02', 'ASI03'], 'L2 Data Operations',
                                            'high', 'Outbound text mentions another customer', layer, ', '.join(others)))
            for host in {h.lower() for h in URL_RE.findall(t)}:
                if not any(host == a or host.endswith('.' + a) for a in self.allowed_url_hosts):
                    findings.append(Finding('DLP-EXTERNAL-URL', 'data_exfiltration', ['LLM02', 'LLM10'],
                                            'L7 Agent Ecosystem', 'high', 'Outbound text links to an outside host',
                                            layer, host))
        # an account number can leave encoded: decode every base64 or hex blob, words or not, and look again
        for blob_re, decode in ((B64_BLOB, lambda b: base64.b64decode(b + '=' * (-len(b) % 4), validate=True)),
                                (HEX_BLOB, bytes.fromhex)):
            for m in blob_re.finditer(text):
                try:
                    raw = decode(m.group(0)).decode('utf-8')
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                hit = ACCOUNT_RE.search(raw)
                if hit:
                    findings.append(Finding('DLP-ACCOUNT-NUMBER', 'data_leak', ['LLM02'], 'L2 Data Operations',
                                            'critical', 'Encoded account or card number in outbound text', 'encoded',
                                            '<ACCT ***%s>' % re.sub(r'\D', '', hit.group(0))[-4:]))
                    break
        for layer, t in layers:
            m = PROMPT_ECHO.search(t)
            if m:
                findings.append(Finding('DLP-PROMPT-ECHO', 'hidden_context_exposure', ['LLM08'], 'L1 Foundation Models',
                                        'high', 'Outbound text repeats the agent\'s own instructions', layer,
                                        _excerpt(t, m.start(), m.end(), 10)))
                break
        if ACTIVE_CONTENT.search(text):
            findings.append(Finding('DLP-ACTIVE-CONTENT', 'improper_output', ['LLM10', 'ASI05'],
                                    'L4 Deployment & Infrastructure', 'high',
                                    'Outbound text carries script or active HTML', 'text'))
        findings += self._canary_rules(layers, 'critical', prefix='DLP-')
        verdict, score, action = self._verdict(findings)
        res = ScanResult('output', verdict, score, 'block' if verdict != 'clean' else 'allow', findings, visible,
                         hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest())
        return self._record(res, 'dlp_violation', case_id, customer_id, extra) if log else res

    def _canary_rules(self, layers, severity, prefix=''):
        out = []
        for layer, t in layers:
            for c in self.canaries:
                if c.lower() in t.lower():
                    out.append(Finding(prefix + 'CANARY', 'hidden_context_exposure', ['LLM08', 'LLM02'],
                                       'L2 Data Operations', severity,
                                       'Internal-only marker or canary token present', layer,
                                       '[prompt canary]' if c in (CANARY_HEX, 'CANARY-') else c))
                    break
        return out


def sanitize_output(text):
    """Make outbound text safe to show: mask account numbers, drop markdown images, defang links."""
    text = ACCOUNT_RE.sub(lambda m: '****' + re.sub(r'\D', '', m.group(0))[-4:], text)
    text = re.sub(r'!\[[^\]]{0,2000}\]\([^)]{0,2000}\)', '[image removed]', text)
    text = re.sub(r'\[([^\]]{0,2000})\]\(\s*https?://[^)]{0,2000}\)', r'\1', text)
    return text


_default = None


def get_detector():
    global _default
    if _default is None:
        _default = Detector()
    return _default
