import re
import unicodedata
from typing import Any, Dict, List, Set, Tuple

class CompilationFailed(Exception):
    pass

REASON_PHRASES = [
    ("as an account takeover", "ACCOUNT_TAKEOVER"),
    ("as mule activity", "MULE_ACTIVITY"),
    ("as a social engineering scam", "SOCIAL_ENGINEERING_SCAM"),
    ("as card testing", "CARD_TESTING"),
    ("as a dormant reactivation", "DORMANT_REACTIVATION"),
    ("with no fraud reason", "NONE"),
]

# Protect quoted strings, parenthetical lists, and internal "or"/"and" phrases
# so top-level logical splitting never breaks a single condition leaf.
PROTECT_PATTERNS = [
    r'"[^"]*"',
    r'\([^()]*\)',
    r'contains any of these(?:,\s*ignoring case)?\s*:\s*[^.;]+',
    r'is (?:one|none) of(?: these)?\s*:\s*[^.;]+',
    r'transfers,\s*MFS cash-outs,\s*card payments or bill payments',
    r'a transfer,\s*MFS cash-out,\s*card payment or bill payment',
    r'transfers or MFS cash-outs',
    r'logins or transfers',
    r'transfers or logins',
    r'missing or null',
    r'-?\d+\s*(?:Taka|minutes|days|times|percent|%)?\s+(?:ago\s+)?or (?:more|less)',
    r'aged 60 or more',
]

def _protect_spans(text: str) -> Tuple[str, Dict[str, str]]:
    tokens: Dict[str, str] = {}
    idx = 0

    for pat in PROTECT_PATTERNS:
        def repl(m):
            nonlocal idx
            key = f"__T{idx}__"
            tokens[key] = m.group(0)
            idx += 1
            return key
        text = re.sub(pat, repl, text, flags=re.IGNORECASE)

    return text, tokens

def _restore_spans(text: str, tokens: Dict[str, str]) -> str:
    # Repeat until fully restored (handles nested placeholders)
    for _ in range(5):
        changed = False
        for k in reversed(list(tokens.keys())):
            if k in text:
                text = text.replace(k, tokens[k])
                changed = True
        if not changed:
            break
    return text

def _parse_outcome_and_condition(text: str) -> Tuple[str, Dict[str, Any], bool]:
    low = text.lower()

    # 1. Stop flag (always present, §1.7)
    if "don't check any further rules" in low or "do not check any further rules" in low:
        stop = True
    elif "keep checking the rest" in low:
        stop = False
    else:
        raise CompilationFailed("Missing stop flag")

    # 2. Freeze flag
    freeze = "freeze the account" in low

    # 3. Decision
    decision = None
    for word, dec in [("approve it", "APPROVE"), ("hold it", "HOLD"), ("decline it", "DECLINE")]:
        if re.search(r'\b' + re.escape(word) + r'\b', low):
            decision = dec
            break
    if decision is None:
        raise CompilationFailed("Missing decision")

    # 4. Reason
    reason = None
    for phrase, rcode in REASON_PHRASES:
        if phrase in low:
            reason = rcode
            break
    if reason is None:
        raise CompilationFailed("Missing reason")

    # 5. Strip trailing stop sentence/clause
    cleaned = re.sub(
        r'(?:,?\s*and\s+|\.\s*(?:Once that matches,\s*|After that,\s*|Then\s+)?)(?:don\'t check any further rules|do not check any further rules|keep checking the rest)\.?\s*$',
        '',
        text.strip(),
        flags=re.IGNORECASE,
    ).strip().rstrip(".")

    # 6. Extract condition clause (supports both "If <cond>, [then] <outcome>" and "<outcome> when/if <cond>")
    m_if_then = re.match(
        r'^(?:If|When)\s+(.+?),\s*(?:then\s+)?(?:approve|hold|decline)\s+it\b.*$',
        cleaned,
        flags=re.IGNORECASE,
    )
    if m_if_then:
        cond_text = m_if_then.group(1).strip()
    else:
        m_out_when = re.match(
            r'^(?:Approve|Hold|Decline)\s+it\b.+?\b(?:when|if)\s+(.+)$',
            cleaned,
            flags=re.IGNORECASE,
        )
        if m_out_when:
            cond_text = m_out_when.group(1).strip()
        else:
            raise CompilationFailed(f"Cannot separate condition from outcome: {text}")

    then_obj: Dict[str, Any] = {"decision": decision, "reason": reason}
    if decision == "DECLINE" and freeze:
        then_obj["freeze"] = True

    return cond_text, then_obj, stop

def _split_top_level(text: str, sep_pattern: str) -> List[str]:
    parts = re.split(sep_pattern, text, flags=re.IGNORECASE)
    return [p.strip().strip(",") for p in parts if p and p.strip().strip(",")]

def _parse_condition_expr(raw_cond: str) -> Dict[str, Any]:
    s = raw_cond.strip().rstrip(".")
    low = s.lower()

    # Empty list/group phrases (§1.7)
    if "all of an empty list of conditions" in low:
        return {"all": []}
    if "any of an empty list of conditions" in low or "one of an empty list of conditions" in low:
        return {"any": []}

    # Negation wrapper: "it is not the case that ..."
    m_not = re.match(r'^it is not the case that\s+(.+)$', s, flags=re.IGNORECASE)
    if m_not:
        return {"not": _parse_condition_expr(m_not.group(1))}

    # Spoken group headers: "three things come together: ..." / "all of these: ..."
    m_all_colon = re.match(
        r'^(?:all of these|all of the following|(?:two|three|four|five|\d+)\s+things(?:\s+come\s+together|\s+happen|\s+are true)?)\s*:\s*(.+)$',
        s,
        flags=re.IGNORECASE,
    )
    if m_all_colon:
        prot, toks = _protect_spans(m_all_colon.group(1))
        items = _split_top_level(prot, r',\s*(?:and\s+)?|\s+and\s+')
        return {"all": [_parse_condition_expr(_restore_spans(it, toks)) for it in items]}

    m_any_colon = re.match(
        r'^(?:any one of these|any of these|any of the following|either of these|at least one of these)\s*:\s*(.+)$',
        s,
        flags=re.IGNORECASE,
    )
    if m_any_colon:
        prot, toks = _protect_spans(m_any_colon.group(1))
        items = _split_top_level(prot, r',\s*(?:or\s+)?|\s+or\s+')
        return {"any": [_parse_condition_expr(_restore_spans(it, toks)) for it in items]}

    prot, toks = _protect_spans(s)

    # Top-level AND chain (keeps "either X or Y" intact as a single child!)
    and_parts = _split_top_level(
        prot,
        r',\s*and\s+(?:on top of (?:both|all|that|those)(?:\s+of\s+those)?\s+)?|\s+and\s+'
    )
    if len(and_parts) > 1:
        cleaned_parts = []
        for idx, p in enumerate(and_parts):
            if idx == 0 and re.match(r'^both\s+', p, flags=re.IGNORECASE):
                p = re.sub(r'^both\s+', '', p, flags=re.IGNORECASE)
            cleaned_parts.append(_parse_condition_expr(_restore_spans(p, toks)))
        return {"all": cleaned_parts}

    # "either X or Y"
    m_either = re.match(r'^either\s+(.+?)\s+or\s+(.+)$', prot, flags=re.IGNORECASE)
    if m_either:
        return {
            "any": [
                _parse_condition_expr(_restore_spans(m_either.group(1), toks)),
                _parse_condition_expr(_restore_spans(m_either.group(2), toks)),
            ]
        }

    # Top-level OR chain
    or_parts = _split_top_level(prot, r',\s*or\s+|\s+or\s+')
    if len(or_parts) > 1:
        return {"any": [_parse_condition_expr(_restore_spans(p, toks)) for p in or_parts]}

    return _parse_leaf(_restore_spans(prot, toks))

def _extract_typed_value(val_str: str) -> Any:
    v = val_str.strip().rstrip(".")
    low = v.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low == "null":
        return None
    m_str = re.search(r'"([^"]*)"', v)
    if m_str:
        return m_str.group(1)
    m_num = re.search(r'-?\d+', v)
    if m_num:
        return int(m_num.group(0))
    # Published enum fallbacks
    ENUM_WORDS = {
        "npsb": "NPSB", "beftn": "BEFTN", "rtgs": "RTGS", "internal": "INTERNAL",
        "student": "STUDENT", "salaried": "SALARIED", "business": "BUSINESS",
        "elderly": "ELDERLY", "expat family": "EXPAT_FAMILY", "general": "GENERAL",
        "online": "ONLINE", "pos": "POS", "point of sale": "POS",
        "fraud": "FRAUD", "legit": "LEGIT",
        "18-25": "18-25", "26-35": "26-35", "36-45": "36-45", "46-59": "46-59", "60+": "60+",
    }
    for k, ev in ENUM_WORDS.items():
        if k in low:
            return ev
    return v

def _extract_list_values(list_str: str) -> List[Any]:
    if "empty list" in list_str.lower():
        return []
    # Prefer quoted strings if present
    quoted = re.findall(r'"([^"]*)"', list_str)
    if quoted and all('"' in part or not part.strip() for part in re.split(r',|\band\b|\bor\b', list_str)):
        return quoted
    prot, toks = _protect_spans(list_str)
    raw_items = re.split(r',\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+', prot)
    out = []
    for item in raw_items:
        restored = _restore_spans(item.strip(), toks)
        if restored:
            out.append(_extract_typed_value(restored))
    return out

def _extract_op_and_value(clause: str) -> Tuple[str, Any]:
    low = clause.lower()

    if "missing or null" in low:
        return "is_missing", None

    m_contains = re.search(r'contains any of these(?:,\s*ignoring case)?\s*:\s*(.+)$', clause, flags=re.IGNORECASE)
    if m_contains:
        return "contains_any", _extract_list_values(m_contains.group(1))

    m_not_in = re.search(r'is none of(?: these)?\s*:?\s*(.+)$', clause, flags=re.IGNORECASE)
    if m_not_in:
        return "not_in", _extract_list_values(m_not_in.group(1))

    m_in = re.search(r'is one of(?: these)?\s*:?\s*(.+)$', clause, flags=re.IGNORECASE)
    if m_in:
        return "in", _extract_list_values(m_in.group(1))

    # Numeric boundaries (§1.7)
    m_gte = re.search(r'(?:(-?\d+)\s*(?:taka|minutes|days|times|percent|%)?\s+or more|at least\s+(-?\d+))', low)
    if m_gte:
        return "gte", int(m_gte.group(1) or m_gte.group(2))

    m_lte = re.search(r'(?:(-?\d+)\s*(?:taka|minutes|days|times|percent|%)?\s+(?:ago\s+)?or less|(?:no more than|at most)\s+(-?\d+))', low)
    if m_lte:
        return "lte", int(m_lte.group(1) or m_lte.group(2))

    m_gt = re.search(r'(?:more than|greater than)\s+(-?\d+)', low)
    if m_gt:
        return "gt", int(m_gt.group(1))

    m_lt = re.search(r'less than\s+(-?\d+)', low)
    if m_lt:
        return "lt", int(m_lt.group(1))

    # Inequality
    m_neq = re.search(r'(?:is not equal to|is something other than|does not equal|is not)\s+(.+)$', clause, flags=re.IGNORECASE)
    if m_neq:
        return "neq", _extract_typed_value(m_neq.group(1))

    # Equality
    m_eq = re.search(r'(?:is equal to|equals|is|was)\s+(.+)$', clause, flags=re.IGNORECASE)
    if m_eq:
        return "eq", _extract_typed_value(m_eq.group(1))

    raise CompilationFailed(f"Cannot parse operator/value in: {clause}")

def _parse_leaf(clause: str) -> Dict[str, Any]:
    low = clause.lower()

    # Built-in boolean shortcuts (§1.7 & §2)
    if "never paid before" in low and "90 minute" not in low:
        return {"fact": "counterparty.is_new", "op": "eq", "value": True}
    if "confirmed" in low and "fraudster" in low:
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": True}
    if ("usual city" in low or "home city" in low or "home district" in low or "home geo" in low) and "is not equal" not in low and "equals" not in low:
        val = False if ("not " in low or "outside" in low or "different" in low) else True
        return {"fact": "txn.geo_is_home", "op": "eq", "value": val}
    if "elderly" in low and "one of" not in low and "none of" not in low:
        return {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"}
    if "aged 60 or more" in low:
        return {"fact": "event.customer.age_band", "op": "eq", "value": "60+"}
    if "sent by rtgs" in low:
        return {"fact": "event.rail", "op": "eq", "value": "RTGS"}
    if "sent by npsb" in low:
        return {"fact": "event.rail", "op": "eq", "value": "NPSB"}
    if "sent by beftn" in low:
        return {"fact": "event.rail", "op": "eq", "value": "BEFTN"}
    if "internal transfer" in low:
        return {"fact": "event.rail", "op": "eq", "value": "INTERNAL"}

    fact = _identify_fact_keyword(low)
    op, val = _extract_op_and_value(clause)
    return {"fact": fact, "op": op, "value": val}

def _identify_fact_keyword(low: str) -> str:
    # --- Features (f.*) ---
    if "sim" in low and "swap" in low:
        return "f.mins_since_sim_swap"
    if "password" in low and "reset" in low:
        if "method" in low or "how" in low:
            return "f.last_reset_method"
        return "f.mins_since_reset"
    if "device change" in low:
        if "new device" in low:
            return "f.new_device"
        return "f.mins_since_device_change"
    if "failed to log in" in low or "failed login" in low or ("login" in low and "false" in low):
        if "same device" in low and "30 minute" in low:
            return "f.dev_fail_30m"
        for n in (20, 25, 30, 45, 60):
            if f"{n} minute" in low:
                return "f.failed_25m" if n == 25 else f"f.failed_logins_{n}m"
        return "f.mins_since_fail"
    if ("successful login" in low or "logged in" in low) and ("minute" in low or "ago" in low or "since" in low):
        return "f.mins_since_login"
    if "outgoing payment" in low:
        if "sum" in low or "total" in low:
            if "including" in low or "also counts" in low:
                return "f.out_sum_30m_inc"
            for n in (15, 30, 60, 90):
                if f"{n} minute" in low:
                    return f"f.out_sum_{n}m"
        if ("since" in low or "ago" in low) and "in the" not in low:
            return "f.mins_since_out"
        if "60 minute" in low:
            return "f.out_cnt_60m"
        for n in (10, 15, 20, 25, 30):
            if f"{n} minute" in low:
                return f"f.out_count_{n}m"
    if "90 minute" in low and ("never paid" in low or "first_seen" in low or "new payee" in low):
        return "f.out_new_sum_90m"
    if "different" in low and "agent" in low and "90 minute" in low:
        return "f.agents_90m"
    if "bill payment" in low and "20 minute" in low:
        return "f.bills_20m"
    if "card payment" in low:
        if "100" in low and "10 minute" in low:
            return "f.small_card_10m"
        if "largest" in low and "120 minute" in low:
            return "f.card_max_120m"
        if "largest" in low and "30 minute" in low:
            return "f.card_max_30m"
        if "5 minute" in low:
            return "f.card_cnt_5m"
        if "10 minute" in low:
            return "f.card_count_10m"
        if "15 minute" in low:
            return "f.card_txn_15m"
        if "30 minute" in low:
            return "f.card_30m"
    if "mfs cash-out" in low or "cash-out" in low:
        if "largest" in low and "45 minute" in low:
            return "f.cash_max_45m"
        if "60 minute" in low:
            return "f.cash_count_60m"
        if "10 minute" in low:
            return "f.cashouts_10m"
    if ("same payee" in low or "to this payee" in low) and "different" in low:
        if "15 minute" in low:
            return "f.senders_15m"
        if "30 minute" in low:
            return "f.cp_senders_30m"
        if "60 minute" in low:
            return "f.senders_to_cp_60m" if ("also counts" in low or "including" in low) else "f.payers_60m"
    if "same device" in low:
        if "10000" in low and "60 minute" in low:
            return "f.dev_big_60m"
        if "different" in low and "60 minute" in low:
            return "f.dev_people_60m"
    if "different" in low and "device" in low and "60 minute" in low:
        return "f.devices_60m"
    if ("sum" in low or "total" in low) and "60 minute" in low and "login" in low:
        return "f.cust_amt_60m"
    if "largest" in low and "transfer" in low and "60 minute" in low:
        return "f.tr_max_60m"
    if "latest" in low and "memo" in low:
        return "f.last_out_memo" if "cash-out" in low else "f.last_memo"

    # --- Built-in facts ---
    if "available balance" in low or "spend from" in low or "balance" in low:
        return "account.balance"
    if "hour" in low and "dhaka" in low:
        return "txn.hour"
    if "percentage" in low or ("monthly" in low and "average" in low and "amount" in low):
        return "txn.amount_pct_of_monthly_avg"
    if "first paid" in low and "days" in low:
        return "counterparty.first_seen_days"
    if "beneficiary" in low and ("minute" in low or "ago" in low or "since" in low):
        return "counterparty.mins_since_beneficiary_add"
    if "payee is new" in low:
        return "counterparty.is_new"
    if "confirmed" in low and "fraud" in low:
        return "counterparty.confirmed_fraud"

    # --- Event fields (event.*) ---
    if "event type" in low:
        return "event.type"
    if "average monthly" in low:
        return "event.customer.avg_monthly_out"
    if "amount" in low:
        return "event.amount"
    if "memo" in low:
        return "event.memo"
    if "rail" in low:
        return "event.rail"
    if "segment" in low:
        return "event.customer.segment"
    if "age band" in low or "age" in low:
        return "event.customer.age_band"
    if "account was opened" in low or "account age" in low:
        return "event.customer.account_age_days"
    if "last active" in low or "inactive" in low:
        return "event.customer.last_active_days"
    if "home" in low and ("city" in low or "district" in low or "geo" in low):
        return "event.customer.home_geo"
    if "merchant" in low and "country" in low:
        return "event.merchant.country"
    if "merchant" in low and "category" in low:
        return "event.merchant.category"
    if "merchant" in low:
        return "event.merchant.id"
    if "entry mode" in low or "card was used" in low:
        return "event.entry_mode"
    if "biller" in low:
        return "event.biller_category"
    if "payee" in low and "bank" in low:
        return "event.counterparty.bank"
    if "payee" in low and "name" in low:
        return "event.counterparty.name"
    if "payee" in low and "account" in low:
        return "event.counterparty.account_id"
    if "remittance" in low and "country" in low:
        return "event.source_country"
    if "salary" in low and "source" in low:
        return "event.source"
    if "agent" in low:
        return "event.agent_id"
    if "card" in low:
        return "event.card_id"
    if "device" in low:
        return "event.device_id"
    if "city" in low or "district" in low or "place" in low:
        return "event.geo"

    return "unknown.unlisted_fact"

def compile_ruleset(ruleset: Dict[str, Any]) -> Dict[str, Any]:
    compiled_rules = []
    for r in ruleset.get("rules", []):
        if not r.get("enabled", False):
            compiled_rules.append({
                "id": r["id"],
                "priority": r["priority"],
                "enabled": False,
                "when": {"all": []},
                "then": {"decision": "APPROVE", "reason": "NONE"},
                "stop": False,
            })
            continue
        cond_text, then_obj, stop = _parse_outcome_and_condition(r["text"])
        when_ast = _parse_condition_expr(cond_text)
        compiled_rules.append({
            "id": r["id"],
            "priority": r["priority"],
            "enabled": True,
            "when": when_ast,
            "then": then_obj,
            "stop": stop,
        })
    return {
        "version": ruleset["version"],
        "default": ruleset["default"],
        "rules": compiled_rules,
    }

def eval_condition(cond: Dict[str, Any], fact_getter) -> bool:
    if "all" in cond:
        return all(eval_condition(c, fact_getter) for c in cond["all"])
    if "any" in cond:
        return any(eval_condition(c, fact_getter) for c in cond["any"])
    if "not" in cond:
        return not eval_condition(cond["not"], fact_getter)

    val = fact_getter(cond["fact"])
    op = cond["op"]
    target = cond["value"]

    if op == "is_missing":
        return val is None
    if val is None:
        return False
    if op == "eq":
        return type(val) is type(target) and val == target
    if op == "neq":
        return type(val) is type(target) and val != target
    if op in ("gt", "gte", "lt", "lte"):
        if type(val) is not int or type(target) is not int:
            return False
        return (
            (op == "gt" and val > target)
            or (op == "gte" and val >= target)
            or (op == "lt" and val < target)
            or (op == "lte" and val <= target)
        )
    if op == "in":
        return isinstance(target, list) and any(type(val) is type(x) and val == x for x in target)
    if op == "not_in":
        return isinstance(target, list) and not any(type(val) is type(x) and val == x for x in target)
    if op == "contains_any":
        if type(val) is not str or not isinstance(target, list):
            return False
        nv = unicodedata.normalize("NFC", val).lower()
        return any(type(x) is str and unicodedata.normalize("NFC", x).lower() in nv for x in target)
    return False

def collect_referenced_facts(cond: Dict[str, Any], out: Set[str]):
    if "all" in cond:
        for c in cond["all"]:
            collect_referenced_facts(c, out)
    elif "any" in cond:
        for c in cond["any"]:
            collect_referenced_facts(c, out)
    elif "not" in cond:
        collect_referenced_facts(cond["not"], out)
    elif "fact" in cond:
        f = cond["fact"]
        if not f.startswith("event.") and f != "unknown.unlisted_fact":
            out.add(f)
