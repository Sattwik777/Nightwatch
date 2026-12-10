from datetime import datetime
from typing import Any, Dict, Optional

VALID_TYPES = {
    "ANALYST_VERDICT", "BENEFICIARY_ADD", "BILL_PAY", "CARD_TXN",
    "DEVICE_CHANGE", "LOGIN", "MFS_CASHOUT", "PASSWORD_RESET",
    "REMITTANCE_IN", "RULES_UPDATE", "SALARY_CREDIT", "SESSION_END",
    "SESSION_START", "SIM_SWAP", "TRANSFER"
}

REQUIRED_FIELDS = {
    "ANALYST_VERDICT": ["ref_seq", "verdict"],
    "BENEFICIARY_ADD": ["customer", "beneficiary"],
    "BILL_PAY": ["customer", "account_id", "amount", "biller_category"],
    "CARD_TXN": ["customer", "account_id", "amount", "card_id", "merchant", "entry_mode"],
    "DEVICE_CHANGE": ["customer", "old_device_id", "new_device_id"],
    "LOGIN": ["customer", "device_id", "geo", "success"],
    "MFS_CASHOUT": ["customer", "account_id", "amount", "agent_id", "geo"],
    "PASSWORD_RESET": ["customer", "device_id", "method"],
    "REMITTANCE_IN": ["customer", "account_id", "amount", "source_country"],
    "RULES_UPDATE": ["rules"],
    "SALARY_CREDIT": ["customer", "account_id", "amount", "source"],
    "SESSION_END": [],
    "SESSION_START": ["config"],
    "SIM_SWAP": ["customer"],
    "TRANSFER": ["customer", "account_id", "amount", "rail", "device_id", "geo", "counterparty"],
}

MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_TYPES = MONEY_IN_TYPES | MONEY_OUT_TYPES

VALID_RAILS = {"NPSB", "BEFTN", "RTGS", "INTERNAL"}
VALID_ENTRY_MODES = {"ONLINE", "POS"}
VALID_VERDICTS = {"FRAUD", "LEGIT"}
VALID_SEGMENTS = {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"}
VALID_AGE_BANDS = {"18-25", "26-35", "36-45", "46-59", "60+"}

class ValidationError(Exception):
    def __init__(self, code: str):
        self.code = code

def is_strict_int(v: Any) -> bool:
    return type(v) is int

def is_strict_bool(v: Any) -> bool:
    return type(v) is bool

def is_strict_str(v: Any) -> bool:
    return type(v) is str

def validate_ts(ts: Any) -> datetime:
    if not is_strict_str(ts) or len(ts) != 25 or not ts.endswith("+06:00"):
        raise ValidationError("INVALID_FIELD")
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        raise ValidationError("INVALID_FIELD")

def validate_customer(cust: Any):
    if not isinstance(cust, dict):
        raise ValidationError("INVALID_FIELD")
    req = ["id", "segment", "age_band", "account_age_days", "last_active_days", "avg_monthly_out", "home_geo"]
    for k in req:
        if k not in cust or cust[k] is None:
            raise ValidationError("MISSING_FIELD")
    if not (is_strict_str(cust["id"]) and is_strict_str(cust["home_geo"])):
        raise ValidationError("INVALID_FIELD")
    if cust["segment"] not in VALID_SEGMENTS or cust["age_band"] not in VALID_AGE_BANDS:
        raise ValidationError("INVALID_FIELD")
    if not (is_strict_int(cust["account_age_days"]) and cust["account_age_days"] >= 0):
        raise ValidationError("INVALID_FIELD")
    if not (is_strict_int(cust["last_active_days"]) and cust["last_active_days"] >= 0):
        raise ValidationError("INVALID_FIELD")
    if not (is_strict_int(cust["avg_monthly_out"]) and cust["avg_monthly_out"] >= 0):
        raise ValidationError("INVALID_FIELD")

def validate_event(event: Any, sessions: Dict[str, Any]):
    if not isinstance(event, dict):
        raise ValidationError("MALFORMED_JSON")

    for k in ("session_id", "seq", "type", "ts", "received_at"):
        if k not in event or event[k] is None:
            raise ValidationError("MISSING_FIELD")

    if not is_strict_str(event["session_id"]) or not event["session_id"]:
        raise ValidationError("INVALID_FIELD")
    if not is_strict_int(event["seq"]) or event["seq"] < 1:
        raise ValidationError("INVALID_FIELD")
    if not is_strict_str(event["type"]):
        raise ValidationError("INVALID_FIELD")
    if event["type"] not in VALID_TYPES:
        raise ValidationError("UNKNOWN_TYPE")

    validate_ts(event["ts"])
    validate_ts(event["received_at"])

    etype = event["type"]
    for k in REQUIRED_FIELDS[etype]:
        if k not in event or event[k] is None:
            raise ValidationError("MISSING_FIELD")

    # Session check
    sid = event["session_id"]
    if etype == "SESSION_START":
        if event["seq"] != 1:
            raise ValidationError("INVALID_FIELD")
    else:
        if sid not in sessions:
            raise ValidationError("UNKNOWN_SESSION")

    # Type-specific field validation
    if "customer" in REQUIRED_FIELDS[etype]:
        validate_customer(event["customer"])

    if etype in MONEY_TYPES:
        if not is_strict_str(event["account_id"]):
            raise ValidationError("INVALID_FIELD")
        if not is_strict_int(event["amount"]) or event["amount"] <= 0:
            raise ValidationError("INVALID_FIELD")
        sess = sessions[sid]
        if event["account_id"] not in sess.accounts:
            raise ValidationError("UNKNOWN_ACCOUNT")

    if etype == "TRANSFER":
        if event["rail"] not in VALID_RAILS:
            raise ValidationError("INVALID_FIELD")
        if not (is_strict_str(event["device_id"]) and is_strict_str(event["geo"])):
            raise ValidationError("INVALID_FIELD")
        cp = event["counterparty"]
        if not isinstance(cp, dict):
            raise ValidationError("INVALID_FIELD")
        for ck in ("account_id", "bank", "name", "first_seen"):
            if ck not in cp:
                raise ValidationError("MISSING_FIELD")
        if cp["account_id"] is None or cp["bank"] is None or cp["name"] is None:
            raise ValidationError("MISSING_FIELD")
        if not (is_strict_str(cp["account_id"]) and is_strict_str(cp["bank"]) and is_strict_str(cp["name"])):
            raise ValidationError("INVALID_FIELD")
        if cp["first_seen"] is not None:
            if not is_strict_str(cp["first_seen"]):
                raise ValidationError("INVALID_FIELD")
            try:
                datetime.strptime(cp["first_seen"], "%Y-%m-%d")
            except ValueError:
                raise ValidationError("INVALID_FIELD")
        if event["rail"] == "INTERNAL" and cp["account_id"] not in sessions[sid].accounts:
            raise ValidationError("UNKNOWN_ACCOUNT")
        if "memo" in event and event["memo"] is not None and not is_strict_str(event["memo"]):
            raise ValidationError("INVALID_FIELD")

    elif etype == "MFS_CASHOUT":
        if not (is_strict_str(event["agent_id"]) and is_strict_str(event["geo"])):
            raise ValidationError("INVALID_FIELD")
        if "memo" in event and event["memo"] is not None and not is_strict_str(event["memo"]):
            raise ValidationError("INVALID_FIELD")

    elif etype == "CARD_TXN":
        if not is_strict_str(event["card_id"]) or event["entry_mode"] not in VALID_ENTRY_MODES:
            raise ValidationError("INVALID_FIELD")
        m = event["merchant"]
        if not isinstance(m, dict):
            raise ValidationError("INVALID_FIELD")
        for mk in ("id", "category", "country"):
            if mk not in m or m[mk] is None:
                raise ValidationError("MISSING_FIELD")
            if not is_strict_str(m[mk]):
                raise ValidationError("INVALID_FIELD")

    elif etype == "BILL_PAY":
        if not is_strict_str(event["biller_category"]):
            raise ValidationError("INVALID_FIELD")

    elif etype == "SALARY_CREDIT":
        if not is_strict_str(event["source"]):
            raise ValidationError("INVALID_FIELD")

    elif etype == "REMITTANCE_IN":
        if not is_strict_str(event["source_country"]):
            raise ValidationError("INVALID_FIELD")

    elif etype == "LOGIN":
        if not (is_strict_str(event["device_id"]) and is_strict_str(event["geo"]) and is_strict_bool(event["success"])):
            raise ValidationError("INVALID_FIELD")

    elif etype == "DEVICE_CHANGE":
        if not (is_strict_str(event["old_device_id"]) and is_strict_str(event["new_device_id"])):
            raise ValidationError("INVALID_FIELD")

    elif etype == "PASSWORD_RESET":
        if not (is_strict_str(event["device_id"]) and is_strict_str(event["method"])):
            raise ValidationError("INVALID_FIELD")

    elif etype == "BENEFICIARY_ADD":
        b = event["beneficiary"]
        if not isinstance(b, dict):
            raise ValidationError("INVALID_FIELD")
        for bk in ("account_id", "bank", "name"):
            if bk not in b or b[bk] is None:
                raise ValidationError("MISSING_FIELD")
            if not is_strict_str(b[bk]):
                raise ValidationError("INVALID_FIELD")

    elif etype == "ANALYST_VERDICT":
        if not is_strict_int(event["ref_seq"]) or event["ref_seq"] < 1:
            raise ValidationError("INVALID_FIELD")
        if event["verdict"] not in VALID_VERDICTS:
            raise ValidationError("INVALID_FIELD")
