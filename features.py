import re
from datetime import date, datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}

def get_nested(obj: Dict[str, Any], path: str) -> Any:
    cur: Any = obj
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur

def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str)

def _window_events(
    history: List[Dict[str, Any]],
    current_event: Dict[str, Any],
    cur_ts: datetime,
    minutes: int,
    include_current: bool,
) -> List[Dict[str, Any]]:
    cutoff = cur_ts - timedelta(minutes=minutes)
    out = []
    for ev in history:
        ev_ts = parse_ts(ev["ts"])
        if cutoff <= ev_ts <= cur_ts:
            out.append(ev)
    if include_current:
        out.append(current_event)
    return out

def _latest_earlier(
    history: List[Dict[str, Any]],
    allowed_types: set,
    key_path: str,
    cur_key_val: Any,
    predicate=None,
) -> Optional[Dict[str, Any]]:
    if cur_key_val is None:
        return None
    for ev in reversed(history):
        if ev["type"] not in allowed_types:
            continue
        ev_key = get_nested(ev, key_path)
        if ev_key is None or type(ev_key) is not type(cur_key_val) or ev_key != cur_key_val:
            continue
        if predicate is not None and not predicate(ev):
            continue
        return ev
    return None

def evaluate_fact(name: str, event: Dict[str, Any], session: Any) -> Any:
    etype = event["type"]
    cur_ts = parse_ts(event["ts"])

    # 1. Event fields: event.<path>
    if name.startswith("event."):
        return get_nested(event, name[6:])

    # 2. Built-in facts (§1.5)
    if name == "account.balance":
        if etype not in MONEY_OUT_TYPES:
            return None
        return session.accounts[event["account_id"]]["balance"]

    if name == "txn.hour":
        if etype not in MONEY_OUT_TYPES:
            return None
        return cur_ts.hour

    if name == "txn.geo_is_home":
        if etype not in MONEY_OUT_TYPES or "geo" not in event or event["geo"] is None:
            return None
        home_geo = get_nested(event, "customer.home_geo")
        if home_geo is None:
            return None
        return event["geo"] == home_geo

    if name == "txn.amount_pct_of_monthly_avg":
        if etype not in MONEY_OUT_TYPES:
            return None
        amt = event["amount"]
        avg_out = get_nested(event, "customer.avg_monthly_out")
        return (amt * 100) // max(1, avg_out)

    if name == "counterparty.is_new":
        if etype != "TRANSFER":
            return None
        return get_nested(event, "counterparty.first_seen") is None

    if name == "counterparty.first_seen_days":
        if etype != "TRANSFER":
            return None
        fs = get_nested(event, "counterparty.first_seen")
        if fs is None:
            return None
        return (cur_ts.date() - date.fromisoformat(fs)).days

    if name == "counterparty.confirmed_fraud":
        if etype != "TRANSFER":
            return None
        cp_acc = get_nested(event, "counterparty.account_id")
        return cp_acc in session.confirmed_fraud_cps

    if name == "counterparty.mins_since_beneficiary_add":
        if etype != "TRANSFER":
            return None
        cust_id = get_nested(event, "customer.id")
        cp_acc = get_nested(event, "counterparty.account_id")
        if cust_id is None or cp_acc is None:
            return None
        latest = _latest_earlier(
            session.history,
            {"BENEFICIARY_ADD"},
            "customer.id",
            cust_id,
            predicate=lambda ev: get_nested(ev, "beneficiary.account_id") == cp_acc,
        )
        if latest is None:
            return None
        return int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60

    # 3. Features: f.<name> (§2)
    if not name.startswith("f."):
        return None

    # Latest-event string / mins_since features
    if name == "f.last_memo":
        latest = _latest_earlier(session.history, {"TRANSFER"}, "account_id", event.get("account_id"))
        return latest.get("memo") if latest else None

    if name == "f.last_out_memo":
        latest = _latest_earlier(session.history, {"TRANSFER", "MFS_CASHOUT"}, "account_id", event.get("account_id"))
        return latest.get("memo") if latest else None

    if name == "f.last_reset_method":
        latest = _latest_earlier(session.history, {"PASSWORD_RESET"}, "customer.id", get_nested(event, "customer.id"))
        return latest.get("method") if latest else None

    if name == "f.new_device":
        latest = _latest_earlier(session.history, {"DEVICE_CHANGE"}, "customer.id", get_nested(event, "customer.id"))
        return latest.get("new_device_id") if latest else None

    if name == "f.mins_since_device_change":
        latest = _latest_earlier(session.history, {"DEVICE_CHANGE"}, "customer.id", get_nested(event, "customer.id"))
        return (int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60) if latest else None

    if name == "f.mins_since_fail":
        latest = _latest_earlier(
            session.history, {"LOGIN"}, "customer.id", get_nested(event, "customer.id"),
            predicate=lambda ev: ev.get("success") is False
        )
        return (int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60) if latest else None

    if name == "f.mins_since_login":
        latest = _latest_earlier(
            session.history, {"LOGIN"}, "customer.id", get_nested(event, "customer.id"),
            predicate=lambda ev: ev.get("success") is True
        )
        return (int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60) if latest else None

    if name == "f.mins_since_out":
        latest = _latest_earlier(session.history, MONEY_OUT_TYPES, "account_id", event.get("account_id"))
        return (int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60) if latest else None

    if name == "f.mins_since_reset":
        latest = _latest_earlier(session.history, {"PASSWORD_RESET"}, "customer.id", get_nested(event, "customer.id"))
        return (int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60) if latest else None

    if name == "f.mins_since_sim_swap":
        latest = _latest_earlier(session.history, {"SIM_SWAP"}, "customer.id", get_nested(event, "customer.id"))
        return (int((cur_ts - parse_ts(latest["ts"])).total_seconds()) // 60) if latest else None

    # Windowed aggregation specifications:
    # (allowed_types, key_path, window_mins, include_current, agg_mode, target_field, filter_fn)
    spec = _resolve_window_spec(name)
    if spec is None:
        return None

    allowed_types, key_path, window_mins, include_current, agg_mode, target_field, filter_fn = spec
    cur_key = get_nested(event, key_path)
    if cur_key is None:
        return None

    evs = _window_events(session.history, event, cur_ts, window_mins, include_current)
    matched = []
    for ev in evs:
        if ev["type"] not in allowed_types:
            continue
        ev_key = get_nested(ev, key_path)
        if ev_key is None or type(ev_key) is not type(cur_key) or ev_key != cur_key:
            continue
        if filter_fn is not None and not filter_fn(ev):
            continue
        matched.append(ev)

    if agg_mode == "count":
        return len(matched)

    if agg_mode == "distinct":
        seen = set()
        for ev in matched:
            v = get_nested(ev, target_field)
            if v is not None:
                seen.add((type(v), v))
        return len(seen)

    if agg_mode == "sum":
        total = 0
        for ev in matched:
            v = get_nested(ev, target_field)
            if type(v) is int:
                total += v
        return total

    if agg_mode == "max":
        vals = [get_nested(ev, target_field) for ev in matched if type(get_nested(ev, target_field)) is int]
        return max(vals) if vals else None

    return None

def _resolve_window_spec(name: str):
    # Static windowed features
    STATIC = {
        "f.agents_90m": ({"MFS_CASHOUT"}, "account_id", 90, True, "distinct", "agent_id", None),
        "f.bills_20m": ({"BILL_PAY"}, "account_id", 20, False, "count", None, None),
        "f.card_30m": ({"CARD_TXN"}, "card_id", 30, False, "count", None, None),
        "f.card_cnt_5m": ({"CARD_TXN"}, "card_id", 5, False, "count", None, None),
        "f.card_count_10m": ({"CARD_TXN"}, "card_id", 10, False, "count", None, None),
        "f.card_max_120m": ({"CARD_TXN"}, "card_id", 120, True, "max", "amount", None),
        "f.card_max_30m": ({"CARD_TXN"}, "card_id", 30, False, "max", "amount", None),
        "f.card_txn_15m": ({"CARD_TXN"}, "card_id", 15, False, "count", None, None),
        "f.cash_count_60m": ({"MFS_CASHOUT"}, "customer.id", 60, False, "count", None, None),
        "f.cash_max_45m": ({"MFS_CASHOUT"}, "account_id", 45, False, "max", "amount", None),
        "f.cashouts_10m": ({"MFS_CASHOUT"}, "account_id", 10, False, "count", None, None),
        "f.cp_senders_30m": ({"TRANSFER"}, "counterparty.account_id", 30, True, "distinct", "account_id", None),
        "f.cust_amt_60m": ({"TRANSFER", "LOGIN"}, "customer.id", 60, False, "sum", "amount", None),
        "f.dev_big_60m": ({"TRANSFER", "MFS_CASHOUT"}, "device_id", 60, False, "count", None,
                          lambda ev: type(ev.get("amount")) is int and ev["amount"] >= 10000),
        "f.dev_fail_30m": ({"LOGIN"}, "device_id", 30, False, "count", None,
                           lambda ev: ev.get("success") is False),
        "f.dev_people_60m": ({"LOGIN", "TRANSFER"}, "device_id", 60, False, "distinct", "customer.id", None),
        "f.devices_60m": ({"LOGIN"}, "customer.id", 60, False, "distinct", "device_id", None),
        "f.failed_25m": ({"LOGIN"}, "customer.id", 25, False, "count", None,
                         lambda ev: ev.get("success") is False),
        "f.out_cnt_60m": (MONEY_OUT_TYPES, "account_id", 60, False, "count", None, None),
        "f.out_new_sum_90m": ({"TRANSFER"}, "account_id", 90, False, "sum", "amount",
                              lambda ev: get_nested(ev, "counterparty.first_seen") is None),
        "f.out_sum_30m_inc": (MONEY_OUT_TYPES, "account_id", 30, True, "sum", "amount", None),
        "f.payers_60m": ({"TRANSFER"}, "counterparty.account_id", 60, False, "distinct", "account_id", None),
        "f.senders_15m": ({"TRANSFER"}, "counterparty.account_id", 15, True, "distinct", "account_id", None),
        "f.senders_to_cp_60m": ({"TRANSFER"}, "counterparty.account_id", 60, True, "distinct", "account_id", None),
        "f.small_card_10m": ({"CARD_TXN"}, "card_id", 10, False, "count", None,
                             lambda ev: type(ev.get("amount")) is int and ev["amount"] <= 100),
        "f.tr_max_60m": ({"TRANSFER"}, "account_id", 60, False, "max", "amount", None),
    }
    if name in STATIC:
        return STATIC[name]

    # Parameterized {N} features
    m = re.fullmatch(r"f\.failed_logins_(20|30|45|60)m", name)
    if m:
        return ({"LOGIN"}, "customer.id", int(m.group(1)), False, "count", None,
                lambda ev: ev.get("success") is False)

    m = re.fullmatch(r"f\.out_count_(10|15|20|25|30)m", name)
    if m:
        return (MONEY_OUT_TYPES, "account_id", int(m.group(1)), False, "count", None, None)

    m = re.fullmatch(r"f\.out_sum_(15|30|60|90)m", name)
    if m:
        return (MONEY_OUT_TYPES, "account_id", int(m.group(1)), False, "sum", "amount", None)

    return None
