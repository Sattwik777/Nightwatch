import asyncio
import json
from typing import Any, Dict, List, Optional, Tuple
from validator import MONEY_IN_TYPES, MONEY_OUT_TYPES
from compiler import eval_condition, collect_referenced_facts

DECISION_RANK = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}

def canonical_payload(event: Dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True, ensure_ascii=False)

class SessionState:
    def __init__(self, session_id: str, config: Dict[str, Any], compiled_ruleset: Dict[str, Any]):
        self.session_id = session_id
        self.config = config
        self.gap_timeout_sec = config["gap_timeout_ms"] / 1000.0
        self.hold_capacity_per_hour = config["hold_capacity_per_hour"]

        self.accounts: Dict[str, Dict[str, Any]] = {
            a["account_id"]: {
                "customer_id": a["customer_id"],
                "balance": a["balance"],
                "frozen": False,
            }
            for a in config["accounts"]
        }

        self.ruleset = compiled_ruleset
        self.lock = asyncio.Lock()
        self.seq_cond = asyncio.Condition(self.lock)

        self.next_expected_seq = 1
        self.pending_counts: Dict[int, int] = {}
        self.processed: Dict[int, Tuple[str, int, Dict[str, Any]]] = {}
        self.stale_seqs: set = set()

        self.history: List[Dict[str, Any]] = []
        self.holds: Dict[int, Dict[str, Any]] = {}
        self.confirmed_fraud_cps: set = set()
        self.holds_used_by_hour: Dict[str, int] = {}

    async def handle_event(
        self,
        event: Dict[str, Any],
        feature_evaluator,
        compiled_ruleset: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        seq = event["seq"]
        canon = canonical_payload(event)

        async with self.seq_cond:
            if seq in self.processed:
                prev_canon, prev_status, prev_body = self.processed[seq]
                return (prev_status, prev_body) if prev_canon == canon else (409, {"error": "PAYLOAD_MISMATCH"})

            if seq in self.stale_seqs or seq < self.next_expected_seq:
                return 409, {"error": "STALE_SEQ"}

            self.pending_counts[seq] = self.pending_counts.get(seq, 0) + 1
            try:
                while seq > self.next_expected_seq:
                    try:
                        await asyncio.wait_for(
                            self.seq_cond.wait_for(lambda: seq <= self.next_expected_seq),
                            timeout=self.gap_timeout_sec,
                        )
                    except asyncio.TimeoutError:
                        target = min(self.pending_counts.keys())
                        for s in range(self.next_expected_seq, target):
                            self.stale_seqs.add(s)
                        self.next_expected_seq = target
                        self.seq_cond.notify_all()
            finally:
                self.pending_counts[seq] -= 1
                if self.pending_counts[seq] <= 0:
                    del self.pending_counts[seq]

            if seq in self.processed:
                prev_canon, prev_status, prev_body = self.processed[seq]
                return (prev_status, prev_body) if prev_canon == canon else (409, {"error": "PAYLOAD_MISMATCH"})
            if seq in self.stale_seqs or seq < self.next_expected_seq:
                return 409, {"error": "STALE_SEQ"}

            status, body = self._execute(event, feature_evaluator, compiled_ruleset)
            self.processed[seq] = (canon, status, body)
            self.next_expected_seq = seq + 1
            self.seq_cond.notify_all()
            return status, body

    def _execute(
        self,
        event: Dict[str, Any],
        feature_evaluator,
        compiled_ruleset: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        etype = event["type"]

        if etype == "RULES_UPDATE":
            self.history.append(event)
            if compiled_ruleset is not None:
                self.ruleset = compiled_ruleset
                return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
            return 422, {"error": "COMPILATION_FAILED"}

        if etype == "ANALYST_VERDICT":
            ref_seq = event["ref_seq"]
            verdict = event["verdict"]
            if verdict == "FRAUD":
                for past in self.history:
                    if past["seq"] == ref_seq and past["type"] == "TRANSFER":
                        self.confirmed_fraud_cps.add(past["counterparty"]["account_id"])
                        break
            if ref_seq in self.holds and self.holds[ref_seq]["open"]:
                h = self.holds[ref_seq]
                h["open"] = False
                if verdict == "FRAUD":
                    self.accounts[h["account_id"]]["balance"] += h["amount"]
                elif verdict == "LEGIT":
                    if h["rail"] == "INTERNAL" and h["counterparty_account_id"] in self.accounts:
                        self.accounts[h["counterparty_account_id"]]["balance"] += h["amount"]
            self.history.append(event)
            return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

        if etype in MONEY_IN_TYPES:
            acc = self.accounts[event["account_id"]]
            acc["balance"] += event["amount"]
            self.history.append(event)
            return 200, {
                "decision": "APPROVE",
                "reason_codes": ["NONE"],
                "matched_rules": [],
                "actions": [],
                "balance_after": acc["balance"],
                "facts": {},
                "explanation": f"Approved incoming {etype} of {event['amount']} Taka.",
            }

        if etype in MONEY_OUT_TYPES:
            acc_id = event["account_id"]
            acc = self.accounts[acc_id]
            amt = event["amount"]

            # Step 2: Frozen account
            if acc["frozen"]:
                self.history.append(event)
                return 200, {
                    "decision": "DECLINE",
                    "reason_codes": ["ACCOUNT_FROZEN"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": acc["balance"],
                    "facts": {},
                    "explanation": "Declined because the source account is frozen.",
                }

            # Step 3: Insufficient funds
            if acc["balance"] < amt:
                self.history.append(event)
                return 200, {
                    "decision": "DECLINE",
                    "reason_codes": ["INSUFFICIENT_FUNDS"],
                    "matched_rules": [],
                    "actions": [],
                    "balance_after": acc["balance"],
                    "facts": {},
                    "explanation": "Declined due to insufficient available balance.",
                }

            # Step 4: Rule Engine
            enabled_rules = sorted(
                [r for r in self.ruleset["rules"] if r["enabled"]],
                key=lambda r: (r["priority"], r["id"]),
            )
            needed_facts = set()
            for r in enabled_rules:
                collect_referenced_facts(r["when"], needed_facts)

            computed_facts = {
                fname: feature_evaluator(fname, event, self)
                for fname in sorted(needed_facts)
            }

            def get_fact(name: str):
                if name in computed_facts:
                    return computed_facts[name]
                return feature_evaluator(name, event, self)

            decision = self.ruleset["default"]["decision"]
            reasons: List[str] = []
            matched_rules: List[str] = []
            any_matched = False
            any_decline_freeze = False

            for r in enabled_rules:
                if eval_condition(r["when"], get_fact):
                    rule_dec = r["then"]["decision"]
                    if not any_matched:
                        decision = rule_dec
                    elif DECISION_RANK[rule_dec] > DECISION_RANK[decision]:
                        decision = rule_dec
                    any_matched = True
                    matched_rules.append(r["id"])
                    rsn = r["then"]["reason"]
                    if rsn != "NONE" and rsn not in reasons:
                        reasons.append(rsn)
                    if rule_dec == "DECLINE" and r["then"].get("freeze", False):
                        any_decline_freeze = True
                    if r["stop"]:
                        break

            if not any_matched:
                def_rsn = self.ruleset["default"]["reason"]
                reasons = [def_rsn] if def_rsn != "NONE" else ["NONE"]
            elif not reasons:
                reasons = ["NONE"]

            # Step 5: Hold capacity
            if decision == "HOLD":
                dhaka_hour = event["ts"][:13]
                used = self.holds_used_by_hour.get(dhaka_hour, 0)
                if used >= self.hold_capacity_per_hour:
                    decision = "APPROVE"
                    reasons = ["HOLD_CAPACITY_EXCEEDED"]
                else:
                    self.holds_used_by_hour[dhaka_hour] = used + 1

            # Step 6: Freeze
            actions = []
            if decision == "DECLINE" and any_decline_freeze:
                acc["frozen"] = True
                actions = [{"type": "FREEZE", "account_id": acc_id}]

            # Step 7: Apply and store
            if decision == "APPROVE":
                acc["balance"] -= amt
                if etype == "TRANSFER" and event["rail"] == "INTERNAL":
                    self.accounts[event["counterparty"]["account_id"]]["balance"] += amt
            elif decision == "HOLD":
                acc["balance"] -= amt
                self.holds[event["seq"]] = {
                    "account_id": acc_id,
                    "amount": amt,
                    "rail": event.get("rail"),
                    "counterparty_account_id": event.get("counterparty", {}).get("account_id"),
                    "open": True,
                }

            self.history.append(event)
            return 200, {
                "decision": decision,
                "reason_codes": reasons,
                "matched_rules": matched_rules,
                "actions": actions,
                "balance_after": acc["balance"],
                "facts": computed_facts,
                "explanation": f"Decision {decision} via rules {matched_rules or ['default']}.",
            }

        self.history.append(event)
        return 200, {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
