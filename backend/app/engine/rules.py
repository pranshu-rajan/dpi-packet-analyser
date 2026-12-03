from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional

from app.engine.types import AppType, ip_str_to_int


@dataclass(frozen=True, slots=True)
class CompiledRule:
    id: str
    rule_type: str  # ip, app, domain, port
    pattern: str
    action: str = "drop"  # drop, alert, pass
    ip_int: Optional[int] = None
    port_num: Optional[int] = None
    app_type: Optional[AppType] = None
    domain_lower: Optional[str] = None
    is_wildcard: bool = False
    wildcard_suffix: Optional[str] = None
    wildcard_bare: Optional[str] = None


def _sanitize_value(raw: str) -> str:
    return re.sub(r'[\r\n\t;|<>&`$\\"]', "", raw.strip())


def _resolve_app_type(value: str) -> Optional[AppType]:
    norm = value.strip().lower()
    for app in AppType:
        if app.value.lower() == norm:
            return app
    return None


class RuleEngine:
    """
    Evaluates IP, Application, Domain (exact / wildcard *.example.com / substring),
    and Port rules against flows and packets.
    """

    def __init__(self, rules: Optional[Iterable[object]] = None) -> None:
        self.rules: List[CompiledRule] = []
        self._ip_rules: Dict[int, CompiledRule] = {}
        self._port_rules: Dict[int, CompiledRule] = {}
        self._app_rules: Dict[AppType, CompiledRule] = {}
        self._domain_rules: List[CompiledRule] = []
        self.hit_counts: Dict[str, int] = {}

        if rules:
            for r in rules:
                self.add_rule(r)

    def add_rule(self, rule_obj: object) -> None:
        # Support Pydantic FilterRule, dict, or object with attributes
        if isinstance(rule_obj, dict):
            enabled = bool(rule_obj.get("enabled", True))
            r_type = str(rule_obj.get("type", "")).lower().strip()
            r_val = _sanitize_value(str(rule_obj.get("value", "")))
            r_id = str(rule_obj.get("id", f"rule-{len(self.rules)}"))
            action = str(rule_obj.get("action", "drop")).lower().strip()
        else:
            enabled = bool(getattr(rule_obj, "enabled", True))
            r_type = str(getattr(rule_obj, "type", "")).lower().strip()
            r_val = _sanitize_value(str(getattr(rule_obj, "value", "")))
            r_id = str(getattr(rule_obj, "id", f"rule-{len(self.rules)}"))
            action = str(getattr(rule_obj, "action", "drop")).lower().strip()

        if not enabled or not r_val:
            return

        if action not in ("drop", "alert", "pass"):
            action = "drop"

        if r_type == "ip":
            ip_int = ip_str_to_int(r_val)
            if ip_int is not None:
                compiled = CompiledRule(id=r_id, rule_type="ip", pattern=r_val, action=action, ip_int=ip_int)
                self.rules.append(compiled)
                self._ip_rules[ip_int] = compiled
        elif r_type == "port":
            try:
                port_num = int(r_val)
            except ValueError:
                return
            if 0 <= port_num <= 65535:
                compiled = CompiledRule(id=r_id, rule_type="port", pattern=r_val, action=action, port_num=port_num)
                self.rules.append(compiled)
                self._port_rules[port_num] = compiled
        elif r_type == "app":
            app = _resolve_app_type(r_val)
            if app is not None:
                compiled = CompiledRule(id=r_id, rule_type="app", pattern=r_val, action=action, app_type=app)
                self.rules.append(compiled)
                self._app_rules[app] = compiled
        elif r_type == "domain":
            dom = r_val.lower()
            is_wc = dom.startswith("*.") and len(dom) > 2
            compiled = CompiledRule(
                id=r_id,
                rule_type="domain",
                pattern=r_val,
                action=action,
                domain_lower=dom,
                is_wildcard=is_wc,
                wildcard_suffix=dom[1:] if is_wc else None,
                wildcard_bare=dom[2:] if is_wc else None,
            )
            self.rules.append(compiled)
            self._domain_rules.append(compiled)

    def match(
        self,
        src_ip_int: int,
        dst_ip_int: int,
        src_port: Optional[int],
        dst_port: Optional[int],
        app_type: AppType,
        sni: str,
    ) -> Optional[CompiledRule]:
        """Returns the first matching CompiledRule, or None if no rule matches."""
        if not self.rules:
            return None

        # 1. IP match (src or dst)
        if self._ip_rules:
            matched = self._ip_rules.get(src_ip_int) or self._ip_rules.get(dst_ip_int)
            if matched:
                self.hit_counts[matched.id] = self.hit_counts.get(matched.id, 0) + 1
                return matched

        # 2. Port match (src or dst)
        if self._port_rules:
            matched = None
            if dst_port is not None:
                matched = self._port_rules.get(dst_port)
            if matched is None and src_port is not None:
                matched = self._port_rules.get(src_port)
            if matched:
                self.hit_counts[matched.id] = self.hit_counts.get(matched.id, 0) + 1
                return matched

        # 3. Application match
        if self._app_rules:
            matched = self._app_rules.get(app_type)
            if matched:
                self.hit_counts[matched.id] = self.hit_counts.get(matched.id, 0) + 1
                return matched

        # 4. Domain match (wildcard *.example.com or substring match)
        if self._domain_rules and sni:
            sni_lower = sni.lower()
            for rule in self._domain_rules:
                if rule.is_wildcard:
                    if (
                        (rule.wildcard_suffix and sni_lower.endswith(rule.wildcard_suffix))
                        or (rule.wildcard_bare and sni_lower == rule.wildcard_bare)
                    ):
                        self.hit_counts[rule.id] = self.hit_counts.get(rule.id, 0) + 1
                        return rule
                elif rule.domain_lower and rule.domain_lower in sni_lower:
                    self.hit_counts[rule.id] = self.hit_counts.get(rule.id, 0) + 1
                    return rule

        return None

    def is_blocked(
        self,
        src_ip_int: int,
        dst_ip_int: int,
        src_port: Optional[int],
        dst_port: Optional[int],
        app_type: AppType,
        sni: str,
    ) -> bool:
        matched = self.match(src_ip_int, dst_ip_int, src_port, dst_port, app_type, sni)
        return matched is not None and matched.action == "drop"
