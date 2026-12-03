import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import AuthUser, get_optional_user
from app.database import get_db
from app.models.db_models import FirewallRuleModel
from app.models.schemas import CreateRuleRequest, FilterRule

router = APIRouter(prefix="/api/rules", tags=["Rules"])

DEFAULT_PRESETS = [
    FilterRule(
        id="preset-yt",
        type="app",
        value="YouTube",
        enabled=False,
        description="Block video streaming bandwidth consumption",
    ),
    FilterRule(
        id="preset-tk",
        type="app",
        value="TikTok",
        enabled=False,
        description="Enforce enterprise social media compliance policy",
    ),
    FilterRule(
        id="preset-fb",
        type="app",
        value="Facebook",
        enabled=False,
        description="Block social networking trackers",
    ),
    FilterRule(
        id="preset-sp",
        type="domain",
        value="spotify.com",
        enabled=False,
        description="Restrict audio streaming bandwidth",
    ),
    FilterRule(
        id="preset-ip",
        type="ip",
        value="192.168.1.50",
        enabled=False,
        description="Contain suspicious test host IP",
    ),
    FilterRule(
        id="preset-tg",
        type="app",
        value="Telegram",
        enabled=False,
        description="Block unmonitored encrypted messaging",
    ),
]


def model_to_schema(m: FirewallRuleModel) -> FilterRule:
    return FilterRule(
        id=m.id,
        type=m.rule_type,
        value=m.pattern_value,
        action=m.action or "drop",
        enabled=m.is_enabled,
        description=m.description or "",
    )


def _ensure_rule_access(rule: FirewallRuleModel, user: Optional[AuthUser]) -> None:
    if rule.user_id is None:
        return
    if not user or user.id != rule.user_id:
        raise HTTPException(status_code=403, detail="Access denied for this firewall rule.")


def _scoped_rules_query(db: Session, user_id: Optional[str]):
    if user_id:
        return db.query(FirewallRuleModel).filter(
            (FirewallRuleModel.user_id == user_id) | (FirewallRuleModel.user_id.is_(None))
        )
    return db.query(FirewallRuleModel).filter(FirewallRuleModel.user_id.is_(None))


@router.get("", response_model=List[FilterRule])
def get_all_rules(
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Retrieves all persistent firewall rules from the database (user-scoped or global).
    """
    user_id = user.id if (user and hasattr(user, "id")) else None
    db_rules = _scoped_rules_query(db, user_id).order_by(FirewallRuleModel.created_at.asc()).all()

    if not db_rules:
        for p in DEFAULT_PRESETS:
            db.add(
                FirewallRuleModel(
                    id=p.id,
                    user_id=None,
                    rule_type=p.type,
                    pattern_value=p.value,
                    action="drop",
                    is_enabled=p.enabled,
                    description=p.description or "",
                )
            )
        db.commit()
        db_rules = (
            db.query(FirewallRuleModel)
            .filter(FirewallRuleModel.user_id.is_(None))
            .order_by(FirewallRuleModel.created_at.asc())
            .all()
        )

    return [model_to_schema(r) for r in db_rules]


@router.get("/presets", response_model=List[FilterRule])
def get_rule_presets():
    """
    Returns curated enterprise and cyber policy presets.
    """
    return DEFAULT_PRESETS


@router.post("", response_model=FilterRule)
def create_rule(
    req: CreateRuleRequest,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Creates and persists a new custom firewall rule.
    """
    user_id = user.id if (user and hasattr(user, "id")) else None
    rule_id = f"rule-{uuid.uuid4().hex[:8]}"
    db_rule = FirewallRuleModel(
        id=rule_id,
        user_id=user_id,
        rule_type=req.type,
        pattern_value=req.value,
        action=req.action,
        is_enabled=req.enabled,
        description=req.description or "",
    )
    db.add(db_rule)
    db.commit()
    db.refresh(db_rule)
    return model_to_schema(db_rule)


@router.post("/bulk", response_model=List[FilterRule])
def bulk_sync_rules(
    rules: List[FilterRule],
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Synchronizes an entire list of rules from the frontend into the database, scoped to the active user.
    """
    user_id = user.id if (user and hasattr(user, "id")) else None
    scoped_rules = _scoped_rules_query(db, user_id).all()
    existing = {r.id: r for r in scoped_rules}

    for rule_data in rules:
        if rule_data.id in existing:
            m = existing[rule_data.id]
            m.rule_type = rule_data.type
            m.pattern_value = rule_data.value
            m.action = rule_data.action or "drop"
            m.is_enabled = rule_data.enabled
            m.description = rule_data.description or ""
            if user_id and not m.user_id:
                m.user_id = user_id
        else:
            # Guard against colliding with another user's private rule ID
            collision = db.query(FirewallRuleModel).filter(FirewallRuleModel.id == rule_data.id).first()
            target_id = f"rule-{uuid.uuid4().hex[:8]}" if collision else rule_data.id
            db.add(
                FirewallRuleModel(
                    id=target_id,
                    user_id=user_id,
                    rule_type=rule_data.type,
                    pattern_value=rule_data.value,
                    action=rule_data.action or "drop",
                    is_enabled=rule_data.enabled,
                    description=rule_data.description or "",
                )
            )

    db.commit()
    all_rules = _scoped_rules_query(db, user_id).order_by(FirewallRuleModel.created_at.asc()).all()
    return [model_to_schema(r) for r in all_rules]


@router.patch("/{rule_id}/toggle", response_model=FilterRule)
def toggle_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Toggles a firewall rule between enabled and disabled state in the database.
    """
    db_rule = db.query(FirewallRuleModel).filter(FirewallRuleModel.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")

    _ensure_rule_access(db_rule, user)
    db_rule.is_enabled = not db_rule.is_enabled
    db.commit()
    db.refresh(db_rule)
    return model_to_schema(db_rule)


@router.delete("/{rule_id}")
def delete_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    user: Optional[AuthUser] = Depends(get_optional_user),
):
    """
    Deletes a firewall rule from the database.
    """
    db_rule = db.query(FirewallRuleModel).filter(FirewallRuleModel.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")

    _ensure_rule_access(db_rule, user)
    db.delete(db_rule)
    db.commit()
    return {"status": "success", "deleted_rule_id": rule_id}
