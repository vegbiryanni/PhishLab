"""Human-readable sequence counters (investigation and campaign numbers)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.investigation import Counter


def next_sequence(db: Session, key: str, prefix: str, width: int = 6) -> str:
    counter = db.get(Counter, key, with_for_update=True)
    if counter is None:
        counter = Counter(key=key, value=1)
        db.add(counter)
    else:
        counter.value = int(counter.value) + 1
    db.flush()
    return f"{prefix}-{counter.value:0{width}d}"
