"""Case number allocation."""

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .models import Case


def add_case(db: Session, case: Case, attempts: int = 8) -> Case:
    """Insert a case with the next free number.

    max(number)+1 races when two runs (or ingest and an agent) open cases at once, and Case.number is unique.
    Each try runs in a savepoint, so a collision only rolls back the insert and the next try takes a fresh max.
    """
    for _ in range(attempts):
        case.number = (db.query(func.max(Case.number)).scalar() or 0) + 1
        try:
            with db.begin_nested():
                db.add(case)
                db.flush()
            return case
        except IntegrityError:
            continue
    raise RuntimeError("could not allocate a case number")
