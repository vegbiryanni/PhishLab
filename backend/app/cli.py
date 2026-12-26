"""Administrative command-line interface for PhishLab.

Usage examples:
    python -m app.cli init-db
    python -m app.cli create-admin --username alice --email alice@example.org
    python -m app.cli seed-demo
    python -m app.cli rebuild-campaigns --threshold 0.55
    python -m app.cli retention-cleanup
    python -m app.cli reset-password --username alice
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import secrets
import sys
from pathlib import Path

from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import BACKEND_ROOT, settings
from app.core.database import SessionLocal, engine
from app.core.security import hash_password, validate_password_strength
from app.core.time import utcnow
from app.models import Base, Investigation, User
from app.models.investigation import AnalysisJob, EmailArtifact
from app.services.artifacts import get_storage
from app.services.audit import log_activity
from app.services.bootstrap import ensure_bootstrap_admin
from app.services.campaigns import rebuild_campaigns
from app.services.maintenance import retention_preview, run_retention_cleanup
from app.services.sequence import next_sequence
from app.services.settings_service import get_runtime_settings

SAMPLES_DIR = BACKEND_ROOT.parent / "samples"


def _alembic_ini() -> Path | None:
    for candidate in (Path.cwd() / "alembic.ini", BACKEND_ROOT / "alembic.ini"):
        if candidate.is_file():
            return candidate
    return None


def cmd_init_db(args: argparse.Namespace) -> int:
    ini = _alembic_ini()
    if ini is not None and not args.create_only:
        from alembic import command
        from alembic.config import Config

        config = Config(str(ini))
        config.set_main_option("script_location", str(ini.parent / "migrations"))
        command.upgrade(config, "head")
        print(f"Database migrated to head using {ini}.")
    else:
        Base.metadata.create_all(bind=engine)
        print("Database tables created from SQLAlchemy metadata.")
    if not args.no_bootstrap and settings.bootstrap_admin_enabled:
        db = SessionLocal()
        try:
            info = ensure_bootstrap_admin(db)
            if info is not None:
                if info.get("password_file"):
                    print(
                        f"Created initial administrator '{info['user']['username']}'. "
                        f"Generated password written to: {info['password_file']}"
                    )
                else:
                    print(
                        f"Created initial administrator '{info['user']['username']}' from BOOTSTRAP_ADMIN_PASSWORD."
                    )
        finally:
            db.close()
    return 0


def cmd_create_admin(args: argparse.Namespace) -> int:
    username = args.username.strip().lower()
    email = args.email.strip().lower()
    password = args.password
    if not password:
        if not sys.stdin.isatty():
            password = f"PhishLab-{secrets.token_urlsafe(18)}!7aA"
            generated = True
        else:
            password = getpass.getpass("Admin password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Passwords do not match.", file=sys.stderr)
                return 2
            generated = False
    else:
        generated = False
    try:
        validate_password_strength(password, username=username, email=email)
    except Exception as exc:  # noqa: BLE001 - show validation message
        print(f"Password rejected: {exc}", file=sys.stderr)
        return 2
    db = SessionLocal()
    try:
        if db.execute(select(User).where(User.username == username)).scalar_one_or_none() is not None:
            print("A user with that username already exists.", file=sys.stderr)
            return 1
        if db.execute(select(User).where(User.email == email)).scalar_one_or_none() is not None:
            print("A user with that email already exists.", file=sys.stderr)
            return 1
        user = User(username=username, email=email, password_hash=hash_password(password), role="admin", is_active=True)
        db.add(user)
        db.flush()
        log_activity(
            db,
            action="user_created",
            description=f"Administrator account '{username}' created via CLI.",
            user_id=user.id,
            details={"role": "admin", "source": "cli"},
        )
        db.commit()
        print(f"Created administrator '{username}'.")
        if generated:
            print(f"Generated password (shown once, store securely): {password}")
    finally:
        db.close()
    return 0


def cmd_reset_password(args: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        user = db.execute(select(User).where(User.username == args.username.strip().lower())).scalar_one_or_none()
        if user is None:
            print("User not found.", file=sys.stderr)
            return 1
        password = args.password
        generated = False
        if not password:
            if not sys.stdin.isatty():
                password = f"PhishLab-{secrets.token_urlsafe(18)}!7aA"
                generated = True
            else:
                password = getpass.getpass("New password: ")
                if password != getpass.getpass("Confirm password: "):
                    print("Passwords do not match.", file=sys.stderr)
                    return 2
        validate_password_strength(password, username=user.username, email=user.email)
        user.password_hash = hash_password(password)
        log_activity(
            db,
            action="password_reset",
            description=f"Password for '{user.username}' reset via CLI.",
            user_id=user.id,
            details={"source": "cli"},
        )
        db.commit()
        print(f"Password updated for '{user.username}'. Existing sessions remain valid until they expire.")
        if generated:
            print(f"Generated password (shown once, store securely): {password}")
    except Exception as exc:  # noqa: BLE001
        print(f"Could not reset password: {exc}", file=sys.stderr)
        return 2
    finally:
        db.close()
    return 0


def _load_samples(samples_dir: Path) -> list[tuple[str, bytes]]:
    manifest_path = samples_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"Synthetic sample manifest not found at {manifest_path}. Run 'python samples/generate_samples.py' first."
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    samples: list[tuple[str, bytes]] = []
    for entry in manifest.get("samples", []):
        path = samples_dir / "eml" / entry["file"]
        if not path.is_file():
            raise FileNotFoundError(f"Sample file missing: {path}")
        samples.append((entry["file"], path.read_bytes()))
    return samples


def cmd_seed_demo(args: argparse.Namespace) -> int:
    samples_dir = Path(args.samples_dir).resolve() if args.samples_dir else SAMPLES_DIR
    try:
        samples = _load_samples(samples_dir)
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if not samples:
        print("No samples found.", file=sys.stderr)
        return 1

    db = SessionLocal()
    try:
        try:
            db.execute(text("SELECT 1 FROM users LIMIT 1"))
        except SQLAlchemyError:
            db.rollback()
            print("Database schema not found. Run 'python -m app.cli init-db' first.", file=sys.stderr)
            return 1

        admin = db.execute(select(User).where(User.role == "admin").order_by(User.created_at.asc())).scalars().first()
        if admin is None:
            info = ensure_bootstrap_admin(db)
            admin = db.get(User, __import__("uuid").UUID(info["user"]["id"])) if info else None
        if admin is None:
            print("No administrator account exists. Run 'python -m app.cli init-db' first.", file=sys.stderr)
            return 1
        user_id = admin.id

        storage = get_storage()
        created = 0
        skipped = 0
        failed = 0
        for filename, raw in samples:
            digest = hashlib.sha256(raw).hexdigest()
            existing = db.execute(
                select(EmailArtifact.id).where(EmailArtifact.artifact_hash == digest).limit(1)
            ).first()
            if existing is not None and not args.duplicates:
                skipped += 1
                continue
            year = utcnow().year
            investigation = Investigation(
                investigation_number=next_sequence(db, f"investigation:{year}", f"PHL-{year}", width=6),
                email_subject="(analysis pending)",
                sender="",
                recipient="",
                sender_domain="",
                risk_score=0,
                severity="informational",
                status="new",
                priority="medium",
                submitted_by_id=user_id,
                email_artifact_hash=digest,
                analysis_status="queued",
                tags=["demo", "synthetic"],
            )
            db.add(investigation)
            db.flush()
            reference = storage.save_email(raw, digest)
            db.add(
                EmailArtifact(
                    investigation_id=investigation.id,
                    artifact_hash=digest,
                    storage_reference=reference,
                    original_filename=filename,
                    file_size=len(raw),
                    parsed_metadata=None,
                )
            )
            db.add(AnalysisJob(investigation_id=investigation.id, status="queued", stage="queued", progress=0))
            log_activity(
                db,
                action="demo_sample_seeded",
                description="Synthetic demo sample submitted for analysis.",
                investigation_id=investigation.id,
                user_id=user_id,
                details={"sample": filename, "sha256": digest[:16]},
            )
            db.commit()
            investigation_id = investigation.id

            if args.no_analyze:
                created += 1
                continue
            from app.services.analysis.orchestrator import process_investigation_analysis

            db.expire_all()
            try:
                outcome = process_investigation_analysis(db, investigation_id)
                if outcome.get("status") == "failed":
                    failed += 1
                else:
                    created += 1
            except Exception as exc:  # noqa: BLE001 - one sample must not abort the seed
                db.rollback()
                failed += 1
                print(f"Analysis failed for {filename}: {type(exc).__name__}: {str(exc)[:160]}", file=sys.stderr)

        if not args.no_analyze:
            db.expire_all()
            runtime = get_runtime_settings(db)
            result = rebuild_campaigns(db, float(runtime.get("correlation_threshold", 0.55)))
            log_activity(
                db,
                action="demo_data_seeded",
                description="Synthetic demo corpus loaded and correlated.",
                user_id=user_id,
                details={
                    "created": created,
                    "skipped_duplicates": skipped,
                    "failed": failed,
                    "campaigns": result.get("campaigns"),
                },
            )
            db.commit()
            print(
                f"Seeded {created} sample investigation(s); skipped {skipped} duplicate(s); {failed} failed. "
                f"Campaigns: {result.get('campaigns')}."
            )
        else:
            print(f"Queued {created} sample investigation(s) without running analysis; skipped {skipped} duplicate(s).")
    finally:
        db.close()
    return 0


def cmd_rebuild_campaigns(args: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        runtime = get_runtime_settings(db)
        threshold = args.threshold if args.threshold is not None else float(runtime.get("correlation_threshold", 0.55))
        result = rebuild_campaigns(db, threshold)
        log_activity(
            db,
            action="campaigns_rebuilt",
            description="Campaigns rebuilt from CLI.",
            details={"threshold": threshold, "result": result},
        )
        db.commit()
        print(json.dumps({**result, "threshold": threshold}, indent=2))
    finally:
        db.close()
    return 0


def cmd_retention(args: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        if args.dry_run:
            print(json.dumps(retention_preview(db), indent=2))
            return 0
        admin = db.execute(select(User).where(User.role == "admin").order_by(User.created_at.asc())).scalars().first()
        result = run_retention_cleanup(db, user_id=admin.id if admin else None)
        print(json.dumps(result, indent=2))
    finally:
        db.close()
    return 0


def cmd_user_list(_: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        rows = db.execute(select(User).order_by(User.username.asc())).scalars().all()
        for user in rows:
            print(f"{user.username}\t{user.email}\t{user.role}\tactive={user.is_active}")
        print(f"{len(rows)} user(s).")
    finally:
        db.close()
    return 0


def cmd_users_count(_: argparse.Namespace) -> int:
    db = SessionLocal()
    try:
        print(int(db.execute(select(func.count()).select_from(User)).scalar_one()))
    finally:
        db.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="PhishLab administration CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-db", help="Apply database migrations and bootstrap the first administrator")
    p.add_argument("--create-only", action="store_true", help="Create tables from metadata instead of running Alembic")
    p.add_argument("--no-bootstrap", action="store_true", help="Do not create an initial administrator")
    p.set_defaults(func=cmd_init_db)

    p = sub.add_parser("create-admin", help="Create an administrator account")
    p.add_argument("--username", required=True)
    p.add_argument("--email", required=True)
    p.add_argument("--password", default="", help="Omit to prompt securely or generate a random password")
    p.set_defaults(func=cmd_create_admin)

    p = sub.add_parser("reset-password", help="Reset a user's password (existing sessions remain valid until they expire)")
    p.add_argument("--username", required=True)
    p.add_argument("--password", default="")
    p.set_defaults(func=cmd_reset_password)

    p = sub.add_parser("seed-demo", help="Load the synthetic sample corpus and analyse it")
    p.add_argument("--samples-dir", default="")
    p.add_argument("--duplicates", action="store_true", help="Seed duplicates of samples that were already loaded")
    p.add_argument("--no-analyze", action="store_true")
    p.set_defaults(func=cmd_seed_demo)

    p = sub.add_parser("rebuild-campaigns", help="Delete and rebuild all campaign groupings")
    p.add_argument("--threshold", type=float, default=None)
    p.set_defaults(func=cmd_rebuild_campaigns)

    p = sub.add_parser("retention-cleanup", help="Apply data-retention deletion rules")
    p.add_argument("--dry-run", action="store_true")
    p.set_defaults(func=cmd_retention)

    p = sub.add_parser("list-users", help="List user accounts")
    p.set_defaults(func=cmd_user_list)

    p = sub.add_parser("users-count", help="Print the number of user accounts")
    p.set_defaults(func=cmd_users_count)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except Exception as exc:  # noqa: BLE001 - CLI reports concise error
        print(f"Command failed: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
