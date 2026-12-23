"""Apply supplemental quota charges from PasarGuard's recorded CAT counters.

The native PasarGuard job owns counter resets and raw usage. Checkpoints and
supplemental balance changes share the same SQLite transaction.
"""
import argparse
import json
import sqlite3
from contextlib import closing
from decimal import Decimal
from pathlib import Path

from instagram_multiplier import is_cat_tag, load_settings, tag_for


def apply_extra(db: sqlite3.Connection, settings, *, node_id: int | None = None, rates=None) -> dict[int, int]:
    """Process committed outbound history. A first run establishes a baseline."""
    selected = {tag_for(uid): uid for uid in settings.user_ids} if settings.enabled else {}
    factor = Decimal(str(settings.multiplier)) - 1
    if not factor.is_finite() or not Decimal(0) <= factor <= Decimal(9):
        raise ValueError("Invalid multiplier")
    if db.in_transaction:
        raise ValueError("A dedicated SQLite connection is required")
    charged: dict[int, int] = {}
    factors = {}
    for tag, uid in selected.items():
        value = Decimal(str((rates or {}).get(str(uid), settings.multiplier))) - 1
        if not value.is_finite() or not 0 <= value <= 9:
            raise ValueError("Invalid user multiplier")
        factors[tag] = str(value.normalize())
    policy = json.dumps([str(factor.normalize()), sorted(selected), sorted(set(settings.domains)), node_id, factors])
    db.execute("BEGIN IMMEDIATE")
    with db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS shahrah_ig_checkpoint (
                bucket_id INTEGER PRIMARY KEY, node_id INTEGER NOT NULL,
                tag TEXT NOT NULL, bucket TEXT NOT NULL, bytes INTEGER NOT NULL,
                fraction TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS shahrah_ig_policy (
                id INTEGER PRIMARY KEY CHECK (id=1), policy TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS shahrah_ig_usage (
                node_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                bucket TEXT NOT NULL,
                category_bytes INTEGER NOT NULL,
                extra_bytes INTEGER NOT NULL,
                PRIMARY KEY (node_id, user_id, bucket)
            )
        """)
        previous = db.execute("SELECT policy FROM shahrah_ig_policy WHERE id=1").fetchone()
        old_policy = json.loads(previous[0]) if previous else ["0", [], [], None]
        prior_rates = old_policy[4] if len(old_policy) > 4 else dict.fromkeys(old_policy[1], old_policy[0])
        stable = {tag for tag, rate in factors.items() if prior_rates.get(tag) == rate
                  and old_policy[2:4] == [sorted(set(settings.domains)), node_id]}
        db.execute("CREATE INDEX IF NOT EXISTS ig_usage_day ON shahrah_ig_usage(bucket, user_id)")
        if previous != (policy,):
            db.execute("CREATE TABLE IF NOT EXISTS shahrah_ig_changes(ts TEXT, policy TEXT)")
            db.execute("INSERT INTO shahrah_ig_changes VALUES(datetime('now'), ?)", (policy,))
        # A returning account must not inherit traffic accumulated while paused.
        if set(factors) - stable:
            db.executemany("DELETE FROM shahrah_ig_checkpoint WHERE tag=?",
                           [(tag,) for tag in set(factors) - stable])
        rows = db.execute("""
            SELECT o.id, o.node_id, o.outbound_tag, CAST(o.created_at AS TEXT), o.uplink, o.downlink,
                   c.node_id, c.tag, c.bucket, c.bytes, c.fraction
            FROM node_outbound_usages AS o LEFT JOIN shahrah_ig_checkpoint AS c ON c.bucket_id=o.id
            WHERE o.outbound_tag GLOB 'CAT-instagram-u*'
              AND (? IS NULL OR o.node_id = ?)
              AND (c.bucket_id IS NULL OR o.uplink+o.downlink != c.bytes
                   OR o.node_id != c.node_id OR o.outbound_tag != c.tag
                   OR CAST(o.created_at AS TEXT) != c.bucket)
        """, (node_id, node_id))
        for row in rows.fetchall():
            pk, node, tag, bucket, up, down, old_node, old_tag, old_bucket, old, fraction = row
            if not is_cat_tag(tag) or min(up, down) < 0:
                continue
            total = up + down
            same_bucket = (node, tag, bucket) == (old_node, old_tag, old_bucket)
            prior = old if same_bucket else 0
            same_policy = tag in stable
            uid = selected.get(tag)
            extra, remainder = 0, Decimal(0)
            if same_policy and uid is not None and total >= prior:
                exact = (total - prior) * Decimal(factors[tag]) + Decimal(fraction if same_bucket else "0")
                extra = int(exact)
                remainder = exact - extra
            db.execute("""
                INSERT OR REPLACE INTO shahrah_ig_checkpoint
                VALUES (?, ?, ?, ?, ?, ?)
            """, (pk, node, tag, bucket, total, str(remainder)))
            if not same_policy or uid is None or total <= prior:
                continue
            user = db.execute("SELECT admin_id FROM users WHERE id=?", (uid,)).fetchone()
            if user is None:
                continue
            db.execute("""
                INSERT INTO shahrah_ig_usage VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(node_id, user_id, bucket) DO UPDATE SET
                    category_bytes=category_bytes+excluded.category_bytes,
                    extra_bytes=extra_bytes+excluded.extra_bytes
            """, (node, uid, bucket, total-prior, extra))
            if not extra:
                continue
            db.execute("UPDATE users SET used_traffic=used_traffic+? WHERE id=?", (extra, uid))
            if user[0] is not None:
                db.execute("UPDATE admins SET used_traffic=used_traffic+? WHERE id=?", (extra, user[0]))
            charged[uid] = charged.get(uid, 0) + extra
        db.execute("INSERT OR REPLACE INTO shahrah_ig_policy VALUES (1, ?)", (policy,))
    return charged


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--node", type=int, help="Restrict accounting to this PasarGuard node")
    args = parser.parse_args()
    settings = load_settings()
    source = args.database.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(source, uri=True)) as live, closing(sqlite3.connect(":memory:")) as shadow:
        live.backup(shadow)
        before = shadow.execute("SELECT COUNT(*) FROM node_outbound_usages").fetchone()[0]
        applied = apply_extra(shadow, settings, node_id=args.node)
        if apply_extra(shadow, settings, node_id=args.node):
            raise RuntimeError("Duplicate supplemental charge")
        print(json.dumps({"outbound_rows": before, "accounts": len(applied), "extra_bytes": sum(applied.values())}))


if __name__ == "__main__":
    main()
