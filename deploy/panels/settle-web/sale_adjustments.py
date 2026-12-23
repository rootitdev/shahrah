"""One-off operator maintenance. Call within an explicit write transaction."""
GIB = 1024**3


def require(condition):
    if not condition:
        raise ValueError("Source changed or adjustment already recorded. Reconcile again.")


def correct(db, *, order_id, admin, uid, previous_gib, purchased_gib, rate, settlement_id=None):
    """Correct a verified renewal. No updates to cash, payments or seller balances."""
    require(db.in_transaction)
    db.execute("""CREATE TABLE IF NOT EXISTS sale_adjustment(
        order_id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
        settlement_id INTEGER, previous_bytes INTEGER NOT NULL, corrected_bytes INTEGER NOT NULL,
        change_bytes INTEGER NOT NULL, rate INTEGER NOT NULL, change_toman INTEGER NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reason TEXT NOT NULL)""")
    require(not db.execute("SELECT 1 FROM sale_adjustment WHERE order_id=?", (order_id,)).fetchone())
    row = db.execute("""SELECT o.username,o.paid_ts,t.last_limit,l.billed_bytes,
        u.data_limit,s.price FROM pay_order o
        JOIN user_track t ON t.user_id=o.user_id AND t.admin_id=o.admin_id AND t.deleted=0
        JOIN ledger l ON l.user_id=o.user_id AND l.admin_id=o.admin_id
        JOIN seller s ON s.admin_id=o.admin_id
        JOIN pg.users u ON u.id=o.user_id AND u.admin_id=o.admin_id
            AND u.username=o.username AND t.username=o.username
        WHERE o.id=? AND o.admin_id=? AND o.user_id=? AND o.status='paid'
        AND o.gib=? AND o.is_signup=0 AND julianday(u.created_at)<=julianday(o.paid_ts,'unixepoch')""",
        (order_id,admin,uid,purchased_gib)).fetchone()
    old, new = previous_gib*GIB, purchased_gib*GIB
    require(row and 0 < new < old and rate > 0)
    require(tuple(row[2:]) == (old, old if settlement_id else 0, new, rate))
    require(not db.execute("SELECT 1 FROM pay_order WHERE user_id=? AND status='paid' AND paid_ts>?",
                           (uid,row[1])).fetchone())
    items = list(db.execute("""SELECT s.id,i.delta,i.new_limit FROM settlement s
        JOIN settlement_item i ON i.settlement_id=s.id WHERE s.admin_id=? AND i.user_id=?
        AND s.ts>=?""", (admin,uid,row[1])))
    require([tuple(i) for i in items] == ([(settlement_id,old,old)] if settlement_id else []))
    if settlement_id:
        require(db.execute("SELECT 1 FROM settlement WHERE id=? AND kind='charge' AND delta_bytes*?=toman*?",
                           (settlement_id, rate, GIB)).fetchone())
        db.execute("UPDATE ledger SET billed_bytes=? WHERE admin_id=? AND user_id=?", (new,admin,uid))
    db.execute("UPDATE user_track SET last_limit=? WHERE admin_id=? AND user_id=?", (new,admin,uid))
    db.execute("""INSERT INTO sale_adjustment(order_id,admin_id,user_id,settlement_id,
        previous_bytes,corrected_bytes,change_bytes,rate,change_toman,reason)
        VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (order_id,admin,uid,settlement_id,old,new,new-old,rate,(purchased_gib-previous_gib)*rate,
         "اصلاح سقف قدیمی پس از تمدید تأییدشده"))
