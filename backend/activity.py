
"""Activity log helpers backed by Database (Neon PostgreSQL or SQLite)."""


def log(db, user_id, kind, status, file_id="", file_name="", file_size=0, segments=0, metrics=None, detail=""):
    db.log_activity(user_id, kind, status, file_id, file_name, file_size, segments, metrics, detail)


def recent(db, user_id, limit=10):
    return db.recent_activity(user_id, limit)


def counts(db, user_id):
    return db.activity_counts(user_id)


def performance(db, user_id, limit=30):
    return db.performance_records(user_id, limit)
