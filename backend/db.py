import os, re
from pathlib import Path
import pymysql
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name(".env"))
SCHEMA = Path(__file__).resolve().parent.parent / "database" / "schema.sql"


def query(sql, args=(), many=False):
    """Run one statement. SELECT returns rows, anything else returns the last insert id."""
    con = pymysql.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"), port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "root"), password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "lookalike"), autocommit=True, connect_timeout=3,
        cursorclass=pymysql.cursors.DictCursor)
    try:
        with con.cursor() as cur:
            (cur.executemany if many else cur.execute)(sql, args or None)
            return cur.fetchall() if sql.lstrip().upper().startswith(("SELECT", "SHOW")) else cur.lastrowid
    finally:
        con.close()


def migrate():
    """Create missing tables and columns. Never drops data."""
    for stmt in re.findall(r"CREATE TABLE IF NOT EXISTS.*?\);", SCHEMA.read_text(), re.S):
        query(stmt)
    wanted = {"url_scans": {"url": "TEXT", "hostname": "VARCHAR(253)", "risk_score": "INT DEFAULT 0",
                            "risk_level": "VARCHAR(10)", "indicators": "TEXT", "source": "VARCHAR(20) DEFAULT 'web'",
                            "scanned_at": "TIMESTAMP DEFAULT CURRENT_TIMESTAMP"},
              "alerts": {"url": "TEXT"}}
    for table, columns in wanted.items():
        have = {r["Field"] for r in query(f"SHOW COLUMNS FROM {table}")}
        for name, kind in columns.items():
            if name not in have:
                query(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
    query("ALTER TABLE alerts MODIFY candidate_id INT NULL")
    # Per-user data. Rows created before accounts existed keep user_id NULL and are hidden.
    for table in ("target_domains", "url_scans", "alerts", "reports"):
        if "user_id" not in {r["Field"] for r in query(f"SHOW COLUMNS FROM {table}")}:
            query(f"ALTER TABLE {table} ADD COLUMN user_id INT NULL")
    for table, old, new, cols in (
            ("target_domains", "domain_name", "uq_user_domain", "user_id, domain_name"),
            ("candidate_domains", "candidate_domain", "uq_target_candidate", "target_id, candidate_domain")):
        have = {r["Key_name"] for r in query(f"SHOW INDEX FROM {table}")}
        if new not in have:
            query(f"ALTER TABLE {table} ADD UNIQUE KEY {new} ({cols})")
        if old in have:
            query(f"ALTER TABLE {table} DROP INDEX {old}")


if __name__ == "__main__":
    migrate()
    print("Database is up to date.")
