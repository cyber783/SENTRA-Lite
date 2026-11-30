import sqlite3
from config import DATABASE_PATH, SCHEMA_PATH

def get_connection():
    """Open a connection to the SQLite database."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3. Row  # read columnas by name, like row["username"]

    conn.execute("PRAGMA foreign_keys = ON") # make SQLITE enforce the links between tables

    return conn

def init_db():
    """Create all tables from schema.sql. Safe to run more than once."""
    with open(SCHEMA_PATH, "r", encoding= "utf-8") as f:
        schema = f.read()
    conn =get_connection()
    try:
        conn.executescript(schema)
        conn.commit()
    finally:
        conn.close()

if __name__ == "__main__":
    init_db()
    conn = get_connection()
    tables = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    conn.close()
    print("Database ready:", DATABASE_PATH)
    print("Tables:", ", ".join(t["name"] for t in tables))