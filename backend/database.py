import sqlite3

conn = sqlite3.connect(
    "ids.db"
)

cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS attack_logs (

id INTEGER PRIMARY KEY AUTOINCREMENT,

time TEXT,

protocol TEXT,

duration REAL,

src_bytes REAL,

dst_bytes REAL,

attack_score INTEGER,

severity TEXT

)
""")

conn.commit()

conn.close()

print("Database Created Successfully")