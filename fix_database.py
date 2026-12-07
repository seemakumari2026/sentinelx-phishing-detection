
import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database", "scans.db")

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)

connection = sqlite3.connect(DB_PATH)
cursor = connection.cursor()

# Create table if it does not exist
cursor.execute("""
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT
)
""")

# Check existing columns
cursor.execute("PRAGMA table_info(scans)")
existing_columns = {
    column[1] for column in cursor.fetchall()
}

# Add missing columns without deleting old records
required_columns = {
    "email": "TEXT",
    "detection": "TEXT",
    "confidence": "REAL",
    "risk_score": "INTEGER",
    "threat_level": "TEXT",
    "indicators": "TEXT",
    "ml_prediction": "TEXT",
    "scanned_at": "TEXT"
}

for column_name, column_type in required_columns.items():
    if column_name not in existing_columns:
        cursor.execute(
            f"ALTER TABLE scans ADD COLUMN {column_name} {column_type}"
        )
        print(f"Added column: {column_name}")

connection.commit()

cursor.execute("PRAGMA table_info(scans)")
print("\nUpdated scans table:")
for column in cursor.fetchall():
    print(column[1])

connection.close()

print("\nSUCCESS: Database structure updated!")
