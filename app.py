
import os
import csv
import io
import sqlite3
import traceback
import joblib
import webbrowser

from threading import Timer
from datetime import datetime

from flask import Flask, render_template, request, jsonify, Response

# =====================================================
# SENTINELX CONFIGURATION
# =====================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(BASE_DIR, "phishing_model.pkl")
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DATABASE_DIR, "scans.db")

APP_URL = "http://127.0.0.1:5000"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

os.makedirs(DATABASE_DIR, exist_ok=True)

# =====================================================
# LOAD AI MODEL
# =====================================================

model = None
MODEL_STATUS = "INACTIVE"

try:
    if os.path.exists(MODEL_PATH):
        model = joblib.load(MODEL_PATH)
        MODEL_STATUS = "ACTIVE"
        print("SUCCESS: AI MODEL LOADED")
    else:
        MODEL_STATUS = "NOT FOUND"
        print("ERROR: phishing_model.pkl not found")

except Exception as error:
    MODEL_STATUS = "ERROR"
    print("MODEL LOADING ERROR:", error)


# =====================================================
# DATABASE CONNECTION
# =====================================================

def get_db_connection():
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


# =====================================================
# DATABASE INITIALIZATION
# =====================================================

def init_database():
    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_text TEXT NOT NULL,
            result TEXT NOT NULL,
            confidence REAL NOT NULL,
            scanned_at TEXT NOT NULL,
            risk_score INTEGER DEFAULT 0,
            threat_level TEXT DEFAULT 'LOW',
            indicators TEXT DEFAULT '',
            ml_prediction TEXT DEFAULT '',
            email TEXT DEFAULT '',
            detection TEXT DEFAULT ''
        )
    """)

    existing_columns = {
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(scans)"
        ).fetchall()
    }

    optional_columns = {
        "risk_score": "INTEGER DEFAULT 0",
        "threat_level": "TEXT DEFAULT 'LOW'",
        "indicators": "TEXT DEFAULT ''",
        "ml_prediction": "TEXT DEFAULT ''",
        "email": "TEXT DEFAULT ''",
        "detection": "TEXT DEFAULT ''"
    }

    for column, definition in optional_columns.items():
        if column not in existing_columns:
            cursor.execute(
                f"ALTER TABLE scans ADD COLUMN {column} {definition}"
            )

    connection.commit()
    connection.close()

    print("SUCCESS: DATABASE READY")
    print("DATABASE PATH:", DB_PATH)


init_database()


# =====================================================
# NORMALIZE PREDICTION
# =====================================================

def normalize_prediction(prediction):

    label = str(prediction).strip().lower()

    fraud_labels = [
        "phishing", "fraud", "spam", "scam",
        "malicious", "unsafe", "1", "true"
    ]

    safe_labels = [
        "legitimate", "ham", "safe", "normal",
        "genuine", "benign", "0", "false"
    ]

    if label in fraud_labels:
        return "FRAUD"

    if label in safe_labels:
        return "LEGITIMATE"

    if any(word in label for word in [
        "phish", "fraud", "scam", "malicious"
    ]):
        return "FRAUD"

    return "LEGITIMATE"


# =====================================================
# SUSPICIOUS INDICATORS
# =====================================================

def analyze_indicators(email_text):

    text = email_text.lower()

    suspicious_keywords = [
        "urgent",
        "verify your account",
        "account suspended",
        "password",
        "click here",
        "login immediately",
        "bank details",
        "otp",
        "won a prize",
        "claim your reward",
        "limited time",
        "payment required",
        "confirm your identity",
        "free gift",
        "send money",
        "update your account",
        "security alert",
        "unusual activity",
        "gift card",
        "wire transfer"
    ]

    indicators = []

    for keyword in suspicious_keywords:
        if keyword in text:
            indicators.append(
                "Suspicious phrase detected: " + keyword
            )

    if "http://" in text:
        indicators.append("Unencrypted HTTP link detected")

    if "https://" in text:
        indicators.append("Web link detected; verify its domain")

    if len(text) < 20:
        indicators.append("Short message; limited analysis context")

    return indicators


# =====================================================
# RISK SCORE
# =====================================================

def calculate_risk(result, confidence, indicators):

    if result == "FRAUD":
        risk_score = max(60, int(confidence))
    else:
        risk_score = max(0, 100 - int(confidence))

    risk_score += min(len(indicators) * 3, 20)
    risk_score = min(risk_score, 100)

    if risk_score >= 70:
        threat_level = "HIGH"
    elif risk_score >= 35:
        threat_level = "MEDIUM"
    else:
        threat_level = "LOW"

    return risk_score, threat_level


# =====================================================
# DATABASE SAVE
# =====================================================

def save_scan(
    email_text,
    result,
    confidence,
    risk_score,
    threat_level,
    indicators,
    ml_prediction
):

    connection = get_db_connection()

    try:
        cursor = connection.cursor()

        table_info = cursor.execute(
            "PRAGMA table_info(scans)"
        ).fetchall()

        current_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        values = {
            "email_text": email_text,
            "email": email_text,
            "result": result,
            "confidence": confidence,
            "scanned_at": current_time,
            "risk_score": risk_score,
            "threat_level": threat_level,
            "indicators": " | ".join(indicators),
            "ml_prediction": ml_prediction,
            "detection": result,
            "status": result,
            "classification": result,
            "created_at": current_time,
            "timestamp": current_time,
            "date": current_time
        }

        insert_columns = []
        insert_values = []

        for info in table_info:

            column = info["name"]

            if column == "id":
                continue

            if column in values:
                insert_columns.append(column)
                insert_values.append(values[column])

            elif info["notnull"] and info["dflt_value"] is None:

                connection.close()

                raise ValueError(
                    "Unsupported required database column: "
                    + column
                )

        columns_sql = ", ".join(
            '"' + column.replace('"', '""') + '"'
            for column in insert_columns
        )

        placeholders = ", ".join(
            ["?"] * len(insert_columns)
        )

        query = (
            f"INSERT INTO scans ({columns_sql}) "
            f"VALUES ({placeholders})"
        )

        cursor.execute(query, insert_values)

        scan_id = cursor.lastrowid

        connection.commit()

        return scan_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# =====================================================
# HOME PAGE
# =====================================================

@app.route("/")
def index():

    return render_template(
        "index.html",
        model_status=MODEL_STATUS
    )


# =====================================================
# SCAN EMAIL / SMS / MESSAGE API
# =====================================================

@app.route("/scan", methods=["POST"])
@app.route("/api/scan", methods=["POST"])
def scan_email():

    try:

        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            data = request.form.to_dict()

        # Support multiple frontend input names
        email_text = (
            data.get("email")
            or data.get("email_text")
            or data.get("email_content")
            or data.get("message")
            or data.get("text")
            or data.get("content")
            or data.get("scan_text")
            or data.get("message_content")
            or ""
        )

        email_text = str(email_text).strip()

        if not email_text:

            return jsonify({
                "success": False,
                "error": "Please enter email or message content."
            }), 400

        if len(email_text) > 10000:

            return jsonify({
                "success": False,
                "error": "Maximum 10000 characters allowed."
            }), 400

        if model is None:

            return jsonify({
                "success": False,
                "error": "AI model is not loaded. Check phishing_model.pkl."
            }), 500

        # ML PREDICTION
        raw_prediction = model.predict([email_text])[0]

        ml_prediction = str(raw_prediction)

        result = normalize_prediction(raw_prediction)

        # CONFIDENCE CALCULATION
        confidence = 85.0

        if hasattr(model, "predict_proba"):

            probabilities = model.predict_proba([email_text])[0]

            classes = getattr(model, "classes_", None)

            if classes is not None:

                predicted_index = list(classes).index(
                    raw_prediction
                )

                confidence = (
                    float(probabilities[predicted_index]) * 100
                )

            else:

                confidence = float(max(probabilities)) * 100

        confidence = round(confidence, 2)

        # INDICATORS
        indicators = analyze_indicators(email_text)

        # RISK SCORE
        risk_score, threat_level = calculate_risk(
            result,
            confidence,
            indicators
        )

        # SAVE DATABASE
        scan_id = save_scan(
            email_text=email_text,
            result=result,
            confidence=confidence,
            risk_score=risk_score,
            threat_level=threat_level,
            indicators=indicators,
            ml_prediction=ml_prediction
        )

        # API RESPONSE
        return jsonify({

            "success": True,

            "scan_id": scan_id,

            "result": result,

            "classification": (
                "PHISHING"
                if result == "FRAUD"
                else "LEGITIMATE"
            ),

            "predicted_label": (
                "PHISHING"
                if result == "FRAUD"
                else "LEGITIMATE"
            ),

            "ml_prediction": ml_prediction,

            "confidence": confidence,

            "risk_score": risk_score,

            "threat_level": threat_level,

            "indicators": indicators,

            "message": (
                "Potential phishing or fraud detected."
                if result == "FRAUD"
                else "No phishing classification detected."
            ),

            "scanned_at": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )

        })

    except Exception as error:

        print("\n========== SCAN ERROR ==========")
        print(error)
        traceback.print_exc()
        print("================================\n")

        return jsonify({
            "success": False,
            "error": "Scan failed: " + str(error)
        }), 500


# =====================================================
# ANALYTICS API
# =====================================================

@app.route("/analytics")
@app.route("/api/analytics")
def analytics():

    try:

        connection = get_db_connection()

        total_scans = connection.execute(
            "SELECT COUNT(*) FROM scans"
        ).fetchone()[0]

        fraud_detected = connection.execute(
            "SELECT COUNT(*) FROM scans WHERE result='FRAUD'"
        ).fetchone()[0]

        legitimate_detected = connection.execute(
            "SELECT COUNT(*) FROM scans WHERE result='LEGITIMATE'"
        ).fetchone()[0]

        average_confidence = connection.execute(
            "SELECT AVG(confidence) FROM scans"
        ).fetchone()[0]

        connection.close()

        return jsonify({

            "success": True,

            "total_scans": total_scans,

            "fraud_detected": fraud_detected,

            "legitimate_detected": legitimate_detected,

            "safe_messages": legitimate_detected,

            "average_confidence": round(
                average_confidence or 0, 2
            ),

            "model_status": MODEL_STATUS

        })

    except Exception as error:

        traceback.print_exc()

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


# =====================================================
# SCAN HISTORY
# =====================================================

@app.route("/history")
@app.route("/api/history")
def scan_history():

    try:

        connection = get_db_connection()

        rows = connection.execute("""
            SELECT
                id,
                email_text,
                result,
                confidence,
                scanned_at,
                risk_score,
                threat_level,
                indicators
            FROM scans
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

        connection.close()

        history = []

        for row in rows:

            history.append({

                "id": row["id"],

                "email_text": row["email_text"],

                "preview": row["email_text"][:100],

                "result": row["result"],

                "classification": (
                    "PHISHING"
                    if row["result"] == "FRAUD"
                    else "LEGITIMATE"
                ),

                "confidence": row["confidence"],

                "scanned_at": row["scanned_at"],

                "risk_score": row["risk_score"],

                "threat_level": row["threat_level"],

                "indicators": row["indicators"]

            })

        return jsonify({

            "success": True,

            "history": history,

            "total": len(history)

        })

    except Exception as error:

        traceback.print_exc()

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


# =====================================================
# CSV EXPORT
# =====================================================

@app.route("/export")
@app.route("/api/export")
def export_csv():

    try:

        connection = get_db_connection()

        rows = connection.execute("""
            SELECT
                id,
                email_text,
                result,
                confidence,
                risk_score,
                threat_level,
                indicators,
                scanned_at
            FROM scans
            ORDER BY id DESC
        """).fetchall()

        connection.close()

        output = io.StringIO()

        writer = csv.writer(output)

        writer.writerow([
            "Scan ID",
            "Email / Message",
            "Classification",
            "Confidence",
            "Risk Score",
            "Threat Level",
            "Indicators",
            "Scanned At"
        ])

        for row in rows:

            writer.writerow([
                row["id"],
                row["email_text"],
                row["result"],
                row["confidence"],
                row["risk_score"],
                row["threat_level"],
                row["indicators"],
                row["scanned_at"]
            ])

        return Response(

            output.getvalue(),

            mimetype="text/csv",

            headers={
                "Content-Disposition":
                "attachment; filename=SentinelX_Scan_Report.csv"
            }

        )

    except Exception as error:

        traceback.print_exc()

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


# =====================================================
# SYSTEM HEALTH
# =====================================================

@app.route("/health")
@app.route("/api/health")
def system_health():

    database_status = "CONNECTED"

    try:

        connection = get_db_connection()

        connection.execute("SELECT 1")

        connection.close()

    except Exception:

        database_status = "ERROR"

    return jsonify({

        "success": True,

        "platform": "SentinelX Security Platform",

        "status": "ONLINE",

        "model_status": MODEL_STATUS,

        "database_status": database_status,

        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    })


# =====================================================
# AUTO OPEN CHROME
# =====================================================

def open_chrome():

    chrome_paths = [

        r"C:\Program Files\Google\Chrome\Application\chrome.exe",

        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",

        os.path.expandvars(
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"
        )

    ]

    for chrome_path in chrome_paths:

        if os.path.exists(chrome_path):

            webbrowser.register(
                "chrome_custom",
                None,
                webbrowser.BackgroundBrowser(chrome_path)
            )

            webbrowser.get(
                "chrome_custom"
            ).open_new_tab(APP_URL)

            print("SUCCESS: GOOGLE CHROME OPENED AUTOMATICALLY")

            return

    webbrowser.open_new_tab(APP_URL)

    print("OPENING WEBSITE IN DEFAULT BROWSER")


# =====================================================
# START APPLICATION
# =====================================================

if __name__ == "__main__":

    print("\n====================================")
    print(" SENTINELX SECURITY PLATFORM")
    print("====================================")
    print("AI MODEL STATUS:", MODEL_STATUS)
    print("DATABASE:", DB_PATH)
    print("DASHBOARD:", APP_URL)
    print("====================================\n")

    Timer(2, open_chrome).start()

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False
    )
