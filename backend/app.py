
from flask import (
Flask,
jsonify,
render_template,
request,
send_file
)

from reportlab.platypus import (
SimpleDocTemplate,
Paragraph,
Spacer
)

from reportlab.lib.styles import (
getSampleStyleSheet
)

import joblib
import numpy as np
import sqlite3
from datetime import datetime
import database

app = Flask(__name__)

# Load Trained Model
model = joblib.load("../model/random_forest_ids.pkl")

# Runtime Memory
prediction_history = []
attack_logs = []

MODEL_ACCURACY = "77.35%"
MODEL_NAME = "Random Forest"
DATASET_NAME = "NSL-KDD"

last_alert = "None"

protocol_name = {
    0: "TCP",
    1: "UDP",
    2: "ICMP"
}


@app.route("/")
def home():

    return jsonify({
        "message": "AI Intrusion Detection System Running",
        "status": "success"
    })


@app.route("/dashboard")
def dashboard():

    return render_template(
        "dashboard.html"
    )


@app.route("/health")
def health():

    return jsonify({
        "model_loaded": True,
        "status": "healthy"
    })


@app.route("/stats")
def stats():

    total_predictions = len(
        prediction_history
    )

    attack_count = sum(
        1 for item in prediction_history
        if item["prediction"] == "Attack"
    )

    normal_count = sum(
        1 for item in prediction_history
        if item["prediction"] == "Normal"
    )

    conn = sqlite3.connect(
        "ids.db"
    )

    cursor = conn.cursor()

    cursor.execute(
    """
    SELECT COUNT(*)
    FROM attack_logs
    WHERE severity='Critical'
    """
    )

    critical_count = cursor.fetchone()[0]

    conn.close()

    threat_percent = 0

    if total_predictions > 0:

        threat_percent = round(
            (attack_count / total_predictions)
            * 100,
            2
        )

    return jsonify({

        "accuracy": MODEL_ACCURACY,

        "model": MODEL_NAME,

        "dataset": DATASET_NAME,

        "total_predictions":
        total_predictions,

        "attack_count":
        attack_count,

        "normal_count":
        normal_count,

        "critical_count":
        critical_count,

        "threat_percent":
        threat_percent,

        "last_alert":
        last_alert

    })


@app.route(
    "/predict",
    methods=["POST"]
)
def predict():

    global last_alert

    try:

        data = request.json

        duration = float(
            data["duration"]
        )

        protocol = float(
            data["protocol"]
        )

        src_bytes = float(
            data["src_bytes"]
        )

        dst_bytes = float(
            data["dst_bytes"]
        )

        sample_data = np.zeros(
            (1, 41)
        )

        sample_data[0][0] = duration
        sample_data[0][1] = protocol
        sample_data[0][2] = src_bytes
        sample_data[0][3] = dst_bytes

        attack_score = 0

        if duration > 5000:
            attack_score += 1

        if src_bytes > 1000000:
            attack_score += 1

        if dst_bytes > 1000000:
            attack_score += 1

        if (
            protocol == 2
            and
            src_bytes > 100000
        ):
            attack_score += 1

        severity = "Low"

        if attack_score >= 4:

            severity = "Critical"

        elif attack_score >= 3:

            severity = "High"

        elif attack_score >= 2:

            severity = "Medium"

        if attack_score >= 2:

            result = "Attack"

        else:

            prediction = model.predict(
                sample_data
            )

            result = (
                "Attack"
                if prediction[0] == 1
                else "Normal"
            )

        current_time = (
            datetime.now()
            .strftime(
                "%d-%b-%Y %H:%M:%S"
            )
        )

        if result == "Attack":

            last_alert = current_time

            protocol_text = (
                protocol_name.get(
                    int(protocol),
                    "Unknown"
                )
            )

            attack_logs.append({

                "time":
                current_time,

                "protocol":
                protocol_text,

                "duration":
                duration,

                "src_bytes":
                src_bytes,

                "dst_bytes":
                dst_bytes,

                "attack_score":
                attack_score,

                "severity":
                severity

            })

            conn = sqlite3.connect(
                "ids.db"
            )

            cursor = conn.cursor()

            cursor.execute(
            """
            INSERT INTO attack_logs
            (
            time,
            protocol,
            duration,
            src_bytes,
            dst_bytes,
            attack_score,
            severity
            )
            VALUES
            (?,?,?,?,?,?,?)
            """,
            (
            current_time,
            protocol_text,
            duration,
            src_bytes,
            dst_bytes,
            attack_score,
            severity
            )
            )

            conn.commit()
            conn.close()

        prediction_history.append({

            "prediction":
            result,

            "time":
            current_time

        })

        return jsonify({

            "prediction":
            result,

            "time":
            current_time,

            "attack_score":
            attack_score,

            "severity":
            severity

        })

    except Exception as e:

        return jsonify({

            "error":
            str(e)

        }), 500


@app.route("/history")
def history():

    return jsonify(
        prediction_history
    )


@app.route("/timeline")
def timeline():

    return jsonify(
        prediction_history[-20:]
    )


@app.route("/attack-logs")
def attack_logs_api():

    conn = sqlite3.connect(
        "ids.db"
    )

    cursor = conn.cursor()

    cursor.execute("""
    SELECT
    time,
    protocol,
    attack_score,
    severity
    FROM attack_logs
    ORDER BY id DESC
    """)

    rows = cursor.fetchall()

    conn.close()

    logs = []

    for row in rows:

        logs.append({

            "time": row[0],

            "protocol": row[1],

            "attack_score": row[2],

            "severity": row[3]

        })

    return jsonify(logs)


@app.route("/model-info")
def model_info():

    return jsonify({

        "model":
        MODEL_NAME,

        "accuracy":
        MODEL_ACCURACY,

        "dataset":
        DATASET_NAME,

        "features":
        41

    })


@app.route("/export")
def export():

    conn = sqlite3.connect(
        "ids.db"
    )

    cursor = conn.cursor()

    cursor.execute("""
    SELECT *
    FROM attack_logs
    ORDER BY id DESC
    """)

    rows = cursor.fetchall()

    conn.close()

    logs = []

    for row in rows:

        logs.append({

            "id": row[0],

            "time": row[1],

            "protocol": row[2],

            "duration": row[3],

            "src_bytes": row[4],

            "dst_bytes": row[5],

            "attack_score": row[6],

            "severity": row[7]

        })

    return jsonify(logs)



@app.route("/report")
def report():

    conn = sqlite3.connect(
        "ids.db"
    )

    cursor = conn.cursor()

    cursor.execute(
    """
    SELECT COUNT(*)
    FROM attack_logs
    """
    )

    total_attacks = cursor.fetchone()[0]

    cursor.execute(
    """
    SELECT COUNT(*)
    FROM attack_logs
    WHERE severity='Critical'
    """
    )

    critical_alerts = cursor.fetchone()[0]

    conn.close()

    pdf_file = "security_report.pdf"

    doc = SimpleDocTemplate(
        pdf_file
    )

    styles = getSampleStyleSheet()

    content = []

    content.append(
        Paragraph(
            "AI Intrusion Detection System Report",
            styles["Title"]
        )
    )

    content.append(
        Spacer(1, 20)
    )

    content.append(
        Paragraph(
            f"Model : {MODEL_NAME}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Accuracy : {MODEL_ACCURACY}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Dataset : {DATASET_NAME}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Total Predictions : {len(prediction_history)}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Total Attacks : {total_attacks}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Critical Alerts : {critical_alerts}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Last Alert : {last_alert}",
            styles["BodyText"]
        )
    )

    content.append(
        Paragraph(
            f"Generated On : {datetime.now()}",
            styles["BodyText"]
        )
    )

    doc.build(content)

    return send_file(
        pdf_file,
        as_attachment=True
    )







if __name__ == "__main__":

    app.run(

        host="0.0.0.0",

        port=5000,

        debug=True

    )
