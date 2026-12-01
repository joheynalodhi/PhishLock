
from flask import Flask, request, jsonify, render_template
import pickle
from security_checks import analyze_security

app = Flask(__name__)


# =====================================
# LOAD TRAINED AI MODEL
# =====================================

with open("model/phishing_model.pkl", "rb") as file:
    model = pickle.load(file)

with open("model/vectorizer.pkl", "rb") as file:
    vectorizer = pickle.load(file)


# =====================================
# HOME PAGE
# =====================================

@app.route("/")
def home():
    return render_template("index.html")


# =====================================
# CHOOSE MESSAGE TYPE PAGE
# =====================================

@app.route("/choose")
def choose():
    return render_template("choose.html")


# =====================================
# MESSAGE ANALYZER PAGE
# =====================================

@app.route("/analyzer")
def analyzer():
    return render_template("analyzer.html")


# =====================================
# AI PREDICTION + SECURITY ANALYSIS
# =====================================

@app.route("/predict", methods=["POST"])
def predict():

    # Receive message from frontend
    data = request.get_json(silent=True)

    if not data or "message" not in data:
        return jsonify({
            "error": "Please provide a message"
        }), 400

    message = data["message"]

    if not isinstance(message, str) or not message.strip():
        return jsonify({
            "error": "Message cannot be empty"
        }), 400

    # ---------------------------------
    # AI MODEL PREDICTION
    # ---------------------------------

    message_tfidf = vectorizer.transform([message])

    prediction = model.predict(message_tfidf)[0]

    probabilities = model.predict_proba(message_tfidf)[0]

    confidence = max(probabilities) * 100

    if prediction == "Phishing":
        result = "Phishing"
    else:
        result = "Safe"

    # ---------------------------------
    # MEMBER 5 SECURITY ANALYSIS
    # ---------------------------------

    security_result = analyze_security(
        message,
        model_prediction=prediction
    )

    # ---------------------------------
    # URL RESULTS FOR FRONTEND
    # ---------------------------------

    url_results = []

    for item in security_result.get("urls", []):

        if item["dangerous"]:
            status = "Suspicious"
        else:
            status = "No suspicious pattern detected"

        url_results.append({
            "url": item["url"],
            "status": status,
            "reasons": item["reasons"]
        })

    # ---------------------------------
    # FINAL JSON RESPONSE
    # ---------------------------------

    return jsonify({

        "message": message,

        "prediction": result,

        "confidence": round(confidence, 2),

        "detected_urls": url_results,

        "security": security_result

    })


# =====================================
# RUN FLASK SERVER
# =====================================

if __name__ == "__main__":
    app.run(debug=True)
