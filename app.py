from flask import Flask, render_template, request
import pickle
import re

app = Flask(__name__)

# Load vectorizer + Logistic model only
vector = pickle.load(open("vectorizer.pkl", "rb"))
lg_model = pickle.load(open("log_reg_model.pkl", "rb"))

# 🔹 Function to get result + confidence
def get_result_and_conf(model, vectorized_url):
    pred = model.predict(vectorized_url)[0]
    probs = model.predict_proba(vectorized_url)[0]
    classes = model.classes_

    # index of "bad"
    bad_index = list(classes).index("bad")

    phishing_prob = probs[bad_index]
    safe_prob = 1 - phishing_prob

    if pred == "bad":
        return "UNSAFE", round(phishing_prob * 100, 2)
    else:
        return "SAFE", round(safe_prob * 100, 2)


@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        url = request.form["url"]

        cleaned_url = re.sub(r"^https?://(www\.)?", "", url)
        vectorized_url = vector.transform([cleaned_url])

        # 🔹 Only Logistic model
        result, confidence = get_result_and_conf(lg_model, vectorized_url)
        if result == "UNSAFE":
            risk = confidence
        else:
            risk = round(100 - confidence, 2)
        return render_template(
            "index.html",
            url=url,
            result=result,
            confidence=confidence,
            risk=risk
        )

    return render_template("index.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)