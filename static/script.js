
// Get selected message type from URL
let params = new URLSearchParams(window.location.search);
let type = params.get("type");

let title = document.getElementById("analyzerTitle");
let description = document.getElementById("analyzerDescription");
let messageBox = document.getElementById("message");

if (title && messageBox) {
    if (type === "email") {
        title.innerText = "Email Analyzer";
        description.innerText = "Paste your suspicious email below.";
        messageBox.placeholder = "Paste your email message here...";
    } else if (type === "sms") {
        title.innerText = "SMS Analyzer";
        description.innerText = "Paste your suspicious SMS below.";
        messageBox.placeholder = "Paste your SMS message here...";
    }
}

async function analyzeMessage() {
    let message = document.getElementById("message").value;
    let result = document.getElementById("resultText");
    let urlResults = document.getElementById("urlResults");
    let securityResults = document.getElementById("securityResults");

    if (message.trim() === "") {
        result.className = "suspicious-result";
        result.innerText = "⚠️ Please enter a message first.";
        if (urlResults) urlResults.innerHTML = "";
        if (securityResults) securityResults.innerHTML = "";
        return;
    }

    result.className = "";
    result.innerText = "🔍 Analyzing message... Please wait.";

    if (urlResults) urlResults.innerHTML = "";
    if (securityResults) securityResults.innerHTML = "";

    try {
        let response = await fetch("/predict", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({message: message})
        });

        let data = await response.json();

        if (!response.ok) {
            result.innerText = data.error || "Something went wrong.";
            return;
        }

        let prediction = data.prediction;
        let confidence = data.confidence;
        let security = data.security || {};

        let detectedURLs = data.detected_urls || [];
        let hasSuspiciousURL = detectedURLs.some(
            item => item.status === "Suspicious"
        );

        let hasSecurityWarning =
            security.risk_level === "Medium" ||
            security.risk_level === "High";

        if (prediction === "Phishing") {
            result.className = "phishing-result";
            result.innerText =
                "🚨 PHISHING ALERT!\n" +
                "This message may be fake or dangerous.\n" +
                "Do not click links or share personal information.\n" +
                "AI Confidence: " + confidence + "%";

        } else if (hasSuspiciousURL || hasSecurityWarning || confidence < 70) {
            result.className = "suspicious-result";
            result.innerText =
                "⚠️ SUSPICIOUS MESSAGE!\n" +
                "Some suspicious patterns were detected.\n" +
                "Verify the sender before trusting this message.\n" +
                "AI Prediction: " + prediction + "\n" +
                "AI Confidence: " + confidence + "%";

        } else {
            result.className = "safe-result";
            result.innerText =
                "✅ SAFE MESSAGE\n" +
                "No major suspicious patterns were detected.\n" +
                "Still be careful with unknown links.\n" +
                "AI Confidence: " + confidence + "%";
        }

        // Display detected URLs
        if (urlResults) {
            if (detectedURLs.length > 0) {
                let heading = document.createElement("h3");
                heading.innerText = "🔗 Detected URLs";
                urlResults.appendChild(heading);

                detectedURLs.forEach(item => {
                    let urlBox = document.createElement("div");
                    urlBox.style.margin = "10px 0";
                    urlBox.style.padding = "12px";
                    urlBox.style.border = "1px solid #ccc";
                    urlBox.style.borderRadius = "8px";

                    let link = document.createElement("p");
                    link.innerText = item.url;

                    let status = document.createElement("p");
                    status.innerText = item.status;
                    status.style.color =
                        item.status === "Suspicious" ? "#dc2626" : "#15803d";

                    urlBox.appendChild(link);
                    urlBox.appendChild(status);

                    if (item.reasons && item.reasons.length > 0) {
                        let reasons = document.createElement("p");
                        reasons.innerText = "Warning: " + item.reasons.join(", ");
                        reasons.style.color = "#dc2626";
                        urlBox.appendChild(reasons);
                    }

                    urlResults.appendChild(urlBox);
                });
            } else {
                urlResults.innerText = "No URLs detected in this message.";
            }
        }

        // Display Member 5 Security Analysis
        if (securityResults && security.risk_level) {
            let heading = document.createElement("h3");
            heading.innerText = "🛡️ Security Analysis";
            securityResults.appendChild(heading);

            addSecurityItem(
                securityResults,
                "Risk Level",
                security.risk_level
            );

            addSecurityItem(
                securityResults,
                "Risk Score",
                security.risk_score + " / 100"
            );

            addSecurityItem(
                securityResults,
                "Suspicious Keywords",
                security.suspicious_keywords?.join(", ") || "None"
            );

            addSecurityItem(
                securityResults,
                "Indicators",
                security.indicators?.join(" | ") || "None"
            );

            addSecurityItem(
                securityResults,
                "Warnings",
                security.warnings?.join(" ") || "No warnings"
            );

            addSecurityItem(
                securityResults,
                "Explanation",
                security.explanation || "No explanation available."
            );
        }

    } catch (error) {
        result.innerText =
            "Unable to connect to AI server. Please try again.";
        console.error(error);
    }
}

function addSecurityItem(container, label, value) {
    let box = document.createElement("div");
    box.style.margin = "10px 0";
    box.style.padding = "12px";
    box.style.backgroundColor = "#f8fafc";
    box.style.border = "1px solid #cbd5e1";
    box.style.borderRadius = "8px";

    let heading = document.createElement("strong");
    heading.innerText = label;

    let content = document.createElement("p");
    content.innerText = String(value);

    box.appendChild(heading);
    box.appendChild(content);
    container.appendChild(box);
}
