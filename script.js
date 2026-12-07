
document.addEventListener("DOMContentLoaded", () => {

    // ==========================================
    // SENTINELX - DOM ELEMENTS
    // ==========================================

    const emailInput =
        document.getElementById("emailInput") ||
        document.getElementById("email") ||
        document.getElementById("messageInput") ||
        document.getElementById("message") ||
        document.querySelector("textarea");

    const scanBtn =
        document.getElementById("scanBtn") ||
        document.querySelector('[type="submit"]');

    const clearBtn =
        document.getElementById("clearBtn");

    const refreshBtn =
        document.getElementById("refreshBtn");

    const charCount =
        document.getElementById("charCount");

    const scanResult =
        document.getElementById("scanResult");

    const scanError =
        document.getElementById("scanError");

    const errorMessage =
        document.getElementById("errorMessage");

    const classificationResult =
        document.getElementById("classificationResult");

    const confidenceResult =
        document.getElementById("confidenceResult");

    const riskScoreResult =
        document.getElementById("riskScoreResult");

    const threatLevelResult =
        document.getElementById("threatLevelResult");

    const resultMessage =
        document.getElementById("resultMessage");

    const indicatorsList =
        document.getElementById("indicatorsList");

    const totalScans =
        document.getElementById("totalScans");

    const fraudDetected =
        document.getElementById("fraudDetected");

    const safeMessages =
        document.getElementById("safeMessages");

    const avgConfidence =
        document.getElementById("avgConfidence");

    const historyTableBody =
        document.getElementById("historyTableBody");


    // ==========================================
    // HELPER FUNCTIONS
    // ==========================================

    function safeText(value) {
        return String(value ?? "");
    }

    function formatPercent(value) {
        const number = Number(value);

        if (!Number.isFinite(number)) {
            return "0%";
        }

        return number.toFixed(2) + "%";
    }

    function normalizeClassification(value) {

        const result = safeText(value).toLowerCase();

        if (
            result.includes("phishing") ||
            result.includes("fraud") ||
            result.includes("scam") ||
            result.includes("malicious") ||
            result.includes("spam")
        ) {
            return "FRAUD";
        }

        if (
            result.includes("legitimate") ||
            result.includes("safe") ||
            result.includes("ham") ||
            result.includes("benign") ||
            result.includes("genuine") ||
            result === "0" ||
            result === "false"
        ) {
            return "LEGITIMATE";
        }

        if (result === "1" || result === "true") {
            return "FRAUD";
        }

        return "UNKNOWN";
    }

    function hideMessages() {

        if (scanResult) {
            scanResult.hidden = true;
        }

        if (scanError) {
            scanError.hidden = true;
        }
    }

    function showError(message) {

        console.error("SentinelX:", message);

        if (scanError) {
            scanError.hidden = false;
        }

        if (errorMessage) {
            errorMessage.textContent = message;
        } else {
            alert(message);
        }
    }

    function setButtonLoading(loading) {

        if (!scanBtn) return;

        scanBtn.disabled = loading;

        scanBtn.textContent = loading
            ? "Analyzing Message..."
            : "⌕ Scan Email";
    }


    // ==========================================
    // CHARACTER COUNTER
    // ==========================================

    function updateCharacterCount() {

        if (!emailInput || !charCount) return;

        charCount.textContent =
            emailInput.value.length + " / 10000 characters";
    }

    emailInput?.addEventListener(
        "input",
        updateCharacterCount
    );


    // ==========================================
    // SCAN EMAIL / SMS / WHATSAPP MESSAGE
    // ==========================================

    async function scanEmail() {

        if (!emailInput) {

            showError(
                "Message input box not found. Check index.html."
            );

            return;
        }

        const email = emailInput.value.trim();

        hideMessages();

        if (!email) {

            showError(
                "Please enter email or message content."
            );

            emailInput.focus();

            return;
        }

        if (email.length < 10) {

            showError(
                "Please enter at least 10 characters for analysis."
            );

            return;
        }

        if (email.length > 10000) {

            showError(
                "Maximum 10000 characters allowed."
            );

            return;
        }

        setButtonLoading(true);

        try {

            console.log("SentinelX: Sending scan request...");

            const response = await fetch("/scan", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json",
                    "Accept": "application/json"
                },

                body: JSON.stringify({

                    email: email,

                    email_text: email,

                    email_content: email,

                    message: email,

                    text: email,

                    content: email

                })

            });

            const data = await response.json();

            console.log("SentinelX API Response:", data);

            if (!response.ok || data.success === false) {

                throw new Error(
                    data.error ||
                    "Scanning failed. Please check Flask terminal."
                );
            }

            displayScanResult(data);

            await Promise.all([
                loadAnalytics(),
                loadHistory()
            ]);

        } catch (error) {

            console.error(
                "SentinelX Scan Error:",
                error
            );

            showError(
                error.message ||
                "Unable to scan message. Check server connection."
            );

        } finally {

            setButtonLoading(false);

        }
    }


    // ==========================================
    // DISPLAY SCAN RESULT
    // ==========================================

    function displayScanResult(data) {

        if (!scanResult) {

            showError(
                "Result section not found in index.html."
            );

            return;
        }

        scanResult.hidden = false;

        if (scanError) {
            scanError.hidden = true;
        }

        const classification = normalizeClassification(
            data.classification ||
            data.result ||
            data.prediction ||
            data.ml_prediction
        );

        const confidence =
            data.confidence ??
            data.probability ??
            data.model_confidence ??
            0;

        const riskScore =
            data.risk_score ??
            data.riskScore ??
            0;

        const threatLevel =
            data.threat_level ??
            data.threatLevel ??
            "UNKNOWN";


        // CLASSIFICATION

        if (classificationResult) {

            classificationResult.textContent =
                classification === "FRAUD"
                    ? "PHISHING DETECTED"
                    : classification === "LEGITIMATE"
                        ? "LEGITIMATE"
                        : "UNKNOWN";

            classificationResult.className =
                "classification-badge " +
                (
                    classification === "FRAUD"
                        ? "fraud"
                        : classification === "LEGITIMATE"
                            ? "legitimate"
                            : "unknown"
                );
        }


        // CONFIDENCE

        if (confidenceResult) {

            confidenceResult.textContent =
                formatPercent(confidence);
        }


        // RISK SCORE

        if (riskScoreResult) {

            riskScoreResult.textContent =
                Number(riskScore) + "/100";
        }


        // THREAT LEVEL

        if (threatLevelResult) {

            threatLevelResult.textContent =
                safeText(threatLevel).toUpperCase();

            threatLevelResult.className =
                "threat-level " +
                safeText(threatLevel).toLowerCase();
        }


        // RESULT MESSAGE

        if (resultMessage) {

            if (classification === "FRAUD") {

                resultMessage.textContent =
                    "Warning! Potential phishing or fraudulent message detected. Do not click suspicious links or share OTP/password.";

            } else if (classification === "LEGITIMATE") {

                resultMessage.textContent =
                    "The machine learning model classified this message as legitimate. Always verify the sender.";

            } else {

                resultMessage.textContent =
                    "Analysis completed, but classification is unknown.";
            }
        }


        // INDICATORS

        if (indicatorsList) {

            indicatorsList.innerHTML = "";

            let indicators = data.indicators || [];

            if (typeof indicators === "string") {

                indicators = indicators
                    .split("|")
                    .map(item => item.trim())
                    .filter(Boolean);
            }

            if (
                !Array.isArray(indicators) ||
                indicators.length === 0
            ) {

                const li = document.createElement("li");

                li.textContent =
                    "No specific indicators detected.";

                indicatorsList.appendChild(li);

            } else {

                indicators.forEach(indicator => {

                    const li = document.createElement("li");

                    li.textContent =
                        typeof indicator === "object"
                            ? safeText(
                                indicator.name ||
                                indicator.description ||
                                JSON.stringify(indicator)
                            )
                            : safeText(indicator);

                    indicatorsList.appendChild(li);

                });
            }
        }

        console.log(
            "SentinelX: Result displayed successfully."
        );
    }


    // ==========================================
    // SCAN BUTTON EVENT
    // ==========================================

    if (scanBtn) {

        scanBtn.addEventListener(
            "click",
            function (event) {

                event.preventDefault();

                scanEmail();

            }
        );

    } else {

        console.error(
            "SentinelX: Scan button not found."
        );
    }


    // ==========================================
    // CLEAR BUTTON
    // ==========================================

    clearBtn?.addEventListener(
        "click",
        function (event) {

            event.preventDefault();

            if (emailInput) {
                emailInput.value = "";
                emailInput.focus();
            }

            updateCharacterCount();

            hideMessages();

        }
    );


    // ==========================================
    // CTRL + ENTER TO SCAN
    // ==========================================

    emailInput?.addEventListener(
        "keydown",
        function (event) {

            if (
                event.ctrlKey &&
                event.key === "Enter"
            ) {

                event.preventDefault();

                scanEmail();
            }
        }
    );


    // ==========================================
    // LOAD ANALYTICS
    // ==========================================

    async function loadAnalytics() {

        try {

            const response = await fetch("/api/analytics");

            if (!response.ok) {
                throw new Error(
                    "Analytics endpoint unavailable."
                );
            }

            const data = await response.json();

            if (totalScans) {

                totalScans.textContent =
                    data.total_scans ??
                    data.total ??
                    0;
            }

            if (fraudDetected) {

                fraudDetected.textContent =
                    data.fraud_detected ??
                    data.threats_detected ??
                    data.phishing_count ??
                    0;
            }

            if (safeMessages) {

                safeMessages.textContent =
                    data.safe_messages ??
                    data.legitimate_detected ??
                    data.legitimate_count ??
                    0;
            }

            if (avgConfidence) {

                avgConfidence.textContent =
                    formatPercent(
                        data.average_confidence ?? 0
                    );
            }

        } catch (error) {

            console.warn(
                "SentinelX Analytics Error:",
                error
            );
        }
    }


    // ==========================================
    // LOAD SCAN HISTORY
    // ==========================================

    async function loadHistory() {

        if (!historyTableBody) return;

        try {

            const response = await fetch("/api/history");

            if (!response.ok) {

                throw new Error(
                    "History endpoint unavailable."
                );
            }

            const data = await response.json();

            const scans = Array.isArray(data)
                ? data
                : data.history || data.scans || [];

            historyTableBody.innerHTML = "";

            if (scans.length === 0) {

                const row = document.createElement("tr");

                const cell = document.createElement("td");

                cell.colSpan = 6;

                cell.textContent =
                    "No scan history available yet.";

                row.appendChild(cell);

                historyTableBody.appendChild(row);

                return;
            }

            scans.forEach(scan => {

                const row = document.createElement("tr");

                const classification =
                    normalizeClassification(
                        scan.classification ||
                        scan.result ||
                        scan.prediction
                    );

                const values = [

                    scan.id ?? scan.scan_id ?? "-",

                    scan.email_text ??
                    scan.email ??
                    scan.email_content ??
                    "",

                    classification,

                    (scan.risk_score ?? 0) + "/100",

                    scan.threat_level ?? "UNKNOWN",

                    scan.scanned_at ??
                    scan.timestamp ??
                    scan.date ??
                    "-"

                ];

                values.forEach((value, index) => {

                    const cell =
                        document.createElement("td");

                    cell.textContent =
                        safeText(value);

                    if (index === 1) {

                        cell.title =
                            safeText(value);
                    }

                    if (index === 2) {

                        cell.className =
                            classification === "FRAUD"
                                ? "fraud-text"
                                : classification === "LEGITIMATE"
                                    ? "safe-text"
                                    : "unknown-text";
                    }

                    row.appendChild(cell);

                });

                historyTableBody.appendChild(row);

            });

        } catch (error) {

            console.warn(
                "SentinelX History Error:",
                error
            );
        }
    }


    // ==========================================
    // REFRESH DASHBOARD
    // ==========================================

    refreshBtn?.addEventListener(
        "click",
        async function (event) {

            event.preventDefault();

            refreshBtn.disabled = true;

            refreshBtn.textContent =
                "Refreshing...";

            try {

                await Promise.all([
                    loadAnalytics(),
                    loadHistory()
                ]);

            } finally {

                refreshBtn.disabled = false;

                refreshBtn.textContent =
                    "↻ Refresh Data";
            }
        }
    );


    // ==========================================
    // INITIALIZATION
    // ==========================================

    updateCharacterCount();

    loadAnalytics();

    loadHistory();

    console.log(
        "SentinelX Security Platform JavaScript Loaded."
    );

});
