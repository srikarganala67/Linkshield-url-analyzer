
const form = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const formMessage = document.getElementById("form-message");
const reportState = document.getElementById("report-state");

const emptyState = document.getElementById("empty-state");
const reportGrid = document.getElementById("report-grid");
const reportActions = document.getElementById("report-actions");

const copyButton = document.getElementById("copy-report");

const engineStatus = document.getElementById("engine-status");
const engineDescription = document.getElementById("engine-description");
const engineIndicatorDot = document.getElementById("engine-indicator-dot");
const landingScreen = document.getElementById("landing-screen");
const workspaceScreen = document.getElementById("workspace-screen");
const startButton = document.getElementById("get-started");
const backButton = document.getElementById("back-to-start");

let latestReportText = "";

// Basic HTTP/HTTPS URL format validation.
function isValidHttpUrl(value) {
    try {
        const parsed = new URL(value);

        return (
            (parsed.protocol === "http:" ||
             parsed.protocol === "https:") &&
            Boolean(parsed.hostname)
        );
    } catch {
        return false;
    }
}

// Update engine status in the sidebar.
function updateEngineStatus(connected) {
    if (connected) {
        engineStatus.textContent = "Java backend connected";

        engineDescription.textContent =
            "Local URL analysis engine is responding.";

        engineIndicatorDot.style.background = "var(--green)";
    } else {
        engineStatus.textContent = "Backend unavailable";

        engineDescription.textContent =
            "Start the Java server to perform URL analysis.";

        engineIndicatorDot.style.background = "var(--red)";
    }
}

// Check whether the Java API is responding.
// This sends an invalid empty URL intentionally; it does not contact a destination.
async function checkBackendConnection() {
    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: ""
            })
        });

        // A 400 validation response still proves the API is responding.
        updateEngineStatus(response.status !== 404 &&
                           response.status !== 405 &&
                           response.status !== 500);

    } catch (error) {
        updateEngineStatus(false);
    }
}

// Display messages below the input.
function setMessage(message, isError = false) {
    formMessage.textContent = message;

    formMessage.style.color = isError
        ? "var(--red)"
        : "var(--amber)";
}

// Safely update an HTML element.
function setText(id, value, fallback = "Not available") {
    const element = document.getElementById(id);

    if (element) {
        element.textContent =
            value === null || value === undefined || value === ""
                ? fallback
                : String(value);
    }
}

// Update the report status without creating duplicate indicators.
function setStatus(message, color) {
    reportState.replaceChildren();

    const indicator = document.createElement("span");
    indicator.style.background = color;

    reportState.append(indicator, document.createTextNode(message));
}

// Restore the original empty state.
function resetEmptyState() {
    emptyState.querySelector("h3").textContent =
        "Your report will appear here";

    emptyState.querySelector("p").textContent =
        "Submit a URL to populate the assessment, domain intelligence, structural observations, and explainable findings.";
}

// Create an expandable finding card.
function renderFinding(finding, index) {
    const details = document.createElement("details");
    details.className = "finding-item";
    details.dataset.severity = finding.severity || "INFO";

    const summary = document.createElement("summary");
    summary.className = "finding-summary";

    const dot = document.createElement("span");
    dot.className = "severity-dot";

    const title = document.createElement("span");
    title.className = "finding-title";

    title.textContent =
        String(finding.evidence || "").split("\n")[0] ||
        finding.category ||
        `Finding ${index + 1}`;

    const rule = document.createElement("span");
    rule.className = "finding-id";
    rule.textContent = finding.ruleId || "RULE";

    summary.append(dot, title, rule);

    const body = document.createElement("div");
    body.className = "finding-body";

    const fields = [
        ["Severity", finding.severity],
        ["Evidence", finding.evidence],
        ["Why it matters", finding.explanation],
        ["Evidence type", finding.evidenceType],
        ["Evidence explanation", finding.evidenceDescription],
        ["Observation confidence", finding.confidence],
        ["Confidence explanation", finding.confidenceExplanation],
        ["Confidence limitation", finding.confidenceLimitation],
        ["Limitations", finding.limitations],
        ["Recommendation", finding.recommendation],
        ["Points", finding.points]
    ];

    fields.forEach(([label, value]) => {
        if (
            value === undefined ||
            value === null ||
            value === ""
        ) {
            return;
        }

        const paragraph = document.createElement("p");

        const strong = document.createElement("strong");
        strong.textContent = `${label}: `;

        paragraph.append(
            strong,
            document.createTextNode(String(value))
        );

        body.appendChild(paragraph);
    });

    details.append(summary, body);

    return details;
}

// Display the actual Java scanner report.
function renderReport(data) {
    const assessment = data.assessment || {};
    const domain = data.domain || {};
    const structure = data.structure || {};

    const findings = Array.isArray(data.findings)
        ? data.findings
        : [];

    // Assessment.
    setText(
        "assessment-value",
        assessment.label || "Assessment returned"
    );

    setText(
        "assessment-description",
        assessment.description ||
        "Review the findings and their limitations."
    );

    setText("score-value", data.score ?? "—");

    // Domain intelligence.
    setText(
        "domain-host",
        domain.hostname || data.hostname || "—"
    );

    setText("registered-domain", domain.registeredDomain);
    setText("public-suffix", domain.publicSuffix);
    setText("subdomain", domain.subdomain);

    setText(
        "suffix-known",
        domain.suffixKnown === undefined
            ? "Not available"
            : domain.suffixKnown ? "Yes" : "No"
    );

    setText(
        "ip-classification",
        domain.ipFamily && domain.ipFamily !== "NONE"
            ? `${domain.ipFamily} · ${domain.ipCategory || "OTHER"}`
            : "Domain hostname"
    );
    setText("psl-version", domain.pslVersion || "Not available");

    setText(
        "parameter-count",
        structure.parameterCount ?? "—"
    );

    setText(
        "parameter-names",
        Array.isArray(structure.parameterNames)
            ? structure.parameterNames.join(", ") || "None"
            : "Not available"
    );

    // Finding count.
    setText(
        "finding-count",
        `${findings.length} FINDING${findings.length === 1 ? "" : "S"}`
    );

    // Score indicator.
    const numericScore = Number(data.score);
    const fill = document.getElementById("score-fill");

    if (fill) {
        fill.style.width = Number.isFinite(numericScore)
            ? `${Math.max(0, Math.min(100, numericScore * 10))}%`
            : "0%";
    }

    // Findings list.
    const list = document.getElementById("finding-list");

    list.replaceChildren();

    if (findings.length === 0) {
        const none = document.createElement("div");
        none.className = "no-findings";

        none.textContent =
            "No configured warning indicators were returned. " +
            "This does not guarantee that the URL is safe.";

        list.appendChild(none);

    } else {
        findings.forEach((finding, index) => {
            list.appendChild(renderFinding(finding, index));
        });
    }

    // Show report.
    emptyState.classList.add("hidden");
    reportGrid.classList.remove("hidden");
    reportActions.classList.remove("hidden");

    setStatus("REPORT RECEIVED", "var(--green)");

    updateEngineStatus(true);

    // Include the complete JSON report for copying.
    latestReportText = JSON.stringify(data, null, 2);
}

// Connect the form to the Java backend.
form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const value = urlInput.value.trim();

    setMessage("");
    latestReportText = "";

    if (!value || !isValidHttpUrl(value)) {
        setMessage(
            "Enter a complete, valid HTTP or HTTPS URL.",
            true
        );
        return;
    }

    // Clear previous report and show loading state.
    emptyState.classList.remove("hidden");
    reportGrid.classList.add("hidden");
    reportActions.classList.add("hidden");

    emptyState.querySelector("h3").textContent =
        "Analyzing URL...";

    emptyState.querySelector("p").textContent =
        "LinkShield is examining the URL using its local Java analysis engine.";

    setStatus("SCANNING", "var(--amber)");

    const submitButton = form.querySelector('button[type="submit"]');

    if (submitButton) {
        submitButton.disabled = true;
    }

    try {
        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: value
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.error || "The scan request failed."
            );
        }

        renderReport(data);

        setMessage("Analysis completed successfully.");

    } catch (error) {
        console.error("LinkShield scan error:", error);

        emptyState.classList.remove("hidden");
        reportGrid.classList.add("hidden");
        reportActions.classList.add("hidden");

        resetEmptyState();

        emptyState.querySelector("h3").textContent =
            "Scan could not be completed";

        emptyState.querySelector("p").textContent =
            error.message ||
            "Unable to communicate with the LinkShield backend.";

        setStatus("SCAN FAILED", "var(--red)");

        // fetch() throws TypeError only when the server cannot be reached.
        if (error instanceof TypeError) updateEngineStatus(false);

        setMessage(
            error instanceof TypeError
                ? "Cannot reach the Java server. Start it and try again."
                : error.message,
            true
        );

    } finally {
        if (submitButton) {
            submitButton.disabled = false;
        }
    }
});

// Copy the complete scan report.
copyButton.addEventListener("click", async () => {
    if (!latestReportText) {
        return;
    }

    try {
        await navigator.clipboard.writeText(latestReportText);

        copyButton.textContent = "Copied";

        setTimeout(() => {
            copyButton.textContent = "Copy report";
        }, 2000);

    } catch {
        copyButton.textContent = "Copy unavailable";
    }
});

// Check the backend when the website loads.
checkBackendConnection();

// Switch between the cinematic introduction and the existing scanner workspace.
function showScreen(screenName, updateAddress = true) {
    const showWorkspace = screenName === "workspace";
    landingScreen.classList.toggle("is-active", !showWorkspace);
    workspaceScreen.classList.toggle("is-active", showWorkspace);
    landingScreen.setAttribute("aria-hidden", String(showWorkspace));
    workspaceScreen.setAttribute("aria-hidden", String(!showWorkspace));
    landingScreen.inert = showWorkspace;
    workspaceScreen.inert = !showWorkspace;

    if (showWorkspace) workspaceScreen.scrollTop = 0;
    if (updateAddress) {
        const url = new URL(window.location.href);
        if (showWorkspace) url.searchParams.set("screen", "workspace");
        else url.searchParams.delete("screen");
        window.history.replaceState({}, "", url);
    }
    document.dispatchEvent(new Event("linkshield:viewchange"));
}

startButton.addEventListener("click", () => showScreen("workspace"));
backButton.addEventListener("click", () => showScreen("landing"));
document.querySelector(".landing-brand").addEventListener("click", (event) => {
    event.preventDefault();
    showScreen("landing");
});

// The query parameter is also useful for taking a direct workspace screenshot.
showScreen(new URLSearchParams(window.location.search).get("screen"), false);
