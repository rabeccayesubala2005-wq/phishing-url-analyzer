function analyzeURL() {

    // Get HTML elements
    let input = document.getElementById("urlInput").value.trim();
    let result = document.getElementById("result");
    let warningList = document.getElementById("warning-list");
    let breakdown = document.getElementById("analysis-breakdown");
    let riskLevel = document.getElementById("risk-level");
    let riskBar = document.getElementById("risk-bar");

    // Reset previous results
    warningList.innerHTML = "";
    breakdown.innerHTML = "";
    riskLevel.innerText = "Not analyzed";
    riskBar.style.width = "0%";

    // Check empty input
    if (input === "") {
        result.innerText = "Please enter a URL.";
        result.style.color = "#B77AFF";
        return;
    }

    // Prepare URL
    let address = input;

    if (!/^https?:\/\//i.test(address)) {
        address = "https://" + address;
    }

    // Validate URL
    let url;

    try {
        url = new URL(address);

        if (!url.hostname.includes(".")) {
            throw new Error("Invalid domain");
        }

    } catch (error) {
        result.innerText = "Invalid URL. Please enter a valid address.";
        result.style.color = "#ff6b81";
        return;
    }

    // Store warnings and explanations
    let warnings = [];
    let explanations = [];
    let hostname = url.hostname.toLowerCase();

    // Check IP address
    let ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;

    if (ipPattern.test(hostname)) {
        warnings.push("URL uses an IP address instead of a domain name.");
        explanations.push("Some deceptive links use IP addresses to hide the destination's identity.");
    }

    // Check suspicious keywords
    let suspiciousWords = [
        "login",
        "verify",
        "update",
        "secure",
        "account",
        "password",
        "signin"
    ];

    let lowerURL = address.toLowerCase();

    let foundWords = suspiciousWords.filter(function(word) {
        return lowerURL.includes(word);
    });

    if (foundWords.length > 0) {
        warnings.push(
            "Contains potentially suspicious words: " +
            foundWords.join(", ")
        );

        explanations.push("Account and verification-related words can appear in deceptive links. Their presence alone does not prove phishing.");
    }

    // Check URL length
    if (address.length > 100) {
        warnings.push("URL is unusually long.");
        explanations.push("Long URLs can make the actual destination harder to recognize.");
    }

    // Check embedded login information
    if (url.username !== "" || url.password !== "") {
        warnings.push("URL contains embedded login information.");
        explanations.push("Login information inside a URL can be used to mislead users about the destination.");
    }

    // Check number of subdomains
    let parts = hostname.split(".");

    if (parts.length > 4) {
        warnings.push("URL contains an unusually large number of subdomains.");
        explanations.push("Extra subdomains can make a domain look confusing or imitate a familiar name.");
    }

    // Check HTTPS
    if (url.protocol !== "https:") {
        warnings.push("HTTPS is not being used.");
        explanations.push("HTTP does not provide the same encrypted connection protection as HTTPS.");
    }

    // Calculate demonstration signal percentage
    let warningCount = warnings.length;
    let percentage = Math.min(warningCount * 20, 100);

    // Update signal level
    if (warningCount === 0) {

        riskLevel.innerText = "No indicators · 0%";
        riskLevel.style.color = "#55e6a5";
        riskBar.style.backgroundColor = "#55e6a5";

    } else if (warningCount <= 2) {

        riskLevel.innerText = "Some indicators · " + percentage + "%";
        riskLevel.style.color = "#ffca70";
        riskBar.style.backgroundColor = "#ffca70";

    } else {

        riskLevel.innerText = "Several indicators · " + percentage + "%";
        riskLevel.style.color = "#ff758f";
        riskBar.style.backgroundColor = "#ff758f";
    }

    // Animate indicator bar
    riskBar.style.width = percentage + "%";

    // Display overall result
    if (warningCount === 0) {

        result.innerText = "No obvious suspicious patterns detected.";
        result.style.color = "#55e6a5";

    } else {

        result.innerText = warningCount + " suspicious indicator(s) found.";
        result.style.color = "#ff9b75";
    }

    // Display warning cards
    warnings.forEach(function(warning) {

        let item = document.createElement("p");
        item.innerText = "⚠️ " + warning;
        warningList.appendChild(item);

    });

    // Display analysis explanations
    explanations.forEach(function(explanation, index) {

        let item = document.createElement("p");

        item.innerText =
            "Indicator " + (index + 1) + ": " + explanation;

        breakdown.appendChild(item);

    });

}