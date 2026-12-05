
async function updateMonitoringHealth() {

    const status = document.getElementById("monitorStatus");
    const errorBox = document.getElementById("monitorError");

    if (!status) return;

    try {

        const response = await fetch("/api/health", {
            cache: "no-store",
            signal: AbortSignal.timeout(4000)
        });

        if (!response.ok) {
            throw new Error("Health API unavailable");
        }

        const data = await response.json();

        status.textContent = "● " + data.status;

        status.className =
            "health-status " + data.status.toLowerCase();

        document.getElementById("lastHeartbeat").textContent =
            data.heartbeat_age === null
            ? "Not available"
            : data.heartbeat_age + " seconds ago";

        document.getElementById("healthTotalEvents").textContent =
            Number(data.total_events).toLocaleString();

        document.getElementById("healthCollectedEvents").textContent =
            Number(data.collected_events).toLocaleString();

        document.getElementById("healthNewEvents").textContent =
            Number(data.new_events).toLocaleString();

        document.getElementById("healthNewAlerts").textContent =
            Number(data.new_alerts).toLocaleString();

        document.getElementById("healthScanInterval").textContent =
            data.scan_interval + " seconds";

        document.getElementById("lastSuccessfulScan").textContent =
            data.last_success
            ? new Date(data.last_success).toLocaleString()
            : "Not available";

        errorBox.textContent = data.error_message || "";

        errorBox.hidden = !data.error_message;

    } catch (error) {

        status.textContent = "● UNREACHABLE";

        status.className = "health-status offline";

        [
            "lastHeartbeat",
            "healthTotalEvents",
            "healthCollectedEvents",
            "healthNewEvents",
            "healthNewAlerts",
            "healthScanInterval",
            "lastSuccessfulScan"
        ].forEach(id => {
            document.getElementById(id).textContent = "-";
        });

        errorBox.textContent =
            "Unable to connect to monitoring health API.";

        errorBox.hidden = false;

    }

}


document.addEventListener("DOMContentLoaded", function () {

    updateMonitoringHealth();

    setInterval(updateMonitoringHealth, 5000);

});
