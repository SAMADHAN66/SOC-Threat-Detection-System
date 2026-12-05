
document.addEventListener("DOMContentLoaded", function () {

    const search = document.getElementById("search");
    const severity = document.getElementById("severityFilter");
    const status = document.getElementById("statusFilter");

    function filterAlerts() {
        const searchValue = search.value.toLowerCase();
        const severityValue = severity.value;
        const statusValue = status.value;

        document.querySelectorAll("#alertTable tbody tr")
            .forEach(function (row) {

                const text = row.textContent.toLowerCase();
                const rowSeverity = row.dataset.severity;
                const rowStatus = row.dataset.status;

                const matchesSearch = text.includes(searchValue);

                const matchesSeverity =
                    severityValue === "All" ||
                    rowSeverity === severityValue;

                const matchesStatus =
                    statusValue === "All" ||
                    rowStatus === statusValue;

                row.style.display =
                    matchesSearch &&
                    matchesSeverity &&
                    matchesStatus ? "" : "none";
            });
    }

    search.addEventListener("input", filterAlerts);
    severity.addEventListener("change", filterAlerts);
    status.addEventListener("change", filterAlerts);

    if (typeof Chart !== "undefined") {

        Chart.defaults.color = "#cbd5e1";

        new Chart(document.getElementById("threatChart"), {
            type: "doughnut",
            data: {
                labels: dashboardData.threatLabels,
                datasets: [{
                    data: dashboardData.threatValues,
                    backgroundColor: [
                        "#38bdf8",
                        "#f87171",
                        "#fbbf24",
                        "#a78bfa"
                    ]
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false
            }
        });

        new Chart(document.getElementById("severityChart"), {
            type: "bar",
            data: {
                labels: dashboardData.severityLabels,
                datasets: [{
                    label: "Security Alerts",
                    data: dashboardData.severityValues,
                    backgroundColor:
                        dashboardData.severityLabels.map(
                            label => label === "High"
                                ? "#f87171"
                                : label === "Medium"
                                ? "#fbbf24"
                                : "#60a5fa"
                        )
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            stepSize: 1
                        }
                    }
                }
            }
        });
    }
});
