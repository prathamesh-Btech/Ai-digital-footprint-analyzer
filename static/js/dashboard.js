const trendCtx = document.getElementById('trendChart');
const pieCtx = document.getElementById('pieChart');
const dashboardDataElement = document.getElementById('dashboard-data');

let dashboardData = {};
if (dashboardDataElement) {
    try {
        dashboardData = JSON.parse(dashboardDataElement.textContent || '{}');
    } catch (error) {
        console.error('Invalid dashboard data JSON.', error);
    }
}

const labels = Array.isArray(dashboardData.labels) ? dashboardData.labels : [];
const scores = Array.isArray(dashboardData.scores) ? dashboardData.scores : [];
const riskBreakdown = Array.isArray(dashboardData.riskBreakdown)
    ? dashboardData.riskBreakdown
    : [0, 0, 0];

const trendLabels = labels.map((label) => String(label));
const trendScores = scores.map((score) => {
    const parsedScore = Number(score);
    return Number.isFinite(parsedScore) ? parsedScore : 0;
});

if (typeof Chart !== 'undefined') {
    if (trendCtx && trendLabels.length) {
        new Chart(trendCtx, {
            type: 'line',
            data: {
                labels: trendLabels,
                datasets: [{
                    label: 'Risk Score',
                    data: trendScores,
                    borderColor: '#00ffd5',
                    backgroundColor: 'rgba(0, 255, 213, 0.16)',
                    fill: true,
                    tension: 0.25,
                    pointRadius: 4,
                    pointHoverRadius: 6,
                    pointBackgroundColor: '#061a36',
                    pointBorderColor: '#00ffd5',
                    pointBorderWidth: 2,
                }],
            },
            options: {
                animation: {
                    duration: 300,
                },
                responsive: true,
                maintainAspectRatio: false,
                normalized: true,
                interaction: {
                    mode: 'index',
                    intersect: false,
                },
                plugins: {
                    legend: {
                        labels: {
                            color: '#d8fdf8',
                        },
                    },
                    tooltip: {
                        enabled: true,
                    },
                },
                scales: {
                    x: {
                        ticks: {
                            color: '#b8d8d5',
                            maxRotation: 0,
                            autoSkip: true,
                        },
                        grid: {
                            color: 'rgba(255, 255, 255, 0.06)',
                        },
                    },
                    y: {
                        min: 0,
                        max: 100,
                        ticks: {
                            stepSize: 10,
                            color: '#b8d8d5',
                        },
                        grid: {
                            color: 'rgba(255, 255, 255, 0.06)',
                        },
                    },
                },
            },
        });
    }

    if (pieCtx) {
        new Chart(pieCtx, {
            type: 'doughnut',
            data: {
                labels: ['Low', 'Medium', 'High'],
                datasets: [{
                    data: riskBreakdown,
                    backgroundColor: ['#22c55e', '#f59e0b', '#ef4444'],
                    borderWidth: 0,
                    hoverOffset: 4,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '68%',
                animation: {
                    duration: 300,
                },
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: {
                            color: '#d8fdf8',
                            usePointStyle: true,
                            pointStyle: 'circle',
                            padding: 18,
                        },
                    },
                },
            },
        });
    }
} else {
    console.error('Chart.js failed to load.');
}
