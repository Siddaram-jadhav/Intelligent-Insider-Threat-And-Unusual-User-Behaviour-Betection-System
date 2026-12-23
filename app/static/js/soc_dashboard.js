/**
 * Intelligent Insider Threat and Unusual User Behaviour Detection System
 * SOC Admin Dashboard Chart.js Integration
 * Fetches real database metrics from /admin/api/stats and renders 7 distinct visualizations.
 */

document.addEventListener('DOMContentLoaded', function () {
    const statsUrl = '/admin/api/stats';

    fetch(statsUrl)
        .then(response => {
            if (!response.ok) {
                throw new Error('Network response failed: ' + response.statusText);
            }
            return response.json();
        })
        .then(data => {
            initCharts(data);
        })
        .catch(err => {
            console.error('Error fetching SOC statistics:', err);
        });

    function initCharts(data) {
        // Chart defaults for dark SOC theme
        Chart.defaults.color = '#94a3b8';
        Chart.defaults.borderColor = 'rgba(255, 255, 255, 0.08)';
        Chart.defaults.font.family = "'Inter', -apple-system, Roboto, sans-serif";

        // 1. Normal vs Suspicious Activities (Donut Chart)
        const ctxNormalSuspicious = document.getElementById('chartNormalSuspicious');
        if (ctxNormalSuspicious) {
            new Chart(ctxNormalSuspicious, {
                type: 'doughnut',
                data: {
                    labels: data.normal_vs_suspicious.labels,
                    datasets: [{
                        data: data.normal_vs_suspicious.data,
                        backgroundColor: ['#10b981', '#ef4444'],
                        borderWidth: 2,
                        borderColor: '#151f38'
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'bottom' }
                    },
                    cutout: '65%'
                }
            });
        }

        // 2. Daily Activity Trends (Stacked Line/Bar Chart)
        const ctxDailyTrends = document.getElementById('chartDailyTrends');
        if (ctxDailyTrends) {
            new Chart(ctxDailyTrends, {
                type: 'bar',
                data: {
                    labels: data.daily_trends.labels,
                    datasets: [
                        {
                            label: 'Normal Activities',
                            data: data.daily_trends.normal,
                            backgroundColor: 'rgba(0, 180, 216, 0.7)',
                            borderColor: '#00b4d8',
                            borderRadius: 4
                        },
                        {
                            label: 'Suspicious Activities',
                            data: data.daily_trends.suspicious,
                            backgroundColor: 'rgba(239, 68, 68, 0.85)',
                            borderColor: '#ef4444',
                            borderRadius: 4
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { stacked: true },
                        y: { stacked: true, beginAtZero: true }
                    },
                    plugins: {
                        legend: { position: 'top' }
                    }
                }
            });
        }

        // 3. Risk Distribution (Bar Chart)
        const ctxRiskDist = document.getElementById('chartRiskDistribution');
        if (ctxRiskDist) {
            new Chart(ctxRiskDist, {
                type: 'bar',
                data: {
                    labels: data.risk_distribution.labels,
                    datasets: [{
                        label: 'Assessments',
                        data: data.risk_distribution.data,
                        backgroundColor: ['#10b981', '#f59e0b', '#f97316', '#ef4444'],
                        borderRadius: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false }
                    },
                    scales: {
                        y: { beginAtZero: true }
                    }
                }
            });
        }

        // 4. Login Activity Analysis by Hour (Line Chart)
        const ctxHourly = document.getElementById('chartHourlyLogins');
        if (ctxHourly) {
            new Chart(ctxHourly, {
                type: 'line',
                data: {
                    labels: data.hourly_logins.labels,
                    datasets: [{
                        label: 'Logins by Hour',
                        data: data.hourly_logins.data,
                        borderColor: '#38bdf8',
                        backgroundColor: 'rgba(56, 189, 248, 0.15)',
                        fill: true,
                        tension: 0.35,
                        pointBackgroundColor: '#0284c7',
                        pointBorderColor: '#fff',
                        pointRadius: 4
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: { beginAtZero: true }
                    }
                }
            });
        }

        // 5. Suspicious Activity Timeline (Line Chart with Points)
        const ctxTimeline = document.getElementById('chartSuspiciousTimeline');
        if (ctxTimeline) {
            new Chart(ctxTimeline, {
                type: 'line',
                data: {
                    labels: data.timeline.labels,
                    datasets: [{
                        label: 'Anomaly Degree (%)',
                        data: data.timeline.data,
                        borderColor: '#f43f5e',
                        backgroundColor: 'rgba(244, 63, 94, 0.1)',
                        borderDash: [4, 4],
                        fill: true,
                        pointBackgroundColor: '#e11d48',
                        pointRadius: 5
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: { beginAtZero: true, max: 100 }
                    }
                }
            });
        }

        // 6. User Risk Comparison (Horizontal Bar Chart)
        const ctxUserRisk = document.getElementById('chartUserRiskComparison');
        if (ctxUserRisk) {
            new Chart(ctxUserRisk, {
                type: 'bar',
                indexAxis: 'y',
                data: {
                    labels: data.user_risk_comparison.labels,
                    datasets: [{
                        label: 'Max Risk Score (0-100)',
                        data: data.user_risk_comparison.data,
                        backgroundColor: data.user_risk_comparison.data.map(val => {
                            if (val >= 76) return '#ef4444';
                            if (val >= 51) return '#f97316';
                            if (val >= 26) return '#f59e0b';
                            return '#10b981';
                        }),
                        borderRadius: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        x: { beginAtZero: true, max: 100 }
                    },
                    plugins: {
                        legend: { display: false }
                    }
                }
            });
        }

        // 7. Activity Type Distribution (Polar / Pie Chart)
        const ctxActivityTypes = document.getElementById('chartActivityTypes');
        if (ctxActivityTypes) {
            new Chart(ctxActivityTypes, {
                type: 'pie',
                data: {
                    labels: data.activity_types.labels,
                    datasets: [{
                        data: data.activity_types.data,
                        backgroundColor: [
                            '#00b4d8', '#38bdf8', '#0284c7', '#f59e0b',
                            '#ef4444', '#10b981', '#8b5cf6'
                        ],
                        borderWidth: 2,
                        borderColor: '#151f38'
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { position: 'right' }
                    }
                }
            });
        }
    }
});
