// --- Chart.js Setup ---
let riskCounts = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
let totalCount = 0;
let threatCountTotal = 0;

let trafficChart;

// Initialize Chart after the DOM loads
document.addEventListener("DOMContentLoaded", function() {
    // IMPORTANT: Check if the chart canvas actually exists on this page before drawing!
    const canvas = document.getElementById('riskChart');
    if (canvas) {
        const ctx = canvas.getContext('2d');
        trafficChart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['Low Risk (Benign)', 'Medium Risk', 'High Risk', 'Critical Risk'],
                datasets: [{
                    data: [0, 0, 0, 0],
                    backgroundColor: ['#238636', '#d29922', '#f85149', '#9e1c23'],
                    borderWidth: 1,
                    borderColor: '#161b22'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { position: 'right', labels: { color: '#c9d1d9', font: {size: 13} } }
                }
            }
        });
    }
});

// --- Simulator Logic ---
let simulationInterval;
let isSimulating = false;
let isPaused = false;

function togglePause() {
    if (!isSimulating) return;

    isPaused = !isPaused;
    const pauseBtn = document.getElementById('pause-btn');

    if (isPaused) {
        pauseBtn.innerText = "▶ Resume Dashboard";
        pauseBtn.className = "btn btn-warning";
        document.getElementById('engine-status').innerText = "Paused";
        document.getElementById('engine-status').className = "badge bg-warning text-dark";
    } else {
        pauseBtn.innerText = "⏸ Freeze Dashboard";
        pauseBtn.className = "btn btn-outline-warning";
        document.getElementById('engine-status').innerText = "Online";
        document.getElementById('engine-status').className = "badge bg-success";
    }
}

function toggleSimulation() {
    const simBtn = document.getElementById('sim-btn');
    const pauseBtn = document.getElementById('pause-btn');

    if (isSimulating) {
        clearInterval(simulationInterval);
        simBtn.innerText = "Start Live Traffic Capture";
        simBtn.className = "btn btn-outline-primary";
        pauseBtn.classList.add('disabled');
        isSimulating = false;
        isPaused = false;
        pauseBtn.innerText = "⏸ Freeze Dashboard";
    } else {
        simulationInterval = setInterval(sendDummyPacket, 2000);
        simBtn.innerText = "Stop Traffic Capture";
        simBtn.className = "btn btn-danger";
        pauseBtn.classList.remove('disabled');
        isSimulating = true;
    }
}

// --- ML Adaptive Retraining Simulation ---
function simulateRetraining() {
    const btn = document.getElementById('retrain-btn');
    btn.innerHTML = '<span class="spinner-border spinner-border-sm" role="status" aria-hidden="true"></span> Retraining Hybrid Model...';
    btn.classList.replace('btn-outline-info', 'btn-info');
    btn.disabled = true;

    setTimeout(() => {
        btn.innerHTML = '✅ Model Retrained & Deployed';
        btn.classList.replace('btn-info', 'btn-success');
        
        setTimeout(() => {
            btn.innerHTML = '🔄 Trigger ML Adaptive Retraining';
            btn.classList.replace('btn-success', 'btn-outline-info');
            btn.disabled = false;
        }, 3000);
    }, 4000); 
}

async function sendDummyPacket() {
    if (isPaused) return;

    let features = new Array(69).fill(0.0);
    const selectedMode = document.getElementById('attack-type').value;
    let currentMode = selectedMode;

    if (selectedMode === 'Random') {
        const roll = Math.random();
        if (roll < 0.80) currentMode = 'Force_LOW';
        else if (roll < 0.85) currentMode = 'Force_MEDIUM';
        else if (roll < 0.95) currentMode = 'Force_HIGH';
        else currentMode = 'Force_CRITICAL';
    }

    try {
        const response = await fetch('/api/analyze', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ features: features, demo_force: currentMode })
        });

        if (response.ok) {
            const result = await response.json();
            updateDashboard(result);
        }
    } catch (error) {
        console.error("Connection failed.");
    }
}

function updateDashboard(data) {
    totalCount++;
    // FIXED ID: total-packets
    document.getElementById('total-packets').innerText = totalCount;

    const tech = data.technical_analysis;
    const risk = data.business_risk;
    const net = data.network_data; // Extract Network Data for the IPs

    if (tech.is_malicious) {
        threatCountTotal++;
        // FIXED ID: active-threats
        document.getElementById('active-threats').innerText = threatCountTotal;
    }

    if (riskCounts[risk.risk_level] !== undefined) {
        riskCounts[risk.risk_level]++;
    }

    // Safely update chart if it exists
    if (trafficChart) {
        trafficChart.data.datasets[0].data = [
            riskCounts.LOW,
            riskCounts.MEDIUM,
            riskCounts.HIGH,
            riskCounts.CRITICAL
        ];
        trafficChart.update();
    }

    let badgeClass = "badge-low";
    if (risk.risk_level === "MEDIUM") badgeClass = "badge-medium";
    if (risk.risk_level === "HIGH") badgeClass = "badge-high";
    if (risk.risk_level === "CRITICAL") badgeClass = "badge-critical";

    const tbody = document.getElementById('log-table-body');
    const row = document.createElement('tr');

    if (risk.risk_level === "HIGH" || risk.risk_level === "CRITICAL") {
        row.className = "flash-row";
    }

    const timeString = new Date().toLocaleTimeString();

    let rowContent = `<td><span class="text-muted">${timeString}</span></td>`;
    
    // View for the Technical Team (Now including the IP/Port columns!)
    if (window.USER_ROLE === 'Security_Engineer') {
        const anomalyBadge = tech.is_anomalous ? 
            '<span class="badge bg-danger">True</span>' : 
            '<span class="badge bg-secondary">False</span>';
            
        let textClass = "text-success";
        if (risk.risk_level === "MEDIUM") textClass = "text-warning";
        if (risk.risk_level === "HIGH" || risk.risk_level === "CRITICAL") textClass = "text-danger";

        rowContent += `
            <td>
                <span class="text-light">${net.dest_ip}</span><br>
                <small class="text-muted">Port: ${net.dest_port} (${net.protocol})</small>
            </td>
            <td class="fw-bold ${textClass}">${tech.final_threat_classification}</td>
            <td>${anomalyBadge}</td>
        `;
    }
    // View for the GRC / Business Team
    else {
        rowContent += `
            <td class="fw-bold text-light">${net.asset_name}</td>
            <td><span class="badge ${badgeClass}">${risk.risk_level}</span></td>
            <td><small>${risk.compliance_impact}</small></td>
        `;
    }

    rowContent += `<td><small class="text-info">${risk.recommended_action}</small></td>`;
    
    row.innerHTML = rowContent;

    tbody.insertBefore(row, tbody.firstChild);
    if (tbody.children.length > 50) tbody.removeChild(tbody.lastChild);
}