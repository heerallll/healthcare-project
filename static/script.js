const socket = io('http://localhost:5000');

let entropyChart, cpuChart, operationsChart;
let alertCount = 0;

const chartConfig = {
    type: 'line',
    options: {
        responsive: true,
        maintainAspectRatio: true,
        plugins: {
            legend: { display: false }
        },
        scales: {
            y: {
                beginAtZero: true,
                grid: {
                    color: 'rgba(159, 184, 159, 0.1)',
                    borderColor: 'rgba(159, 184, 159, 0.3)'
                },
                ticks: {
                    color: '#9fb89f',
                    font: {
                        family: 'Space Mono'
                    }
                }
            },
            x: {
                grid: {
                    color: 'rgba(159, 184, 159, 0.1)',
                    borderColor: 'rgba(159, 184, 159, 0.3)'
                },
                ticks: {
                    color: '#9fb89f',
                    font: {
                        family: 'Space Mono'
                    }
                }
            }
        }
    }
};

function initCharts() {
    entropyChart = new Chart(document.getElementById('entropyChart'), {
        ...chartConfig,
        data: {
            labels: [],
            datasets: [{
                label: 'Entropy',
                data: [],
                borderColor: '#d4c44a',
                backgroundColor: 'rgba(212, 196, 74, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: '#d4c44a'
            }]
        }
    });

    cpuChart = new Chart(document.getElementById('cpuChart'), {
        ...chartConfig,
        data: {
            labels: [],
            datasets: [{
                label: 'CPU %',
                data: [],
                borderColor: '#9fb89f',
                backgroundColor: 'rgba(159, 184, 159, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: '#9fb89f'
            }]
        }
    });

    operationsChart = new Chart(document.getElementById('operationsChart'), {
        ...chartConfig,
        data: {
            labels: [],
            datasets: [{
                label: 'Operations',
                data: [],
                borderColor: '#c4d4c4',
                backgroundColor: 'rgba(196, 212, 196, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                pointRadius: 3,
                pointBackgroundColor: '#c4d4c4'
            }]
        }
    });
}

function updateChart(chart, label, value) {
    if (chart.data.labels.length > 20) {
        chart.data.labels.shift();
        chart.data.datasets[0].data.shift();
    }
    chart.data.labels.push(label);
    chart.data.datasets[0].data.push(value);
    chart.update('none');
}

socket.on('connect', () => {
    console.log('Connected to security system');
    showNotification('Connected to Security System', 'success');
});

socket.on('disconnect', () => {
    console.log('Disconnected from security system');
    showNotification('Disconnected from Security System', 'danger');
    updateSystemStatusRibbon(false);
});

socket.on('system_status', (data) => {
    updateSystemStatusRibbon(data.running);
    updateAgentStatus('agentA', data.running);
    updateAgentStatus('agentB', data.running);
});

socket.on('new_threat', (alert) => {
    addAlert(alert);
    alertCount++;
    document.getElementById('alertCount').textContent = alertCount;
    showNotification(`THREAT: ${alert.type.toUpperCase()} DETECTED`, 'danger');
});

socket.on('stats_update', (stats) => {
    document.getElementById('activeThreats').textContent = stats.active_threats || 0;
    document.getElementById('totalIncidents').textContent = stats.total_threats || 0;
    document.getElementById('filesMonitored').textContent = stats.files_monitored || 0;
    document.getElementById('dataTransfers').textContent = stats.data_transfers || 0;
});

socket.on('metrics_update', (metrics) => {
    updateChart(entropyChart, metrics.timestamp, metrics.entropy);
    updateChart(cpuChart, metrics.timestamp, metrics.cpu);
    updateChart(operationsChart, metrics.timestamp, metrics.operations);
});

socket.on('notification', (data) => {
    showNotification(data.message, data.type);
});

function updateSystemStatusRibbon(running) {
    const ribbon = document.getElementById('systemStatusRibbon');
    if (running) {
        ribbon.textContent = 'SYSTEM ACTIVE';
        ribbon.style.background = '#d4c44a';
        ribbon.style.color = '#0a0e0a';
    } else {
        ribbon.textContent = 'SYSTEM OFFLINE';
        ribbon.style.background = '#c4d4c4';
        ribbon.style.color = '#0a0e0a';
    }
}

function updateAgentStatus(agentId, active) {
    const agentCard = document.getElementById(agentId);
    if (active) {
        agentCard.classList.add('active');
    } else {
        agentCard.classList.remove('active');
    }
}

function addAlert(alert) {
    const alertsList = document.getElementById('alertsList');
    const noAlerts = alertsList.querySelector('.no-alerts');
    if (noAlerts) {
        noAlerts.remove();
    }

    const alertEl = document.createElement('div');
    alertEl.className = `alert-item ${alert.severity.toLowerCase()}`;
    
    const time = new Date(alert.timestamp).toLocaleTimeString('en-US', {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    });
    
    alertEl.innerHTML = `
        <div class="alert-header-row">
            <span class="alert-type">[!] ${alert.type.toUpperCase()}</span>
            <span class="alert-time">${time}</span>
        </div>
        <div class="alert-message">
            Agent: ${alert.agent.toUpperCase()} | Severity: ${alert.severity}
            ${alert.data.prediction ? ` | Confidence: ${(alert.data.prediction * 100).toFixed(1)}%` : ''}
        </div>
    `;
    
    alertsList.insertBefore(alertEl, alertsList.firstChild);
    
    if (alertsList.children.length > 50) {
        alertsList.removeChild(alertsList.lastChild);
    }
}

function showNotification(message, type = 'info') {
    const container = document.getElementById('notificationContainer');
    
    const notification = document.createElement('div');
    notification.className = `notification ${type}`;
    notification.textContent = message;
    
    container.appendChild(notification);
    
    setTimeout(() => {
        notification.style.animation = 'slideOutRight 0.3s ease-out';
        setTimeout(() => {
            notification.remove();
        }, 300);
    }, 4000);
}

function startSystem() {
    socket.emit('start_system', { watch_path: './test_files' });
    showNotification('Starting Security System...', 'info');
}

function stopSystem() {
    socket.emit('stop_system');
    showNotification('Stopping Security System...', 'info');
}

function simulateRansomware() {
    showNotification('Initiating Ransomware Simulation...', 'info');
    fetch('http://localhost:5000/api/simulate_attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'ransomware' })
    })
    .then(response => response.json())
    .then(data => {
        console.log('Ransomware simulation started:', data);
    })
    .catch(error => {
        console.error('Error:', error);
        showNotification('Simulation Failed', 'danger');
    });
}

function simulateDataLeak() {
    showNotification('Initiating Data Leak Simulation...', 'info');
    fetch('http://localhost:5000/api/simulate_attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'data_leak' })
    })
    .then(response => response.json())
    .then(data => {
        console.log('Data leak simulation started:', data);
    })
    .catch(error => {
        console.error('Error:', error);
        showNotification('❌ Simulation Failed', 'danger');
    });
}

function clearAlerts() {
    const alertsList = document.getElementById('alertsList');
    alertsList.innerHTML = `
        <div class="no-alerts">
            <div class="no-alerts-icon">[ ]</div>
            <p>NO THREATS DETECTED</p>
            <p class="no-alerts-sub">System monitoring active. All systems nominal.</p>
        </div>
    `;
    alertCount = 0;
    document.getElementById('alertCount').textContent = '0';
    showNotification('Alert log cleared', 'success');
}

function scrollToTop() {
    window.scrollTo({
        top: 0,
        behavior: 'smooth'
    });
}

function toggleFullscreen() {
    if (!document.fullscreenElement) {
        document.documentElement.requestFullscreen();
    } else {
        document.exitFullscreen();
    }
}

setInterval(() => {
    if (socket.connected) {
        fetch('http://localhost:5000/api/status')
            .then(response => response.json())
            .then(data => {
                console.log('System status:', data);
            })
            .catch(error => {
                console.error('Status fetch error:', error);
            });
    }
}, 10000);

document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        startSystem();
    }
    
    if ((e.ctrlKey || e.metaKey) && e.key === 'x') {
        e.preventDefault();
        stopSystem();
    }
    
    if ((e.ctrlKey || e.metaKey) && e.key === 'r') {
        e.preventDefault();
        simulateRansomware();
    }
    
    if ((e.ctrlKey || e.metaKey) && e.key === 'l') {
        e.preventDefault();
        clearAlerts();
    }
});

document.addEventListener('DOMContentLoaded', () => {
    console.log('Healthcare Security Dashboard Loaded');
    initCharts();
    
    console.log('Keyboard Shortcuts:');
    console.log('  Ctrl/Cmd + K: Start System');
    console.log('  Ctrl/Cmd + X: Stop System');
    console.log('  Ctrl/Cmd + R: Simulate Ransomware');
    console.log('  Ctrl/Cmd + L: Clear Alerts');
});

const style = document.createElement('style');
style.textContent = `
    @keyframes slideOutRight {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }
`;
document.head.appendChild(style);
