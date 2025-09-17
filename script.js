// Global variables
let socket;
let currentTarget = '';
let selectedTools = [];
let scanInProgress = false;

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    initializeSocket();
    setupEventListeners();
    updateToolSelection();
});

// Socket.IO connection
function initializeSocket() {
    socket = io();
    
    socket.on('connect', () => {
        console.log('Connected to server');
        updateTargetStatus('Connected to server', 'success');
    });
    
    socket.on('disconnect', () => {
        console.log('Disconnected from server');
        updateTargetStatus('Disconnected from server', 'error');
    });
    
    socket.on('scanStarted', (data) => {
        console.log('Scan started:', data);
        scanInProgress = true;
        showProgressSection();
        updateTargetStatus(`Scanning ${data.target}...`, 'scanning');
        clearResults();
    });
    
    socket.on('scanCompleted', (results) => {
        console.log('Scan completed:', results);
        scanInProgress = false;
        hideProgressSection();
        updateTargetStatus('Scan completed successfully', 'success');
        updateOverviewStats(results);
    });
    
    socket.on('scanError', (error) => {
        console.error('Scan error:', error);
        scanInProgress = false;
        hideProgressSection();
        updateTargetStatus(`Scan failed: ${error.error}`, 'error');
    });
    
    socket.on('toolCompleted', (data) => {
        console.log('Tool completed:', data);
        updateResultsTable(data.tool, data.results);
    });
    
    socket.on('portFound', (port) => {
        addResultToTable('ports', port);
    });
    
    socket.on('subdomainFound', (subdomain) => {
        addResultToTable('subdomains', subdomain);
    });
    
    socket.on('directoryFound', (directory) => {
        addResultToTable('directories', directory);
    });
    
    socket.on('sslFound', (ssl) => {
        addResultToTable('ssl', ssl);
    });
    
    socket.on('headersFound', (headers) => {
        addResultToTable('headers', headers);
    });
    
    socket.on('techFound', (tech) => {
        addResultToTable('tech', tech);
    });
}

// Event listeners
function setupEventListeners() {
    // Target input
    const targetInput = document.getElementById('targetInput');
    targetInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            startRecon();
        }
    });
    
    // Tool selection
    const toolCards = document.querySelectorAll('.tool-card');
    toolCards.forEach(card => {
        card.addEventListener('click', function() {
            const tool = this.dataset.tool;
            toggleToolSelection(tool, this);
        });
    });
    
    // Tab switching
    const tabButtons = document.querySelectorAll('.tab-btn');
    tabButtons.forEach(btn => {
        btn.addEventListener('click', function() {
            const tabName = this.textContent.toLowerCase().replace(/\s+/g, '');
            showTab(tabName);
        });
    });
}

// Tool selection management
function toggleToolSelection(tool, element) {
    if (selectedTools.includes(tool)) {
        selectedTools = selectedTools.filter(t => t !== tool);
        element.classList.remove('selected');
    } else {
        selectedTools.push(tool);
        element.classList.add('selected');
    }
    updateToolSelection();
}

function updateToolSelection() {
    const toolCards = document.querySelectorAll('.tool-card');
    toolCards.forEach(card => {
        if (selectedTools.includes(card.dataset.tool)) {
            card.classList.add('selected');
        } else {
            card.classList.remove('selected');
        }
    });
}

// Start reconnaissance
function startRecon() {
    const targetInput = document.getElementById('targetInput');
    const target = targetInput.value.trim();
    
    if (!target) {
        alert('Please enter a target');
        return;
    }
    
    if (selectedTools.length === 0) {
        alert('Please select at least one tool');
        return;
    }
    
    if (scanInProgress) {
        alert('A scan is already in progress');
        return;
    }
    
    currentTarget = target;
    
    // Get tool-specific parameters
    const toolParams = {};
    selectedTools.forEach(tool => {
        switch (tool) {
            case 'portscan':
                toolParams.portRange = document.getElementById('portRange').value;
                break;
            case 'subdomain':
                toolParams.subdomainMethod = document.getElementById('subdomainMethod').value;
                break;
            case 'dns':
                toolParams.dnsType = document.getElementById('dnsType').value;
                break;
            case 'directory':
                toolParams.dirThreads = parseInt(document.getElementById('dirThreads').value);
                break;
        }
    });
    
    // Start the scan
    socket.emit('startScan', {
        target: target,
        tools: selectedTools,
        ...toolParams
    });
}

// UI Updates
function updateTargetStatus(message, type) {
    const statusElement = document.getElementById('targetStatus');
    statusElement.textContent = message;
    statusElement.className = `status-${type}`;
}

function showProgressSection() {
    const progressSection = document.getElementById('progressSection');
    progressSection.style.display = 'block';
    updateProgress(0, 'Initializing...');
}

function hideProgressSection() {
    const progressSection = document.getElementById('progressSection');
    progressSection.style.display = 'none';
}

function updateProgress(percent, text) {
    const progressFill = document.getElementById('progressFill');
    const progressText = document.getElementById('progressText');
    const progressPercent = document.getElementById('progressPercent');
    
    progressFill.style.width = `${percent}%`;
    progressText.textContent = text;
    progressPercent.textContent = `${percent}%`;
}

function clearResults() {
    const tables = ['ports', 'subdomains', 'dns', 'directories', 'ssl', 'headers', 'tech'];
    tables.forEach(table => {
        const tbody = document.querySelector(`#${table}Table tbody`);
        if (tbody) {
            tbody.innerHTML = '';
        }
    });
    
    // Reset overview stats
    document.getElementById('openPortsCount').textContent = '0';
    document.getElementById('subdomainsCount').textContent = '0';
    document.getElementById('directoriesCount').textContent = '0';
    document.getElementById('vulnerabilitiesCount').textContent = '0';
}

function updateOverviewStats(results) {
    document.getElementById('openPortsCount').textContent = results.ports.length;
    document.getElementById('subdomainsCount').textContent = results.subdomains.length;
    document.getElementById('directoriesCount').textContent = results.directories.length;
    
    // Calculate vulnerabilities (simplified)
    let vulnerabilities = 0;
    if (results.ports.some(p => p.port === 21 || p.port === 23)) vulnerabilities += 1;
    if (results.ssl.length === 0 && results.ports.some(p => p.port === 80)) vulnerabilities += 1;
    if (results.headers.some(h => h.header === 'X-Frame-Options' && h.value === 'DENY')) vulnerabilities += 1;
    
    document.getElementById('vulnerabilitiesCount').textContent = vulnerabilities;
}

function updateResultsTable(tool, results) {
    switch (tool) {
        case 'ports':
            results.forEach(port => addResultToTable('ports', port));
            break;
        case 'subdomains':
            results.forEach(sub => addResultToTable('subdomains', sub));
            break;
        case 'dns':
            results.forEach(record => addResultToTable('dns', record));
            break;
        case 'directories':
            results.forEach(dir => addResultToTable('directories', dir));
            break;
        case 'ssl':
            results.forEach(ssl => addResultToTable('ssl', ssl));
            break;
        case 'headers':
            results.forEach(header => addResultToTable('headers', header));
            break;
        case 'tech':
            results.forEach(tech => addResultToTable('tech', tech));
            break;
    }
}

function addResultToTable(tableName, data) {
    const tbody = document.querySelector(`#${tableName}Table tbody`);
    if (!tbody) return;
    
    const row = document.createElement('tr');
    
    switch (tableName) {
        case 'ports':
            row.innerHTML = `
                <td>${data.port}</td>
                <td>${data.service}</td>
                <td><span class="status-${data.state}">${data.state}</span></td>
                <td>${data.version}</td>
                <td>${data.banner}</td>
            `;
            break;
        case 'subdomains':
            row.innerHTML = `
                <td>${data.subdomain}</td>
                <td>${data.ip}</td>
                <td><span class="status-${data.status === '200' ? 'open' : 'closed'}">${data.status}</span></td>
                <td>${data.responseTime}ms</td>
            `;
            break;
        case 'dns':
            row.innerHTML = `
                <td>${data.type}</td>
                <td>${data.name}</td>
                <td>${data.value}</td>
                <td>${data.ttl}</td>
            `;
            break;
        case 'directories':
            row.innerHTML = `
                <td>${data.directory}</td>
                <td><span class="status-${data.status === 200 ? 'open' : 'closed'}">${data.status}</span></td>
                <td>${data.size}</td>
                <td>${data.responseTime}ms</td>
            `;
            break;
        case 'ssl':
            row.innerHTML = `
                <td>${data.certificate}</td>
                <td>${data.issuer}</td>
                <td>${data.validUntil}</td>
                <td>${data.keySize}</td>
            `;
            break;
        case 'headers':
            row.innerHTML = `
                <td>${data.header}</td>
                <td>${data.value}</td>
                <td>${data.security}</td>
            `;
            break;
        case 'tech':
            row.innerHTML = `
                <td>${data.technology}</td>
                <td>${data.version}</td>
                <td>${data.confidence}%</td>
                <td>${data.category}</td>
            `;
            break;
    }
    
    tbody.appendChild(row);
}

// Tab management
function showTab(tabName) {
    // Hide all tab panes
    const tabPanes = document.querySelectorAll('.tab-pane');
    tabPanes.forEach(pane => pane.classList.remove('active'));
    
    // Remove active class from all tab buttons
    const tabButtons = document.querySelectorAll('.tab-btn');
    tabButtons.forEach(btn => btn.classList.remove('active'));
    
    // Show selected tab pane
    const selectedPane = document.getElementById(tabName);
    if (selectedPane) {
        selectedPane.classList.add('active');
    }
    
    // Add active class to selected tab button
    const selectedButton = Array.from(tabButtons).find(btn => 
        btn.textContent.toLowerCase().replace(/\s+/g, '') === tabName
    );
    if (selectedButton) {
        selectedButton.classList.add('active');
    }
}

// Export functionality
function exportResults() {
    if (scanInProgress) {
        alert('Please wait for the scan to complete before exporting');
        return;
    }
    
    const format = prompt('Export format (json/csv):', 'json');
    if (!format || !['json', 'csv'].includes(format.toLowerCase())) {
        alert('Please select a valid format (json or csv)');
        return;
    }
    
    fetch('/api/export', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ format: format.toLowerCase() })
    })
    .then(response => {
        if (format === 'json') {
            return response.json();
        } else {
            return response.blob();
        }
    })
    .then(data => {
        if (format === 'json') {
            const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
            downloadBlob(blob, `recon-results-${new Date().toISOString().split('T')[0]}.json`);
        } else {
            downloadBlob(data, `recon-results-${new Date().toISOString().split('T')[0]}.csv`);
        }
    })
    .catch(error => {
        console.error('Export error:', error);
        alert('Export failed: ' + error.message);
    });
}

function downloadBlob(blob, filename) {
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.URL.revokeObjectURL(url);
}

// Clear all functionality
function clearAll() {
    if (scanInProgress) {
        alert('Please wait for the scan to complete before clearing');
        return;
    }
    
    if (confirm('Are you sure you want to clear all results?')) {
        clearResults();
        selectedTools = [];
        updateToolSelection();
        document.getElementById('targetInput').value = '';
        updateTargetStatus('Ready to scan', 'ready');
    }
}

// Utility functions
function isValidTarget(target) {
    const urlRegex = /^https?:\/\/.+/;
    const domainRegex = /^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}$/;
    const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    
    return urlRegex.test(target) || domainRegex.test(target) || ipRegex.test(target);
}

// Add some CSS for selected tools
const style = document.createElement('style');
style.textContent = `
    .tool-card.selected {
        border-color: #667eea !important;
        background: linear-gradient(135deg, rgba(102, 126, 234, 0.1), rgba(118, 75, 162, 0.1)) !important;
        transform: translateY(-5px) !important;
        box-shadow: 0 10px 25px rgba(102, 126, 234, 0.3) !important;
    }
    
    .status-ready { color: #48bb78; }
    .status-scanning { color: #ed8936; }
    .status-success { color: #48bb78; }
    .status-error { color: #f56565; }
`;
document.head.appendChild(style);
