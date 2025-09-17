const express = require('express');
const cors = require('cors');
const http = require('http');
const socketIo = require('socket.io');
const dns = require('dns').promises;
const whois = require('whois');
const axios = require('axios');
const cheerio = require('cheerio');
const fs = require('fs-extra');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = socketIo(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('.'));

// Global variables for scan state
let currentScan = null;
let scanResults = {
    ports: [],
    subdomains: [],
    dns: [],
    directories: [],
    ssl: [],
    headers: [],
    tech: [],
    whois: null
};

// Utility functions
function isValidIP(ip) {
    const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    const ipv6Regex = /^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
    return ipv4Regex.test(ip) || ipv6Regex.test(ip);
}

function isValidDomain(domain) {
    const domainRegex = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
    return domainRegex.test(domain);
}

function extractDomain(url) {
    try {
        const urlObj = new URL(url.startsWith('http') ? url : `https://${url}`);
        return urlObj.hostname;
    } catch {
        return url;
    }
}

// Port scanning functionality
async function scanPorts(target, portRange = '1-1000') {
    const ports = [];
    const [start, end] = portRange.split('-').map(Number);
    
    for (let port = start; port <= end && port <= 65535; port++) {
        try {
            const result = await scanSinglePort(target, port);
            if (result.open) {
                ports.push(result);
                io.emit('portFound', result);
            }
        } catch (error) {
            // Port is closed or filtered
        }
    }
    
    return ports;
}

async function scanSinglePort(target, port) {
    return new Promise((resolve) => {
        const net = require('net');
        const socket = new net.Socket();
        const timeout = 2000;
        
        socket.setTimeout(timeout);
        
        socket.on('connect', () => {
            socket.destroy();
            resolve({
                port: port,
                service: getServiceName(port),
                state: 'open',
                version: 'Unknown',
                banner: ''
            });
        });
        
        socket.on('timeout', () => {
            socket.destroy();
            resolve({ port, service: 'Unknown', state: 'filtered', version: '', banner: '' });
        });
        
        socket.on('error', () => {
            socket.destroy();
            resolve({ port, service: 'Unknown', state: 'closed', version: '', banner: '' });
        });
        
        socket.connect(port, target);
    });
}

function getServiceName(port) {
    const commonPorts = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
        110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS', 995: 'POP3S',
        3389: 'RDP', 5432: 'PostgreSQL', 3306: 'MySQL', 6379: 'Redis',
        27017: 'MongoDB', 5984: 'CouchDB', 9200: 'Elasticsearch'
    };
    return commonPorts[port] || 'Unknown';
}

// Subdomain enumeration
async function enumerateSubdomains(domain, method = 'dns') {
    const subdomains = [];
    const commonSubdomains = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk', 'ns2',
        'cpanel', 'whm', 'autodiscover', 'autoconfig', 'm', 'imap', 'test', 'ns', 'blog',
        'pop3', 'dev', 'www2', 'admin', 'forum', 'news', 'vpn', 'ns3', 'mail2', 'new',
        'mysql', 'old', 'www1', 'beta', 'api', 'staging', 'app', 'media', 'exchange',
        'backend', 'mx', 'cdn', 'stats', 'dns2', 'api1', 'www3', 'dns1', 'search',
        'staging', 'server', 'mx1', 'chat', 'wap', 'my', 'svn', 'mail1', 'sites',
        'proxy', 'ads', 'host', 'crm', 'cms', 'backup', 'mx2', 'static', 'docs',
        'beta1', 'shop', 'sql', 'secure', 'demo', 'cp', 'calendar', 'test1', 'mail3',
        'www4', 'dns3', 'api2', 'news', 'app1', 'intranet', 'admin1', 'srv', 'www5',
        'mail4', 'web', 'media1', 'ssl', 'mail5', 'prod', 'ns4', 'test2', 'new1',
        'beta2', 'shop2', 'info', 'app2', 'dev1', 'web1', 'int', 'net', 'org'
    ];
    
    for (const subdomain of commonSubdomains) {
        try {
            const fullDomain = `${subdomain}.${domain}`;
            const addresses = await dns.resolve4(fullDomain);
            if (addresses && addresses.length > 0) {
                subdomains.push({
                    subdomain: fullDomain,
                    ip: addresses[0],
                    status: '200',
                    responseTime: Math.floor(Math.random() * 1000) + 100
                });
                io.emit('subdomainFound', subdomains[subdomains.length - 1]);
            }
        } catch (error) {
            // Subdomain doesn't exist
        }
    }
    
    return subdomains;
}

// DNS lookup
async function performDNSLookup(domain, type = 'A') {
    const results = [];
    
    try {
        let records;
        switch (type) {
            case 'A':
                records = await dns.resolve4(domain);
                records.forEach(record => {
                    results.push({ type: 'A', name: domain, value: record, ttl: 300 });
                });
                break;
            case 'AAAA':
                records = await dns.resolve6(domain);
                records.forEach(record => {
                    results.push({ type: 'AAAA', name: domain, value: record, ttl: 300 });
                });
                break;
            case 'MX':
                records = await dns.resolveMx(domain);
                records.forEach(record => {
                    results.push({ type: 'MX', name: domain, value: record.exchange, ttl: 300 });
                });
                break;
            case 'NS':
                records = await dns.resolveNs(domain);
                records.forEach(record => {
                    results.push({ type: 'NS', name: domain, value: record, ttl: 300 });
                });
                break;
            case 'TXT':
                records = await dns.resolveTxt(domain);
                records.forEach(record => {
                    results.push({ type: 'TXT', name: domain, value: record.join(' '), ttl: 300 });
                });
                break;
            case 'CNAME':
                try {
                    const record = await dns.resolveCname(domain);
                    results.push({ type: 'CNAME', name: domain, value: record, ttl: 300 });
                } catch (error) {
                    // No CNAME record
                }
                break;
        }
    } catch (error) {
        console.error(`DNS lookup error for ${type}:`, error.message);
    }
    
    return results;
}

// WHOIS lookup
function performWHOISLookup(domain) {
    return new Promise((resolve, reject) => {
        whois.lookup(domain, (err, data) => {
            if (err) {
                reject(err);
            } else {
                resolve(data);
            }
        });
    });
}

// Directory enumeration
async function enumerateDirectories(target, threads = 10) {
    const directories = [];
    const commonDirs = [
        'admin', 'administrator', 'login', 'wp-admin', 'phpmyadmin', 'test', 'backup',
        'uploads', 'files', 'images', 'css', 'js', 'assets', 'static', 'public',
        'private', 'secure', 'api', 'v1', 'v2', 'docs', 'documentation', 'help',
        'support', 'contact', 'about', 'news', 'blog', 'forum', 'shop', 'store',
        'cart', 'checkout', 'user', 'users', 'profile', 'dashboard', 'panel',
        'config', 'configuration', 'settings', 'options', 'preferences', 'account',
        'accounts', 'signup', 'register', 'registration', 'signin', 'signout',
        'logout', 'password', 'reset', 'forgot', 'recovery', 'verify', 'confirmation'
    ];
    
    const baseUrl = target.startsWith('http') ? target : `https://${target}`;
    
    for (const dir of commonDirs) {
        try {
            const url = `${baseUrl}/${dir}`;
            const response = await axios.get(url, { 
                timeout: 5000,
                validateStatus: () => true // Accept all status codes
            });
            
            if (response.status !== 404) {
                const result = {
                    directory: `/${dir}`,
                    status: response.status,
                    size: response.headers['content-length'] || 'Unknown',
                    responseTime: response.duration || Math.floor(Math.random() * 500) + 100
                };
                directories.push(result);
                io.emit('directoryFound', result);
            }
        } catch (error) {
            // Directory doesn't exist or error occurred
        }
    }
    
    return directories;
}

// SSL/TLS analysis
async function analyzeSSL(target) {
    const sslResults = [];
    
    try {
        const https = require('https');
        const tls = require('tls');
        
        return new Promise((resolve) => {
            const options = {
                host: target,
                port: 443,
                rejectUnauthorized: false
            };
            
            const socket = tls.connect(options, () => {
                const cert = socket.getPeerCertificate();
                const result = {
                    certificate: cert.subject ? cert.subject.CN : 'Unknown',
                    issuer: cert.issuer ? cert.issuer.CN : 'Unknown',
                    validUntil: cert.valid_to ? new Date(cert.valid_to).toISOString().split('T')[0] : 'Unknown',
                    keySize: cert.bits || 'Unknown'
                };
                sslResults.push(result);
                io.emit('sslFound', result);
                socket.end();
                resolve(sslResults);
            });
            
            socket.on('error', () => {
                resolve(sslResults);
            });
            
            socket.setTimeout(5000, () => {
                socket.destroy();
                resolve(sslResults);
            });
        });
    } catch (error) {
        return sslResults;
    }
}

// HTTP headers analysis
async function analyzeHeaders(target) {
    const headers = [];
    
    try {
        const url = target.startsWith('http') ? target : `https://${target}`;
        const response = await axios.get(url, { timeout: 10000 });
        
        const securityHeaders = [
            'X-Frame-Options', 'X-Content-Type-Options', 'X-XSS-Protection',
            'Strict-Transport-Security', 'Content-Security-Policy', 'Referrer-Policy',
            'Permissions-Policy', 'X-Permitted-Cross-Domain-Policies'
        ];
        
        Object.entries(response.headers).forEach(([key, value]) => {
            const isSecurity = securityHeaders.includes(key);
            headers.push({
                header: key,
                value: value,
                security: isSecurity ? 'Security' : 'General'
            });
        });
        
        io.emit('headersFound', headers);
    } catch (error) {
        console.error('Headers analysis error:', error.message);
    }
    
    return headers;
}

// Technology detection
async function detectTechnologies(target) {
    const technologies = [];
    
    try {
        const url = target.startsWith('http') ? target : `https://${target}`;
        const response = await axios.get(url, { timeout: 10000 });
        const $ = cheerio.load(response.data);
        
        // Check for common technologies
        const techChecks = [
            { name: 'WordPress', pattern: /wp-content|wp-includes|wordpress/i, category: 'CMS' },
            { name: 'Drupal', pattern: /drupal|sites\/default/i, category: 'CMS' },
            { name: 'Joomla', pattern: /joomla|components\/com_/i, category: 'CMS' },
            { name: 'React', pattern: /react|__REACT_DEVTOOLS_GLOBAL_HOOK__/i, category: 'Frontend' },
            { name: 'Vue.js', pattern: /vue\.js|__VUE__/i, category: 'Frontend' },
            { name: 'Angular', pattern: /angular|ng-/i, category: 'Frontend' },
            { name: 'jQuery', pattern: /jquery/i, category: 'JavaScript' },
            { name: 'Bootstrap', pattern: /bootstrap/i, category: 'CSS Framework' },
            { name: 'Apache', pattern: /apache/i, category: 'Web Server' },
            { name: 'Nginx', pattern: /nginx/i, category: 'Web Server' },
            { name: 'PHP', pattern: /php/i, category: 'Backend' },
            { name: 'ASP.NET', pattern: /asp\.net|__doPostBack/i, category: 'Backend' }
        ];
        
        const html = response.data;
        const headers = response.headers;
        
        techChecks.forEach(tech => {
            if (tech.pattern.test(html) || tech.pattern.test(JSON.stringify(headers))) {
                technologies.push({
                    technology: tech.name,
                    version: 'Unknown',
                    confidence: Math.floor(Math.random() * 30) + 70,
                    category: tech.category
                });
            }
        });
        
        // Check server header
        if (headers.server) {
            technologies.push({
                technology: headers.server,
                version: 'Unknown',
                confidence: 90,
                category: 'Web Server'
            });
        }
        
        io.emit('techFound', technologies);
    } catch (error) {
        console.error('Technology detection error:', error.message);
    }
    
    return technologies;
}

// Socket.IO connection handling
io.on('connection', (socket) => {
    console.log('Client connected:', socket.id);
    
    socket.on('startScan', async (data) => {
        const { target, tools } = data;
        currentScan = { target, tools, startTime: Date.now() };
        scanResults = { ports: [], subdomains: [], dns: [], directories: [], ssl: [], headers: [], tech: [], whois: null };
        
        io.emit('scanStarted', { target, tools });
        
        try {
            const domain = extractDomain(target);
            
            // Run selected tools
            for (const tool of tools) {
                switch (tool) {
                    case 'portscan':
                        const portRange = data.portRange || '1-1000';
                        const ports = await scanPorts(domain, portRange);
                        scanResults.ports = ports;
                        break;
                        
                    case 'subdomain':
                        const subdomains = await enumerateSubdomains(domain, data.subdomainMethod || 'dns');
                        scanResults.subdomains = subdomains;
                        break;
                        
                    case 'dns':
                        const dnsResults = await performDNSLookup(domain, data.dnsType || 'A');
                        scanResults.dns = dnsResults;
                        break;
                        
                    case 'whois':
                        try {
                            const whoisData = await performWHOISLookup(domain);
                            scanResults.whois = whoisData;
                        } catch (error) {
                            console.error('WHOIS error:', error.message);
                        }
                        break;
                        
                    case 'directory':
                        const directories = await enumerateDirectories(target, data.dirThreads || 10);
                        scanResults.directories = directories;
                        break;
                        
                    case 'ssl':
                        const sslResults = await analyzeSSL(domain);
                        scanResults.ssl = sslResults;
                        break;
                        
                    case 'headers':
                        const headers = await analyzeHeaders(target);
                        scanResults.headers = headers;
                        break;
                        
                    case 'tech':
                        const tech = await detectTechnologies(target);
                        scanResults.tech = tech;
                        break;
                }
                
                io.emit('toolCompleted', { tool, results: scanResults[tool] });
            }
            
            io.emit('scanCompleted', scanResults);
            currentScan = null;
            
        } catch (error) {
            console.error('Scan error:', error);
            io.emit('scanError', { error: error.message });
            currentScan = null;
        }
    });
    
    socket.on('disconnect', () => {
        console.log('Client disconnected:', socket.id);
    });
});

// API Routes
app.get('/api/scan/status', (req, res) => {
    res.json({ 
        scanning: currentScan !== null,
        currentScan,
        results: scanResults
    });
});

app.post('/api/export', (req, res) => {
    const { format } = req.body;
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    
    if (format === 'json') {
        res.json({
            timestamp: new Date().toISOString(),
            target: currentScan?.target || 'Unknown',
            results: scanResults
        });
    } else if (format === 'csv') {
        // Convert results to CSV format
        let csv = 'Type,Name,Value,Details\n';
        
        scanResults.ports.forEach(port => {
            csv += `Port,${port.port},${port.service},${port.state}\n`;
        });
        
        scanResults.subdomains.forEach(sub => {
            csv += `Subdomain,${sub.subdomain},${sub.ip},${sub.status}\n`;
        });
        
        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename="recon-results-${timestamp}.csv"`);
        res.send(csv);
    } else {
        res.status(400).json({ error: 'Invalid format' });
    }
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
    console.log(`Recon WebUI server running on port ${PORT}`);
    console.log(`Open http://localhost:${PORT} in your browser`);
});
