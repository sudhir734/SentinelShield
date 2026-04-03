const fs = require('fs');
const path = require('path');

const rulesPath = path.join(__dirname, '..', 'rules.json');
let rules;
let signatures = [];

// Helper to precompile signatures
function compileRules(rulesData) {
    return rulesData.signatures.map(sig => ({
        ...sig,
        regex: new RegExp(sig.pattern, 'i')
    }));
}

// Initial Load
function loadRules() {
    try {
        const data = fs.readFileSync(rulesPath, 'utf8');
        rules = JSON.parse(data);
        signatures = compileRules(rules);
        console.log('[Firewall] Rules loaded successfully. Total signatures:', signatures.length);
    } catch (err) {
        console.error('Failed to load rules.json:', err.message);
        rules = { signatures: [], rateLimit: { windowMs: 60000, maxRequests: 100, blockDurationMs: 300000 } };
        signatures = [];
    }
}

// Watch rules for Hot-Reloading
fs.watch(rulesPath, (eventType) => {
    if (eventType === 'change') {
        console.log('[Firewall] rules.json changed. Hot-reloading rules...');
        setTimeout(loadRules, 100); // small delay to ensure file write completes
    }
});

loadRules();

// In-memory logs and stats
const logs = [];
const ipStats = new Map();
const MAX_LOGS = 500;

// File logging setup
const logsDir = path.join(__dirname, '..', 'logs');
const logFilePath = path.join(logsDir, 'security.log');

try {
    if (!fs.existsSync(logsDir)) {
        fs.mkdirSync(logsDir, { recursive: true });
    }
} catch (err) {}

function writeLogToFile(alert) {
    const logLine = JSON.stringify(alert) + '\n';
    fs.appendFile(logFilePath, logLine, (err) => {
        if (err) console.error('Failed to write log file:', err.message);
    });
}

// Pseudo Geo-IP mocked data mapping randomly based on IP hash
function getMockGeoIP(ip) {
    const countries = ['USA', 'China', 'Russia', 'Germany', 'Brazil', 'India', 'UK', 'France', 'Australia', 'Japan'];
    const codes = ['US', 'CN', 'RU', 'DE', 'BR', 'IN', 'GB', 'FR', 'AU', 'JP'];
    // hash ip to get consistent random
    let hash = 0;
    for (let i = 0; i < ip.length; i++) hash += ip.charCodeAt(i);
    const index = hash % countries.length;
    return { country: countries[index], code: codes[index] };
}

// Advanced Alert Logging with Risk Score
function logAlert(req, matchedRules, totalScore, action) {
    const clientIp = getClientIp(req);
    const geo = getMockGeoIP(clientIp);
    const highestSeverityRule = matchedRules.sort((a, b) => {
        const s = { 'CRITICAL': 3, 'HIGH': 2, 'MEDIUM': 1, 'LOW': 0 };
        return s[b.severity] - s[a.severity];
    })[0];

    const alert = {
        id: `${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
        timestamp: new Date().toISOString(),
        ip: clientIp,
        geo: geo,
        method: req.method,
        path: req.originalUrl || req.url,
        type: highestSeverityRule ? 'SIGNATURE' : 'RATE_LIMIT',
        category: highestSeverityRule ? highestSeverityRule.name : 'RATE_LIMIT',
        severity: highestSeverityRule ? highestSeverityRule.severity : 'HIGH',
        score: totalScore,
        action: action,
        matchedSignatures: matchedRules.map(r => r.id),
        details: highestSeverityRule ? highestSeverityRule.description : 'Rate limit exceeded',
        payload: JSON.stringify({
            query: req.query,
            body: req.body,
            headers: {
                'user-agent': req.headers['user-agent'],
                'content-type': req.headers['content-type']
            }
        })
    };
    
    logs.push(alert);
    if (logs.length > MAX_LOGS) logs.shift();

    writeLogToFile(alert);
    console.error(`[${alert.severity}] [Score: ${totalScore}] ${action} ${alert.category} from ${alert.ip} (${geo.country}) - ${alert.path}`);

    return alert;
}

function getClientIp(req) {
    return req.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
           req.headers['x-real-ip'] ||
           req.ip ||
           req.connection.remoteAddress ||
           'unknown';
}

const severityScores = {
    'CRITICAL': 100, // Insta-block
    'HIGH': 50,
    'MEDIUM': 30,
    'LOW': 10
};

const firewallMiddleware = (req, res, next) => {
    const clientIp = getClientIp(req);
    const now = Date.now();

    // 1. Rate Limiting Logic
    if (!ipStats.has(clientIp)) {
        ipStats.set(clientIp, {
            count: 0,
            firstRequest: now,
            blockedUntil: 0,
            anomalyScore: 0
        });
    }

    const stats = ipStats.get(clientIp);

    if (stats.blockedUntil > now) {
        logAlert(req, [], 100, 'BLOCKED');
        return res.status(429).json({
            status: 'BLOCKED',
            message: 'Your IP is temporarily blocked due to abusive behavior.',
            retryAfter: Math.ceil((stats.blockedUntil - now) / 1000)
        });
    }

    if (now - stats.firstRequest > rules.rateLimit.windowMs) {
        stats.count = 0;
        stats.firstRequest = now;
        stats.anomalyScore = Math.max(0, stats.anomalyScore - 10); // Decay anomaly score
    }

    stats.count++;

    if (stats.count > rules.rateLimit.maxRequests) {
        stats.blockedUntil = now + rules.rateLimit.blockDurationMs;
        logAlert(req, [], 100, 'BLOCKED');
        return res.status(429).json({
            status: 'BLOCKED',
            message: 'Rate limit exceeded. Too many requests.',
            retryAfter: Math.ceil(rules.rateLimit.blockDurationMs / 1000)
        });
    }

    // 2. Risk Scoring Detection Engine
    const scanTargets = [
        req.originalUrl || req.url,
        req.query ? Object.values(req.query).join(' ') : '',
        req.body ? (typeof req.body === 'string' ? req.body : JSON.stringify(req.body)) : '',
        req.headers['user-agent'] || ''
    ].filter(Boolean);

    const searchString = scanTargets.join(' ');
    let totalScore = 0;
    const matchedRules = [];

    for (const sig of signatures) {
        if (sig.regex.test(searchString)) {
            matchedRules.push(sig);
            totalScore += severityScores[sig.severity] || 0;
        }
    }

    // Accumulate with historical anomaly score
    stats.anomalyScore += (totalScore > 0 ? (totalScore * 0.1) : 0);
    const effectiveScore = totalScore + stats.anomalyScore;

    if (effectiveScore >= 100) {
        // Block Threshold Reached
        stats.blockedUntil = now + rules.rateLimit.blockDurationMs;
        const alert = logAlert(req, matchedRules, effectiveScore, 'BLOCKED');
        return res.status(403).json({
            status: 'DETECTED',
            message: `Security Threat Blocked (Risk Score: ${Math.round(effectiveScore)})`,
            alert: alert
        });
    } else if (effectiveScore > 0) {
        // Log but allow
        logAlert(req, matchedRules, effectiveScore, 'LOGGED');
    }

    next();
};

function getStats() {
    return {
        totalAlerts: logs.length,
        uniqueIps: ipStats.size,
        avgRiskScore: logs.length > 0 ? (logs.reduce((acc, log) => acc + (log.score || 0), 0) / logs.length).toFixed(1) : 0,
        alertsBySeverity: logs.reduce((acc, log) => {
            acc[log.severity] = (acc[log.severity] || 0) + 1;
            return acc;
        }, {}),
        alertsByType: logs.reduce((acc, log) => {
            acc[log.type] = (acc[log.type] || 0) + 1;
            return acc;
        }, {}),
        topCountries: logs.reduce((acc, log) => {
            if (log.geo && log.geo.country) {
                acc[log.geo.country] = (acc[log.geo.country] || 0) + 1;
            }
            return acc;
        }, {})
    };
}

function clearLogs() {
    logs.length = 0;
}

module.exports = {
    firewallMiddleware,
    logs,
    ipStats,
    getStats,
    clearLogs,
    getClientIp,
    getMockGeoIP
};
