const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');
const { firewallMiddleware, logs, getStats } = require('./middleware/firewall');

const app = express();
const PORT = process.env.PORT || 3000;

// Security Headers with Helmet
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'", "https://fonts.googleapis.com"],
            styleSrc: ["'self'", "https://fonts.googleapis.com"],
            fontSrc: ["'self'", "https://fonts.gstatic.com"],
            imgSrc: ["'self'", "data:"]
        }
    },
    crossOriginEmbedderPolicy: false
}));

// Security & Standard Middlewares
app.use(cors({
    origin: process.env.CORS_ORIGIN || '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE'],
    credentials: true
}));
app.use(bodyParser.json({ limit: '10mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));

// Serve static dashboard files
app.use(express.static(path.join(__dirname, 'public')));

// Apply Firewall Middleware to all routes
app.use(firewallMiddleware);

// API Routes
app.get('/', (req, res) => {
    res.json({
        name: 'SentinelShield',
        version: '1.0.0',
        description: 'Web Application Security Firewall',
        endpoints: {
            health: 'GET /health',
            logs: 'GET /api/logs',
            stats: 'GET /api/stats',
            test: 'POST /api/test-endpoint',
            data: 'POST /api/data',
            search: 'GET /api/search?q=<query>'
        }
    });
});

app.get('/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

app.get('/api/logs', (req, res) => {
    const limit = parseInt(req.query.limit) || 100;
    const severity = req.query.severity;
    let filteredLogs = logs;

    if (severity && ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(severity)) {
        filteredLogs = logs.filter(log => log.severity === severity);
    }

    res.json(filteredLogs.slice(-limit).reverse());
});

app.get('/api/stats', (req, res) => {
    res.json(getStats());
});

app.post('/api/test-endpoint', (req, res) => {
    res.status(200).json({
        status: 'SUCCESS',
        message: 'Request was processed successfully. No threats detected.',
        data: req.body,
        timestamp: new Date().toISOString()
    });
});

app.post('/api/data', (req, res) => {
    res.json({
        message: 'Data received successfully',
        data: req.body,
        timestamp: new Date().toISOString()
    });
});

app.get('/api/search', (req, res) => {
    const query = req.query.q || '';
    res.json({
        query,
        results: [],
        timestamp: new Date().toISOString()
    });
});

// 404 handler
app.use((req, res) => {
    res.status(404).json({
        status: 'ERROR',
        message: 'Endpoint not found'
    });
});

// Error handler
app.use((err, req, res, next) => {
    console.error('Server error:', err);
    res.status(500).json({
        status: 'ERROR',
        message: 'Internal server error'
    });
});

app.listen(PORT, () => {
    console.log(`\n========================================`);
    console.log(`  SentinelShield Security Server`);
    console.log(`========================================`);
    console.log(`  Running on port ${PORT}`);
    console.log(`  Dashboard: http://localhost:${PORT}/index.html`);
    console.log(`========================================\n`);
});