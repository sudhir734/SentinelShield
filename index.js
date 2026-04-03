/**
 * SentinelShield - Web Application Security Firewall
 *
 * This module exports the Express app for testing purposes.
 * Use server.js as the main entry point.
 */

const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const { firewallMiddleware, logs, getStats } = require('./middleware/firewall');

const app = express();

// Security & Standard Middlewares
app.use(cors());
app.use(bodyParser.json({ limit: '10mb' }));
app.use(bodyParser.urlencoded({ extended: true, limit: '10mb' }));

// Apply Firewall Middleware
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
            test: 'POST /api/test-endpoint'
        }
    });
});

app.get('/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

app.get('/api/logs', (req, res) => {
    res.json(logs.slice(-100).reverse());
});

app.get('/api/stats', (req, res) => {
    res.json(getStats());
});

app.post('/api/test-endpoint', (req, res) => {
    res.status(200).json({
        status: 'SUCCESS',
        message: 'Request was processed successfully.',
        data: req.body
    });
});

module.exports = app;