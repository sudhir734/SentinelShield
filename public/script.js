document.addEventListener('DOMContentLoaded', () => {
    // Tab Switching Logic
    const navItems = document.querySelectorAll('.nav-item');
    const tabContents = document.querySelectorAll('.tab-content');

    navItems.forEach(item => {
        item.addEventListener('click', () => {
            const tabId = item.getAttribute('data-tab');
            
            navItems.forEach(n => n.classList.remove('active'));
            tabContents.forEach(t => t.classList.remove('active'));

            item.classList.add('active');
            const target = document.getElementById(tabId);
            if (target) target.classList.add('active');

            if (tabId === 'rules') fetchRules();
        });
    });

    const flagMap = {
        'USA': '🇺🇸', 'China': '🇨🇳', 'Russia': '🇷🇺', 'Germany': '🇩🇪', 
        'Brazil': '🇧🇷', 'India': '🇮🇳', 'UK': '🇬🇧', 'France': '🇫🇷', 
        'Australia': '🇦🇺', 'Japan': '🇯🇵'
    };

    // Smooth Counter Helper
    function animateValue(id, start, end, duration) {
        const obj = document.getElementById(id);
        if (!obj) return;
        if (start === end) return;
        
        let startTimestamp = null;
        const step = (timestamp) => {
            if (!startTimestamp) startTimestamp = timestamp;
            const progress = Math.min((timestamp - startTimestamp) / duration, 1);
            const val = Math.floor(progress * (end - start) + start);
            obj.innerHTML = val;
            if (progress < 1) {
                window.requestAnimationFrame(step);
            }
        };
        window.requestAnimationFrame(step);
    }

    let prevStats = { totalAlerts: 0, uniqueIps: 0, totalRequests: 0 };

    // Dashboard Data Updater
    async function updateDashboard() {
        try {
            // 1. Fetch Stats
            const statsRes = await fetch('/api/stats');
            const stats = await statsRes.json();

            // Update Stats with animation
            if (stats.totalAlerts !== prevStats.totalAlerts) {
                animateValue('total-alerts', prevStats.totalAlerts, stats.totalAlerts, 1000);
            }
            if (stats.uniqueIps !== prevStats.uniqueIps) {
                animateValue('unique-ips', prevStats.uniqueIps, stats.uniqueIps, 1000);
            }
            
            const avgScore = parseFloat(stats.avgRiskScore || 0);
            document.getElementById('avg-risk-score').textContent = avgScore.toFixed(1);
            const fill = document.getElementById('score-fill');
            if (fill) fill.style.width = `${Math.min(avgScore, 100)}%`;

            prevStats = stats;

            // Update Countries List
            const countriesList = document.getElementById('countries-list');
            if (countriesList && stats.topCountries) {
                const sortedCountries = Object.entries(stats.topCountries)
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 5);
                
                countriesList.innerHTML = sortedCountries.map(([name, count]) => `
                    <div class="country-item">
                        <div class="country-name">
                            <span class="country-flag">${flagMap[name] || '🌐'}</span>
                            <span>${name}</span>
                        </div>
                        <span class="country-count">${count}</span>
                    </div>
                `).join('') || '<div class="no-data">No data yet</div>';
            }

            // 2. Fetch Latest Logs
            const logsRes = await fetch('/api/logs?limit=20');
            const logs = await logsRes.json();

            const feed = document.getElementById('alerts-feed');
            if (!feed) return;

            if (logs.length === 0) {
                feed.innerHTML = '<div class="no-alerts">Initializing global threat monitoring...</div>';
                return;
            }

            // Detect new alerts for animation
            const currentIds = new Set(Array.from(feed.querySelectorAll('.alert-item')).map(el => el.dataset.id));

            feed.innerHTML = logs.map(log => {
                const severityClass = log.severity.toLowerCase();
                const time = new Date(log.timestamp).toLocaleTimeString();
                const score = Math.round(log.score || 0);
                const flag = log.geo ? (flagMap[log.geo.country] || '🌐') : '🌐';
                const isNew = !currentIds.has(log.id);

                return `
                    <div class="alert-item ${severityClass} ${isNew ? 'new-alert' : ''}" data-id="${log.id}">
                        <div class="alert-info">
                            <h4>
                                <span class="country-flag">${flag}</span>
                                ${log.category}
                            </h4>
                            <div class="alert-meta">
                                <span>🕒 ${time}</span>
                                <span>🌐 ${log.ip}</span>
                                <span>📍 ${log.path}</span>
                            </div>
                        </div>
                        <div class="alert-actions">
                            <span class="risk-tag">RISK: ${score}</span>
                        </div>
                    </div>
                `;
            }).join('');

        } catch (err) {
            console.error('Dashboard sync error:', err);
        }
    }

    // Simulator Logic
    const simForm = document.getElementById('sim-form');
    const simResult = document.getElementById('sim-result');
    let simRequests = 0;

    if (simForm) {
        simForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const method = document.getElementById('sim-method').value;
            const payloadText = document.getElementById('sim-payload').value;
            
            simResult.innerHTML = '<div class="loader">Propagating request...</div>';
            
            try {
                let options = {
                    method: method,
                    headers: { 'Content-Type': 'application/json' }
                };

                if (method === 'POST') {
                    try {
                        JSON.parse(payloadText);
                        options.body = payloadText;
                    } catch (e) {
                        simResult.innerHTML = '<div style="color: #ef4444">Invalid JSON payload format</div>';
                        return;
                    }
                }

                const response = await fetch('/api/test-endpoint', options);
                const data = await response.json();

                simRequests++;
                document.getElementById('total-requests').textContent = simRequests;

                simResult.innerHTML = `
                    <div class="sim-response">
                        <div style="color: #38bdf8; margin-bottom: 1rem">>>> HTTP ${response.status} EXECUTED</div>
                        <pre>${JSON.stringify(data, null, 2)}</pre>
                    </div>
                `;
                
                setTimeout(updateDashboard, 500);

            } catch (err) {
                simResult.innerHTML = `<div style="color: #ef4444">Network Topology Error: ${err.message}</div>`;
            }
        });
    }

    // Rules Rendering
    async function fetchRules() {
        try {
            const rulesRes = await fetch('/rules.json');
            const data = await rulesRes.json();
            
            const container = document.getElementById('rules-container');
            if (!container) return;
            
            container.innerHTML = data.signatures.map(rule => `
                <div class="rule-card">
                    <div class="id">${rule.id}</div>
                    <h3>${rule.name}</h3>
                    <p>${rule.description}</p>
                    <code>${rule.pattern}</code>
                </div>
            `).join('');
        } catch (err) {
            console.error('Failed to fetch rules:', err);
        }
    }

    // Initial load and sync
    updateDashboard();
    setInterval(updateDashboard, 3000);
});
