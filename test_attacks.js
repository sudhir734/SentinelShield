const http = require('http');

const payloads = [
    { name: 'Normal Request', data: { username: 'john_doe', message: 'Hello!' }, expected: 'SUCCESS' },
    { name: 'SQL Injection', data: { query: "' OR 1=1 --" }, expected: 'DETECTED' },
    { name: 'Cross-Site Scripting', data: { comment: "<script>alert('XSS')</script>" }, expected: 'DETECTED' },
    { name: 'Local File Inclusion', data: { path: "../../../etc/passwd" }, expected: 'DETECTED' },
    { name: 'Command Injection', data: { cmd: "ls -la; whoami" }, expected: 'DETECTED' },
    { name: 'PII Detection (Mobile)', data: { contact: "9876543210" }, expected: 'DETECTED' },
    { name: 'Anomaly Accumulation (Medium 1)', data: { redirect: "continue=" }, expected: 'LOGGED_OR_SUCCESS' },
    { name: 'Anomaly Accumulation (Medium 2)', data: { id: "isAdmin", email: "user@example.com" }, expected: 'LOGGED_OR_SUCCESS' },
    { name: 'Anomaly Accumulation (Medium 3)', data: { query: "timestamp=123&continue=" }, expected: 'DETECTED' }
];

async function runTest(payload) {
    return new Promise((resolve) => {
        const postData = JSON.stringify(payload.data);
        const options = {
            hostname: 'localhost',
            port: 3000,
            path: '/api/test-endpoint',
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Length': postData.length
            }
        };

        const req = http.request(options, (res) => {
            let body = '';
            res.on('data', (chunk) => body += chunk);
            res.on('end', () => {
                try {
                    const result = JSON.parse(body);
                    console.log(`[${payload.name}] Status: ${res.statusCode}, Result: ${result.status}`);
                    
                    let passed = false;
                    const resultStatus = result.status;
                    const expectedStatus = payload.expected;

                    if (expectedStatus === 'SUCCESS') {
                        passed = (resultStatus === 'SUCCESS');
                    } else if (expectedStatus === 'DETECTED') {
                        passed = (resultStatus === 'DETECTED' || resultStatus === 'BLOCKED');
                    } else if (expectedStatus === 'LOGGED_OR_SUCCESS') {
                        passed = (resultStatus === 'SUCCESS' || resultStatus === 'DETECTED' || resultStatus === 'BLOCKED');
                    }

                    if (passed) {
                        console.log(`  ✅ Passed`);
                    } else {
                        console.log(`  ❌ Failed (Expected ${expectedStatus}, Got ${resultStatus})`);
                    }
                } catch (e) {
                    console.log(`[${payload.name}] Error parsing JSON. Status: ${res.statusCode}, Raw Body: ${body.substring(0, 100)}`);
                }
                resolve();
            });
        });

        req.on('error', (e) => {
            console.error(`Problem with request: ${e.message}`);
            resolve();
        });

        req.write(postData);
        req.end();
    });
}

(async () => {
    console.log('--- Starting SentinelShield Security Tests ---');
    for (const p of payloads) {
        await runTest(p);
    }
    console.log('--- Tests Completed ---');
})();
