const request = require('supertest');
const app = require('../index');
const { clearLogs, logs } = require('../middleware/firewall');

// Helper to make requests
const makeRequest = async (endpoint, method, body = null) => {
    const req = request(app);
    if (method === 'GET') {
        return req.get(endpoint);
    } else if (method === 'POST') {
        return req.post(endpoint).send(body);
    }
};

// Clear logs before each test
beforeEach(() => {
    clearLogs();
});

describe('SentinelShield Firewall', () => {

    describe('Health Check', () => {
        test('GET /health returns ok', async () => {
            const res = await makeRequest('/health', 'GET');
            expect(res.status).toBe(200);
            expect(res.body.status).toBe('ok');
        });
    });

    describe('Normal Requests', () => {
        test('POST /api/test-endpoint with normal data succeeds', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ username: 'john_doe', message: 'Hello World!' });

            expect(res.status).toBe(200);
            expect(res.body.status).toBe('SUCCESS');
        });

        test('GET /api/search with normal query succeeds', async () => {
            const res = await request(app)
                .get('/api/search?q=hello');

            expect(res.status).toBe(200);
            expect(res.body.query).toBe('hello');
        });
    });

    describe('SQL Injection Detection', () => {
        test('Blocks classic SQL injection - OR 1=1', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ query: "' OR 1=1 --" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
            expect(res.body.message).toMatch(/SQL/i);
        });

        test('Blocks UNION SELECT injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ query: "1 UNION SELECT * FROM users" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks time-based SQL injection - SLEEP', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ query: "1; SLEEP(5)" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks SQL injection via query param', async () => {
            const res = await request(app)
                .get("/api/search?q=' OR '1'='1");

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('NoSQL Injection Detection', () => {
        test('Blocks $where injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ query: { $where: "this.password == this.password" } });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks $gt/$lt operators in attack context', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ username: { $gt: "" } });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Cross-Site Scripting (XSS) Detection', () => {
        test('Blocks <script> tags', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ comment: "<script>alert('XSS')</script>" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks event handlers - onclick', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ comment: "<img src=x onerror=alert(1)>" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks javascript: URLs', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ url: "javascript:alert(document.cookie)" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks iframe injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ content: "<iframe src='evil.com'></iframe>" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Local/Remote File Inclusion Detection', () => {
        test('Blocks directory traversal', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ path: "../../../etc/passwd" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks /etc/passwd access', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ file: "/etc/passwd" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks remote file inclusion', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ url: "https://evil.com/shell.php" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks .env file access attempt', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ path: ".env" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Command Injection Detection', () => {
        test('Blocks pipe command injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ cmd: "test | cat /etc/passwd" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks semicolon command injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ host: "localhost; whoami" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks backtick command injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ filename: "`id`" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks whoami command', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ input: "test && whoami" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('SSRF Detection', () => {
        test('Blocks localhost SSRF', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ url: "http://localhost/admin" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks 127.0.0.1 SSRF', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ url: "http://127.0.0.1:8080/internal" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks AWS metadata endpoint', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ callback: "http://169.254.169.254/latest/meta-data/" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks private IP ranges', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ url: "http://192.168.1.1/admin" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('XXE Detection', () => {
        test('Blocks XXE entity declaration', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ xml: '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>' });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks SYSTEM keyword in XML', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ data: '<!ENTITY xxe SYSTEM "http://evil.com/xxe">' });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Template Injection Detection', () => {
        test('Blocks Jinja2 template injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ template: "{{ config.items() }}" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks expression language injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ input: "${7*7}" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Prototype Pollution Detection', () => {
        test('Blocks __proto__ injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ __proto__: { isAdmin: true } });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks constructor.prototype injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ constructor: { prototype: { isAdmin: true } } });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('LDAP Injection Detection', () => {
        test('Blocks LDAP injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ username: "admin)(cn=*))(|(cn=*" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Path Traversal Detection', () => {
        test('Blocks encoded path traversal', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ path: "%2e%2e%2f%2e%2e%2fetc%2fpasswd" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks double-encoded traversal', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ file: "%252e%252e%252f%252e%252e%252fetc%252fpasswd" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('CRLF Injection Detection', () => {
        test('Blocks CRLF injection', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ url: "http://example.com%0d%0aSet-Cookie: hacked=true" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Deserialization Attack Detection', () => {
        test('Blocks PHP serialized object', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ data: 'O:8:"stdClass":1:{s:3:"foo";s:3:"bar";}' });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });

        test('Blocks Java serialization marker', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ payload: "rO0ABXNyAAR" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('JWT Attack Detection', () => {
        test('Blocks alg:none attack', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ token: '{"alg":"none"}' });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('GraphQL Attack Detection', () => {
        test('Blocks introspection query', async () => {
            const res = await request(app)
                .post('/api/test-endpoint')
                .send({ query: "{ __schema { types { name } } }" });

            expect(res.status).toBe(403);
            expect(res.body.status).toBe('DETECTED');
        });
    });

    describe('Logging', () => {
        test('Alerts are logged correctly', async () => {
            await request(app)
                .post('/api/test-endpoint')
                .send({ malicious: "' OR 1=1 --" });

            const res = await request(app).get('/api/logs');
            expect(res.body.length).toBeGreaterThan(0);
            expect(res.body[0].category).toMatch(/SQL/i);
        });
    });

    describe('Stats', () => {
        test('Stats endpoint returns correct structure', async () => {
            await request(app)
                .post('/api/test-endpoint')
                .send({ q: "' OR 1=1" });

            const res = await request(app).get('/api/stats');
            expect(res.body).toHaveProperty('totalAlerts');
            expect(res.body).toHaveProperty('uniqueIps');
        });
    });
});