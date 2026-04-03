# SentinelShield | Advanced Cyber SOC Dashboard

SentinelShield is an enterprise-grade Web Application Firewall (WAF) and Security Operations Center (SOC) dashboard. It features a cumulative **Risk Scoring Engine**, **Geo-IP Intelligence**, and **Hot-Reloading** security signatures.

## 🚀 Quick Start
1. **Prepare Node.js**: Ensure you have Node 18+ installed.
2. **Install**: `npm install`
3. **Run**: `npm start`
4. **Access**: [http://localhost:3000](http://localhost:3000)

---

## 🏗️ Deployment (Cloud / Production)

### 1. Render / Railway / Render (Easiest)
- Connect this repository to **Render** or **Railway**.
- Set the **Build Command** to `npm install`.
- Set the **Start Command** to `npm start`.
- The platform will automatically assign a `PORT` environment variable.

### 2. VPS with PM2 (Enterprise)
```bash
# Install PM2
npm install -g pm2

# Install dependencies (production only)
npm install --omit=dev

# Start the dashboard process
pm2 start server.js --name "sentinelshield"

# Auto-restart on reboot
pm2 startup
pm2 save
```

## 🔒 Security Best Practices
- **Use HTTPS**: Always deploy with a valid SSL/TLS certificate (e.g., Let's Encrypt).
- **Environment Variables**: Use a `.env` file for any production-sensitive secrets.
- **Tuning**: Adjust the risk scores in `rules.json` to suit your specific application traffic.
