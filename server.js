require('dotenv').config();
const express = require('express');
const { execSync, exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');
const os = require('os');
const dns = require('dns');
const net = require('net');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 9527;
const SCAN_INTERVAL = parseInt(process.env.SCAN_INTERVAL) || 60000;
const ACCESS_LOG_INTERVAL = parseInt(process.env.ACCESS_LOG_INTERVAL) || 30000;

// ============ 数据库初始化 ============
const db = new Database(path.join(__dirname, 'wifi-monitor.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    ip TEXT,
    hostname TEXT DEFAULT '',
    custom_name TEXT DEFAULT '',
    vendor TEXT DEFAULT '',
    first_seen TEXT DEFAULT (datetime('now','localtime')),
    last_seen TEXT DEFAULT (datetime('now','localtime')),
    is_online INTEGER DEFAULT 1
  );

  CREATE TABLE IF NOT EXISTS connection_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT,
    ip TEXT,
    event TEXT,  -- 'online' or 'offline'
    timestamp TEXT DEFAULT (datetime('now','localtime'))
  );

  CREATE TABLE IF NOT EXISTS access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT,
    ip TEXT,
    target_ip TEXT,
    target_host TEXT DEFAULT '',
    port INTEGER,
    protocol TEXT DEFAULT '',
    timestamp TEXT DEFAULT (datetime('now','localtime'))
  );
`);

// ============ MAC 厂商查询（内置常见厂商） ============
const MAC_VENDORS = {
  'F8:4D:33': 'TP-Link',
  'AC:84:C6': 'TP-Link',
  '50:D2:F5': 'TP-Link',
  'E4:D3:32': 'TP-Link',
  '00:1A:2B': 'Cisco',
  '00:50:56': 'VMware',
  '08:00:27': 'VirtualBox',
  'B8:27:EB': 'Raspberry Pi',
  'DC:A6:32': 'Raspberry Pi',
  'AA:BB:CC': 'Apple',
  '3C:22:FB': 'Apple',
  'A4:83:E7': 'Apple',
  'F0:18:98': 'Apple',
  '84:2F:57': 'Apple',
  '38:F9:D3': 'Apple',
  'AC:DE:48': 'Apple',
  '00:1C:B3': 'Apple',
  '64:A2:F9': 'Apple',
  '78:7B:8A': 'Apple',
  'BC:D0:74': 'Apple',
  '88:66:A5': 'Apple',
  'F4:5C:89': 'Apple',
  '28:6C:07': 'Xiaomi',
  '64:09:80': 'Xiaomi',
  '7C:1D:D9': 'Xiaomi',
  '8C:DE:F9': 'Xiaomi',
  '00:9E:C8': 'Xiaomi',
  '74:23:44': 'Xiaomi',
  '50:64:2B': 'Xiaomi',
  '34:CE:00': 'Xiaomi',
  '78:11:DC': 'Xiaomi',
  'FC:64:BA': 'Xiaomi',
  '04:CF:8C': 'Xiaomi',
  'AC:C1:EE': 'Xiaomi',
  '18:59:36': 'Xiaomi',
  '9C:9D:7E': 'Xiaomi',
  '00:E0:4C': 'Realtek',
  '48:5D:60': 'Realtek',
  '52:54:00': 'QEMU/KVM',
  'B0:BE:76': 'TP-Link',
  '30:B4:9E': 'TP-Link',
  '00:23:CD': 'TP-Link',
  'EC:08:6B': 'TP-Link',
  '14:CC:20': 'TP-Link',
  '60:E3:27': 'TP-Link',
  'C0:25:E9': 'TP-Link',
  '88:25:93': 'TP-Link',
  '98:DA:C4': 'TP-Link',
  'D8:0D:17': 'TP-Link',
  '1C:3B:F3': 'Huawei',
  '00:E0:FC': 'Huawei',
  '20:F1:7C': 'Huawei',
  '48:46:FB': 'Huawei',
  '70:8C:B6': 'Huawei',
  'CC:A2:23': 'Huawei',
  '04:F9:38': 'Huawei',
  '00:18:82': 'Huawei',
  '24:69:68': 'Huawei',
  '88:A2:D7': 'Huawei',
  'B4:CD:27': 'Huawei',
  'D4:6E:5C': 'Huawei',
  '00:1E:10': 'Huawei',
  '54:A5:1B': 'Huawei',
  '5C:C3:07': 'Huawei',
  '80:D0:9B': 'Huawei',
  'E0:24:7F': 'Huawei',
  '34:12:98': 'Samsung',
  '00:26:37': 'Samsung',
  '5C:0A:5B': 'Samsung',
  '8C:F5:A3': 'Samsung',
  'AC:5F:3E': 'Samsung',
  'C0:97:27': 'Samsung',
  'F8:04:2E': 'Samsung',
  '00:07:AB': 'Samsung',
  '10:D5:42': 'Samsung',
  '30:96:FB': 'Samsung',
  '50:01:BB': 'Samsung',
  '78:BD:BC': 'Samsung',
  '94:35:0A': 'Samsung',
  'B4:3A:28': 'Samsung',
  'D0:22:BE': 'Samsung',
  'E8:50:8B': 'Samsung',
  'FC:A1:3E': 'Samsung',
  '00:BB:3A': 'Amazon',
  '74:C2:46': 'Amazon',
  'F0:F0:A4': 'Amazon',
  '40:B4:CD': 'Amazon',
  '68:54:FD': 'Amazon',
  'A0:02:DC': 'Amazon',
  'CC:F7:35': 'Amazon',
  '18:74:2E': 'Amazon',
  '44:65:0D': 'Amazon',
  'B0:FC:36': 'Amazon',
  'FC:65:DE': 'Amazon',
  '00:FC:8B': 'Amazon',
  '38:F7:3D': 'Amazon',
  '84:D6:D0': 'Amazon',
  'AC:63:BE': 'Amazon',
};

function getVendor(mac) {
  if (!mac) return '未知';
  const prefix = mac.toUpperCase().substring(0, 8);
  return MAC_VENDORS[prefix] || '未知设备';
}

// ============ 网络扫描 ============
function getLocalNetwork() {
  const interfaces = os.networkInterfaces();
  for (const name of Object.keys(interfaces)) {
    for (const iface of interfaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        const parts = iface.address.split('.');
        return {
          subnet: `${parts[0]}.${parts[1]}.${parts[2]}`,
          localIp: iface.address,
          localMac: iface.mac,
          interface: name
        };
      }
    }
  }
  return { subnet: '192.168.1', localIp: '192.168.1.1', localMac: '', interface: 'en0' };
}

function scanDevices() {
  return new Promise((resolve) => {
    const network = getLocalNetwork();
    const devices = [];

    try {
      // 先用 ping 扫描激活 ARP 表
      const pingPromises = [];
      for (let i = 1; i <= 254; i++) {
        const ip = `${network.subnet}.${i}`;
        pingPromises.push(
          new Promise((res) => {
            exec(`ping -c 1 -W 1 ${ip}`, { timeout: 2000 }, () => res());
          })
        );
      }

      // 并行 ping，但限制并发
      const batchSize = 50;
      const batches = [];
      for (let i = 0; i < pingPromises.length; i += batchSize) {
        batches.push(pingPromises.slice(i, i + batchSize));
      }

      (async () => {
        for (const batch of batches) {
          await Promise.all(batch);
        }

        // 读取 ARP 表
        try {
          const arpOutput = execSync('arp -a', { encoding: 'utf-8', timeout: 5000 });
          const lines = arpOutput.split('\n');

          for (const line of lines) {
            const match = line.match(/\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-f:]+)/i);
            if (match && match[2] !== '(incomplete)' && match[2] !== 'ff:ff:ff:ff:ff:ff') {
              const ip = match[1];
              const mac = match[2].toUpperCase().replace(/\b([0-9A-F])\b/g, '0$1');
              
              // 排除广播和组播地址
              if (ip.endsWith('.255') || ip.startsWith('224.') || ip.startsWith('239.')) continue;

              let hostname = '';
              try {
                hostname = execSync(`host ${ip} 2>/dev/null | grep 'domain name pointer' | awk '{print $NF}' | sed 's/\\.$//'`, 
                  { encoding: 'utf-8', timeout: 2000 }).trim();
              } catch (e) {}

              devices.push({
                ip,
                mac,
                hostname,
                vendor: getVendor(mac),
                is_online: 1
              });
            }
          }
        } catch (e) {
          console.error('ARP scan error:', e.message);
        }

        // 添加本机
        devices.push({
          ip: network.localIp,
          mac: network.localMac.toUpperCase(),
          hostname: os.hostname(),
          vendor: getVendor(network.localMac.toUpperCase()),
          is_online: 1,
          is_self: true
        });

        resolve(devices);
      })();
    } catch (e) {
      console.error('Scan error:', e.message);
      resolve(devices);
    }
  });
}

// ============ Bark 推送 ============
const BARK_URL = process.env.BARK_URL;
const BARK_ENCRYPT_KEY = process.env.BARK_ENCRYPT_KEY;
const BARK_ENCRYPT_IV = process.env.BARK_ENCRYPT_IV;

if (!BARK_URL || !BARK_ENCRYPT_KEY || !BARK_ENCRYPT_IV) {
  console.warn('⚠️  Bark 推送未配置，请在 .env 文件中设置 BARK_URL / BARK_ENCRYPT_KEY / BARK_ENCRYPT_IV');
}

function encryptBarkPayload(payload) {
  // AES-128-CBC，PKCS7 padding，固定 IV
  const key = Buffer.from(BARK_ENCRYPT_KEY, 'utf8'); // 16 bytes
  const iv  = Buffer.from(BARK_ENCRYPT_IV,  'utf8'); // 16 bytes
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv);
  const json = JSON.stringify(payload);
  const encrypted = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  return {
    ciphertext: encrypted.toString('base64'),
    iv: BARK_ENCRYPT_IV,  // 明文传递，与 Bark App 里填写的保持一致
  };
}

// 厂商图标映射
const VENDOR_ICONS = {
  'Apple':        'https://upload.wikimedia.org/wikipedia/commons/f/fa/Apple_logo_black.svg',
  'Xiaomi':       'https://upload.wikimedia.org/wikipedia/commons/2/29/Xiaomi_logo.svg',
  'Huawei':       'https://upload.wikimedia.org/wikipedia/commons/e/e8/Huawei_Logo.svg',
  'Samsung':      'https://upload.wikimedia.org/wikipedia/commons/2/24/Samsung_Logo.svg',
  'TP-Link':      'https://upload.wikimedia.org/wikipedia/commons/8/8f/TP-Link_logo.svg',
  'Amazon':       'https://upload.wikimedia.org/wikipedia/commons/a/a9/Amazon_logo.svg',
  'Raspberry Pi': 'https://upload.wikimedia.org/wikipedia/de/c/cb/Raspberry_Pi_Logo.svg',
  'default':      'https://day.app/assets/images/avatar.jpg',
};

function getVendorIcon(vendor) {
  if (!vendor) return VENDOR_ICONS['default'];
  for (const [key, url] of Object.entries(VENDOR_ICONS)) {
    if (vendor.includes(key)) return url;
  }
  return VENDOR_ICONS['default'];
}

function barkPush(title, body, opts = {}) {
  const { sound = 'minuet', group = 'WiFi监控', level = 'active', url = '', image = '' } = opts;

  // 构造推送参数 JSON
  const payload = {
    title,
    body,
    sound,
    group,
    level,
    ...(url   ? { url }  : {}),
    ...(image ? { icon: image } : {}),
  };

  // AES-128-CBC 加密
  const { ciphertext, iv } = encryptBarkPayload(payload);

  // POST 加密推送
  const postData = JSON.stringify({ ciphertext, iv });
  const curlCmd = `curl -s --max-time 5 -X POST "${BARK_URL}/push" -H "Content-Type: application/json" -d '${postData.replace(/'/g, "'\\''")}' `;
  exec(curlCmd, (err, stdout) => {
    if (err) { console.error('[Bark] 推送失败:', err.message); return; }
    try {
      const r = JSON.parse(stdout);
      if (r.code !== 200) console.error('[Bark] 推送异常:', stdout);
      else console.log(`[Bark] 已推送(加密): ${title}`);
    } catch (e) { console.error('[Bark] 响应解析失败:', stdout); }
  });
}

// ============ 更新数据库 ============
function updateDevices(scannedDevices) {
  const now = new Date().toLocaleString('zh-CN', { 
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false 
  }).replace(/\//g, '-');

  const insertOrUpdate = db.prepare(`
    INSERT INTO devices (mac, ip, hostname, vendor, first_seen, last_seen, is_online)
    VALUES (@mac, @ip, @hostname, @vendor, @now, @now, 1)
    ON CONFLICT(mac) DO UPDATE SET
      ip = @ip,
      hostname = CASE WHEN @hostname != '' THEN @hostname ELSE devices.hostname END,
      vendor = CASE WHEN @vendor != '未知设备' THEN @vendor ELSE devices.vendor END,
      last_seen = @now,
      is_online = 1
  `);

  const logOnline = db.prepare(`
    INSERT INTO connection_logs (mac, ip, event, timestamp) VALUES (?, ?, 'online', ?)
  `);

  const scannedMacs = new Set();

  const transaction = db.transaction(() => {
    for (const device of scannedDevices) {
      if (!device.mac || device.mac === '00:00:00:00:00:00') continue;
      scannedMacs.add(device.mac);

      const existing = db.prepare('SELECT * FROM devices WHERE mac = ?').get(device.mac);
      
      insertOrUpdate.run({
        mac: device.mac,
        ip: device.ip,
        hostname: device.hostname || '',
        vendor: device.vendor || '未知设备',
        now
      });

      // 如果设备之前离线，现在上线了，记录日志并推送
      if (!existing || existing.is_online === 0) {
        logOnline.run(device.mac, device.ip, now);
        const label = device.hostname || device.vendor || device.mac;
        barkPush(
          '🟢 设备上线',
          `${label}（${device.ip}）已连接到家里 WiFi`,
          { sound: 'minuet', level: 'active', image: getVendorIcon(device.vendor) }
        );
      }
    }

    // 标记不在扫描结果中的设备为离线
    const allDevices = db.prepare('SELECT mac, ip FROM devices WHERE is_online = 1').all();
    const logOffline = db.prepare(`
      INSERT INTO connection_logs (mac, ip, event, timestamp) VALUES (?, ?, 'offline', ?)
    `);
    const markOffline = db.prepare('UPDATE devices SET is_online = 0 WHERE mac = ?');

    for (const device of allDevices) {
      if (!scannedMacs.has(device.mac)) {
        markOffline.run(device.mac);
        logOffline.run(device.mac, device.ip, now);
        const devInfo = db.prepare('SELECT hostname, vendor, custom_name FROM devices WHERE mac = ?').get(device.mac);
        const label = (devInfo && (devInfo.custom_name || devInfo.hostname || devInfo.vendor)) || device.mac;
        const vendor = devInfo && devInfo.vendor;
        barkPush(
          '⚪ 设备离线',
          `${label}（${device.ip}）已断开家里 WiFi`,
          { sound: 'minuet', level: 'passive', image: getVendorIcon(vendor) }
        );
      }
    }
  });

  transaction();
}

// ============ DNS 监控（通过 pcap 模拟） ============
// 由于无法直接抓包，我们通过定期检查连接来模拟访问记录
function captureAccessLogs() {
  try {
    // 使用 netstat 获取当前活跃连接
    const output = execSync(
      `netstat -an 2>/dev/null | grep ESTABLISHED | head -50`,
      { encoding: 'utf-8', timeout: 5000 }
    );

    const lines = output.split('\n').filter(Boolean);
    const network = getLocalNetwork();
    const now = new Date().toLocaleString('zh-CN', {
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false
    }).replace(/\//g, '-');

    const insertLog = db.prepare(`
      INSERT INTO access_logs (mac, ip, target_ip, target_host, port, protocol, timestamp)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    for (const line of lines) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 5) continue;

      const proto = parts[0].toLowerCase();
      const localAddr = parts[3];
      const foreignAddr = parts[4];

      // 解析地址
      const localMatch = localAddr.match(/^(.+)\.(\d+)$/);
      const foreignMatch = foreignAddr.match(/^(.+)\.(\d+)$/);

      if (!localMatch || !foreignMatch) continue;

      const localIp = localMatch[1];
      const foreignIp = foreignMatch[1];
      const foreignPort = parseInt(foreignMatch[2]);

      // 只记录本地网络发出的外部连接
      if (!localIp.startsWith(network.subnet)) continue;
      if (foreignIp.startsWith(network.subnet) || foreignIp === '127.0.0.1') continue;

      // 查找对应的 MAC
      const device = db.prepare('SELECT mac FROM devices WHERE ip = ?').get(localIp);
      const mac = device ? device.mac : 'unknown';

      // 尝试反向 DNS
      let hostname = '';
      try {
        hostname = execSync(`host ${foreignIp} 2>/dev/null | grep 'domain name pointer' | head -1 | awk '{print $NF}' | sed 's/\\.$//'`,
          { encoding: 'utf-8', timeout: 1000 }).trim();
      } catch (e) {}

      // 避免重复记录（同一设备同一目标5分钟内不重复）
      const recent = db.prepare(`
        SELECT id FROM access_logs 
        WHERE mac = ? AND target_ip = ? AND port = ?
        AND timestamp > datetime(?, '-5 minutes')
        LIMIT 1
      `).get(mac, foreignIp, foreignPort, now);

      if (!recent) {
        insertLog.run(mac, localIp, foreignIp, hostname, foreignPort, proto.includes('tcp') ? 'TCP' : 'UDP', now);
      }
    }
  } catch (e) {
    // 静默处理
  }
}

// ============ API 路由 ============
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// 获取所有设备
app.get('/api/devices', (req, res) => {
  const devices = db.prepare(`
    SELECT d.*, 
      (SELECT COUNT(*) FROM connection_logs WHERE mac = d.mac) as log_count,
      (SELECT COUNT(*) FROM access_logs WHERE mac = d.mac) as access_count
    FROM devices d
    ORDER BY d.is_online DESC, d.last_seen DESC
  `).all();
  
  const network = getLocalNetwork();
  res.json({ devices, network });
});

// 手动触发扫描
app.post('/api/scan', async (req, res) => {
  try {
    const devices = await scanDevices();
    updateDevices(devices);
    res.json({ success: true, count: devices.length });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// 获取设备连接日志
app.get('/api/logs/:mac', (req, res) => {
  const logs = db.prepare(`
    SELECT * FROM connection_logs 
    WHERE mac = ? 
    ORDER BY timestamp DESC 
    LIMIT 100
  `).all(req.params.mac);
  res.json(logs);
});

// 获取访问记录
app.get('/api/access', (req, res) => {
  const { mac, page = 1, limit = 50 } = req.query;
  const offset = (page - 1) * limit;

  let query = `SELECT a.*, d.custom_name, d.hostname as device_name 
    FROM access_logs a 
    LEFT JOIN devices d ON a.mac = d.mac`;
  let countQuery = 'SELECT COUNT(*) as total FROM access_logs a';
  const params = [];

  if (mac) {
    query += ' WHERE a.mac = ?';
    countQuery += ' WHERE a.mac = ?';
    params.push(mac);
  }

  query += ' ORDER BY a.timestamp DESC LIMIT ? OFFSET ?';

  const total = db.prepare(countQuery).get(...params)?.total || 0;
  const logs = db.prepare(query).all(...params, parseInt(limit), parseInt(offset));

  res.json({ logs, total, page: parseInt(page), limit: parseInt(limit) });
});

// 修改设备备注名
app.put('/api/devices/:mac/name', (req, res) => {
  const { name } = req.body;
  db.prepare('UPDATE devices SET custom_name = ? WHERE mac = ?').run(name, req.params.mac);
  res.json({ success: true });
});

// 获取统计数据
app.get('/api/stats', (req, res) => {
  const onlineCount = db.prepare('SELECT COUNT(*) as count FROM devices WHERE is_online = 1').get().count;
  const totalCount = db.prepare('SELECT COUNT(*) as count FROM devices').get().count;
  const todayConnections = db.prepare(`
    SELECT COUNT(*) as count FROM connection_logs 
    WHERE date(timestamp) = date('now','localtime')
  `).get().count;
  const todayAccess = db.prepare(`
    SELECT COUNT(*) as count FROM access_logs 
    WHERE date(timestamp) = date('now','localtime')
  `).get().count;

  // 最近24小时每小时在线设备数
  const hourlyStats = db.prepare(`
    SELECT strftime('%H', timestamp) as hour, COUNT(DISTINCT mac) as count
    FROM connection_logs
    WHERE timestamp > datetime('now','localtime','-24 hours') AND event = 'online'
    GROUP BY hour
    ORDER BY hour
  `).all();

  // 访问最多的目标
  const topTargets = db.prepare(`
    SELECT target_ip, target_host, COUNT(*) as count
    FROM access_logs
    WHERE date(timestamp) = date('now','localtime')
    GROUP BY target_ip
    ORDER BY count DESC
    LIMIT 10
  `).all();

  res.json({
    onlineCount,
    totalCount,
    todayConnections,
    todayAccess,
    hourlyStats,
    topTargets
  });
});

// 设备在线时间段统计
app.get('/api/timeline', (req, res) => {
  const { date } = req.query;
  const targetDate = date || new Date().toLocaleDateString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit'
  }).replace(/\//g, '-');

  const logs = db.prepare(`
    SELECT c.mac, c.ip, c.event, c.timestamp,
           COALESCE(d.custom_name, d.hostname, d.vendor, c.mac) as name,
           d.vendor
    FROM connection_logs c
    LEFT JOIN devices d ON c.mac = d.mac
    WHERE date(c.timestamp) = ?
    ORDER BY c.mac, c.timestamp ASC
  `).all(targetDate);

  const allDevs = db.prepare(`
    SELECT DISTINCT d.mac,
           COALESCE(d.custom_name, d.hostname, d.vendor, d.mac) as name,
           d.vendor, d.is_online, d.ip
    FROM devices d
    WHERE d.mac IN (
      SELECT DISTINCT mac FROM connection_logs WHERE date(timestamp) = ?
      UNION
      SELECT mac FROM devices WHERE is_online = 1
    )
  `).all(targetDate);

  const deviceMap = {};
  for (const dev of allDevs) {
    deviceMap[dev.mac] = {
      mac: dev.mac, name: dev.name, vendor: dev.vendor,
      ip: dev.ip, is_online: dev.is_online,
      segments: [], totalOnline: 0
    };
  }

  const logsByMac = {};
  for (const log of logs) {
    if (!logsByMac[log.mac]) logsByMac[log.mac] = [];
    logsByMac[log.mac].push(log);
  }

  const dayStart = targetDate + ' 00:00:00';
  const dayEnd   = targetDate + ' 23:59:59';
  const nowStr   = new Date().toLocaleString('zh-CN', {
    year:'numeric', month:'2-digit', day:'2-digit',
    hour:'2-digit', minute:'2-digit', second:'2-digit', hour12: false
  }).replace(/\//g, '-');

  for (const mac of Object.keys(deviceMap)) {
    const devLogs = logsByMac[mac] || [];
    const dev = deviceMap[mac];
    let segStart = null;

    if (devLogs.length > 0 && devLogs[0].event === 'offline') segStart = dayStart;
    if (devLogs.length === 0 && dev.is_online) segStart = dayStart;

    for (const log of devLogs) {
      if (log.event === 'online') {
        segStart = log.timestamp;
      } else if (log.event === 'offline' && segStart) {
        const duration = Math.round((new Date(log.timestamp.replace(/-/g,'/')) - new Date(segStart.replace(/-/g,'/'))) / 1000);
        dev.segments.push({ start: segStart, end: log.timestamp, duration });
        dev.totalOnline += duration;
        segStart = null;
      }
    }

    if (segStart) {
      const endTs = dev.is_online ? nowStr : dayEnd;
      const duration = Math.round((new Date(endTs.replace(/-/g,'/')) - new Date(segStart.replace(/-/g,'/'))) / 1000);
      dev.segments.push({ start: segStart, end: endTs, duration, active: !!dev.is_online });
      dev.totalOnline += duration;
    }
  }

  const availableDates = db.prepare(`
    SELECT DISTINCT date(timestamp) as d FROM connection_logs ORDER BY d DESC LIMIT 30
  `).all().map(r => r.d);

  res.json({
    date: targetDate,
    devices: Object.values(deviceMap).sort((a, b) => b.totalOnline - a.totalOnline),
    availableDates
  });
});

// 删除设备
app.delete('/api/devices/:mac', (req, res) => {
  const mac = req.params.mac;
  db.prepare('DELETE FROM connection_logs WHERE mac = ?').run(mac);
  db.prepare('DELETE FROM access_logs WHERE mac = ?').run(mac);
  db.prepare('DELETE FROM devices WHERE mac = ?').run(mac);
  res.json({ success: true });
});

// ============ 启动 ============
async function startServer() {
  // 初始扫描
  console.log('🔍 正在扫描局域网设备...');
  const devices = await scanDevices();
  updateDevices(devices);
  console.log(`✅ 发现 ${devices.length} 个设备`);

  // 定时扫描
  setInterval(async () => {
    const devices = await scanDevices();
    updateDevices(devices);
  }, SCAN_INTERVAL);

  // 定时采集访问记录
  setInterval(() => {
    captureAccessLogs();
  }, ACCESS_LOG_INTERVAL);

  // 立即采集一次
  captureAccessLogs();

  app.listen(PORT, '0.0.0.0', () => {
    const network = getLocalNetwork();
    console.log(`\n🏠 WiFi 监控面板已启动！`);
    console.log(`📡 本机访问: http://localhost:${PORT}`);
    console.log(`📱 手机访问: http://${network.localIp}:${PORT}`);
    console.log(`📊 自动扫描间隔: ${SCAN_INTERVAL / 1000}秒`);
    console.log(`📝 访问记录采集间隔: ${ACCESS_LOG_INTERVAL / 1000}秒\n`);

    // 启动通知
    const onlineCount = db.prepare('SELECT COUNT(*) as c FROM devices WHERE is_online = 1').get().c;
    barkPush(
      '🏠 WiFi 监控已启动',
      `当前在线 ${onlineCount} 台设备，设备上线/离线将自动推送`,
      { sound: 'minuet', level: 'active' }
    );
  });
}

startServer();
