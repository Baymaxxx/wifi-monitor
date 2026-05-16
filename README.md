# WiFi Monitor 🏠📡

局域网 WiFi 设备监控面板，实时检测设备上下线，通过 Bark 加密推送通知到 iPhone。

## 功能

- 自动扫描局域网设备（ARP 扫描）
- 设备上线/离线实时推送（Bark AES-128-CBC 加密推送）
- Web 监控面板（手机/电脑均可访问）
- 设备连接时间线（甘特图）
- 访问记录采集
- 设备备注管理

## 快速开始

### 1. 克隆项目

```bash
git clone https://github.com/zhongshuai/wifi-monitor.git
cd wifi-monitor
```

### 2. 安装依赖

```bash
npm install
```

### 3. 配置环境变量

```bash
cp .env.example .env
```

编辑 `.env` 文件，填入你的 Bark 推送配置：

```
BARK_URL=https://api.day.app/你的推送key
BARK_ENCRYPT_KEY=你的16位加密key
BARK_ENCRYPT_IV=1234567890abcdef
```

> 同时需要在 Bark App → 设置 → 推送加密 中填写相同的 Key 和 IV。

### 4. 启动

```bash
npm start
```

启动后访问 `http://localhost:9527`，手机可通过 `http://你的电脑IP:9527` 访问。

## 环境要求

- Node.js >= 16
- macOS（使用 `arp -a` 和 `ping` 进行局域网扫描）

## 技术栈

- Express 5
- better-sqlite3（本地 SQLite 数据库）
- Bark（iOS 推送，AES-128-CBC 加密）
