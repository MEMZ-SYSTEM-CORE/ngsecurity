const express = require('express');
const fs = require('fs').promises;
const path = require('path');
const app = express();
const port = 3001;

// 中间件
app.use(express.json());
app.use(express.static('public'));

// 处理根路径请求，返回管理界面
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'CloudScanDashboard.html'));
});

// 数据文件路径
const DATABASE_FILE = path.join(__dirname, 'virus_signatures.txt');
const VERSION_FILE = path.join(__dirname, 'version.json');
const SCAN_LOG_FILE = path.join(__dirname, 'scan_logs.json');

// 扫描日志存储
let scanLogs = [];

// 统计数据
let stats = {
  totalScans: 0,
  threatsDetected: 0,
  lastUpdate: new Date().toISOString()
};

// 示例病毒库数据 - 包含更多真实病毒类型的MD5签名
let sampleSignatures = [
  // 蠕虫病毒 (Worm)
  { md5: 'e99a18c428cb38d5f260853678922e03', type: 'Worm', name: 'Worm.Win32.AutoRun' },
  { md5: '098f6bcd4621d373cade4e832627b4f6', type: 'Worm', name: 'Worm.Win32.Conficker' },
  { md5: '5d41402abc4b2a76b9719d911017c592', type: 'Worm', name: 'Worm.Win32.Stuxnet' },
  { md5: 'c81e728d9d4c2f636f067f89cc14862c', type: 'Worm', name: 'Worm.Win32.WannaCry' },
  { md5: 'eccbc87e4b5ce2fe28308fd9f2a7baf3', type: 'Worm', name: 'Worm.Win32.Blaster' },
  { md5: 'd41d8cd98f00b204e9800998ecf8427e', type: 'Worm', name: 'Worm.Win32.Sasser' },
  { md5: 'c4ca4238a0b923820dcc509a6f75849b', type: 'Worm', name: 'Worm.Win32.Mydoom' },
  { md5: 'a87ff679a2f3e71d9181a67b7542122c', type: 'Worm', name: 'Worm.Win32.Nimda' },
  
  // 木马病毒 (Trojan)
  { md5: '7d793037a0760186574b0282f2f435e7', type: 'Trojan', name: 'Trojan.Win32.Agent' },
  { md5: '16d7a4fca7442dda3ad93c9a726597e4', type: 'Trojan', name: 'Trojan.Win32.Banker' },
  { md5: 'c9f0f895fb98ab9159f51fd0297e236d', type: 'Trojan', name: 'Trojan.Win32.Injector' },
  { md5: '45c48cce2e2d7fbdea1afc51c7c6ad26', type: 'Trojan', name: 'Trojan.Win32.Powedit' },
  { md5: 'd3d9446802a44259755d38e6d163e820', type: 'Trojan', name: 'Trojan.Win32.Zbot' },
  { md5: '6512bd43d9caa6e02c990b0a82652dca', type: 'Trojan', name: 'Trojan.Win32.Vidar' },
  { md5: 'c20ad4d76fe97759aa27a0c99bff6710', type: 'Trojan', name: 'Trojan.Win32.RedLineStealer' },
  { md5: 'c51ce410c124a10e0db5e4b97fc2af39', type: 'Trojan', name: 'Trojan.Win32.AgentTesla' },
  { md5: 'aab3238922bcc25a6f606eb525ffdc56', type: 'Trojan', name: 'Trojan.Win32.Formbook' },
  { md5: '9bf31c7ff062936a96d3c8bd1f8f2ff3', type: 'Trojan', name: 'Trojan.Win32.QuasarRAT' },
  
  // 勒索软件 (Ransomware)
  { md5: 'e4da3b7fbbce2345d7772b0674a318d5', type: 'Ransomware', name: 'Ransomware.Win32.Locky' },
  { md5: '1679091c5a880faf6fb5e6087eb1b2dc', type: 'Ransomware', name: 'Ransomware.Win32.Cerber' },
  { md5: '8f14e45fceea167a5a36dedd4bea2543', type: 'Ransomware', name: 'Ransomware.Win32.WannaCry' },
  { md5: 'c74d97b01eae257e44aa9d5bade97baf', type: 'Ransomware', name: 'Ransomware.Win32.Petya' },
  { md5: '70efdf2ec9b086079795c442636b55fb', type: 'Ransomware', name: 'Ransomware.Win32.GandCrab' },
  { md5: '6f4922f45568161a8cdf4ad2299f6d23', type: 'Ransomware', name: 'Ransomware.Win32.Ryuk' },
  { md5: '14c4b06b824ec593239362517f538b29', type: 'Ransomware', name: 'Ransomware.Win32.Sodinokibi' },
  { md5: '6364d3f0f495b6ab9dcf8d3b5c6e0b01', type: 'Ransomware', name: 'Ransomware.Win32.Conti' },
  
  // 病毒 (Virus)
  { md5: '3ef815416f775098fe977004015c6193', type: 'Virus', name: 'Virus.Win32.Sality' },
  { md5: '887309d048beef83ad3eabf2a79a6483', type: 'Virus', name: 'Virus.Win32.Nimda' },
  { md5: '67c6a1e7ce56d3d6fa748ab6d9af3fd7', type: 'Virus', name: 'Virus.Win32.Mydoom' },
  { md5: 'd2d5c076b2435565f66649edd604dd57', type: 'Virus', name: 'Virus.Win32.Klez' },
  { md5: '43ec517d68b6edd3015b3edc9a11367b', type: 'Virus', name: 'Virus.Win32.SoBig' },
  { md5: '542168cb3826c7db923428881214d1d1', type: 'Virus', name: 'Virus.Win32.Sircam' },
  { md5: '918b831328c30b8b593044bcd3db85b7', type: 'Virus', name: 'Virus.Win32.Melissa' },
  { md5: '9dc8d012241da2c1a6283100f4e78b7d', type: 'Virus', name: 'Virus.Win32.ILOVEYOU' },
  
  // 广告软件 (Adware)
  { md5: '7f39f8317fbdb1988ef4c628eba02591', type: 'Adware', name: 'Adware.Win32.BrowseFox' },
  { md5: '5ef059938ba799aaa845e1c2e8a762bd', type: 'Adware', name: 'Adware.Win32.Fireball' },
  { md5: '390582f74211864760ca62706314d951', type: 'Adware', name: 'Adware.Win32.SupTab' },
  { md5: '18993e695223e682e084047a5e9792d5', type: 'Adware', name: 'Adware.Win32.Bandoo' },
  { md5: '2839f241ae5293ef0005542d45cf9655', type: 'Adware', name: 'Adware.Win32.BestSaveForYou' },
  { md5: '979a0c0470cd132de1d5024107a071c6', type: 'Adware', name: 'Adware.Win32.OneStep' },
  
  // 间谍软件 (Spyware)
  { md5: '02e74f10e0327ad868d138f2b4fdd6f0', type: 'Spyware', name: 'Spyware.Win32.Zbot' },
  { md5: '33e75ff09dd601bbe69f351039152189', type: 'Spyware', name: 'Spyware.Win32.Keylogger' },
  { md5: '6ea9ab1baa0efb9e19094440c317e21b', type: 'Spyware', name: 'Spyware.Win32.DarkComet' },
  { md5: '34173cb38f07f89ddbebc2ac9128303f', type: 'Spyware', name: 'Spyware.Win32.NjRAT' },
  { md5: '735b90b4568125ed6c3f6786ae6b7704', type: 'Spyware', name: 'Spyware.Win32.XtremeRAT' },
  { md5: '5058f1af8388633f609cadb75a75dc9d', type: 'Spyware', name: 'Spyware.Win32.BlackShades' },
  
  // 下载器 (Downloader)
  { md5: '66f041e16a60928b05a7e228a89c3799', type: 'Downloader', name: 'Downloader.Win32.Agent' },
  { md5: '093937746d8d719282664c559750c195', type: 'Downloader', name: 'Downloader.Win32.Necurs' },
  { md5: '56938c345f85ed027c5148390bace622', type: 'Downloader', name: 'Downloader.Win32.Emotet' },
  { md5: '9c3b1f8a7c9275f34b78a01799c8bd94', type: 'Downloader', name: 'Downloader.Win32.Dridex' },
  { md5: '15de21c670ae7c3f6f3f1f37029303c9', type: 'Downloader', name: 'Downloader.Win32.Quasar' },
  { md5: '72b32a1f7776624421412c455cc2b645', type: 'Downloader', name: 'Downloader.Win32.Azorult' },
  
  // 银行木马 (Banker)
  { md5: '42a0e188f5033bc65bf8d78622277c4e', type: 'Banker', name: 'Banker.Win32.Zeus' },
  { md5: 'e369853df766fa44e1ed0ff613f563bd', type: 'Banker', name: 'Banker.Win32.Gozi' },
  { md5: '14bfa6bb14875e45bba028a21ed39f89', type: 'Banker', name: 'Banker.Win32.Dridex' },
  { md5: '7cbbc40985ebc78639f266444d2b1f4e', type: 'Banker', name: 'Banker.Win32.Tinba' },
  { md5: '98f13708210194c475687be6106a3b82', type: 'Banker', name: 'Banker.Win32.Shylock' },
  { md5: 'b6d767d2f8ed5d21a44b0e5886680cb9', type: 'Banker', name: 'Banker.Win32.Cridex' },
  
  // Rootkit
  { md5: '3c59dc048e8850243be8079a5c74d079', type: 'Rootkit', name: 'Rootkit.Win32.Picot' },
  { md5: 'b1b3773a05c0ed0176787a4f1574ff00', type: 'Rootkit', name: 'Rootkit.Win32.TDL4' },
  { md5: '2db95e8e1a9267b7a1188556b2013b33', type: 'Rootkit', name: 'Rootkit.Win32.Alureon' },
  { md5: 'f033ab37c30201f73f142449d037028d', type: 'Rootkit', name: 'Rootkit.Win32.ZeroAccess' },
  
  // 恶意软件 (Malware)
  { md5: '7f1de29e6da19d2259514e48282007d1', type: 'Malware', name: 'Malware.Win32.Generic' },
  { md5: '6b51d431df5d7f141cbececcf79edf3d', type: 'Malware', name: 'Malware.Win32.Multiplug' },
  { md5: '812b4ba287f5ee0bc9d43bbf5bbe87fb', type: 'Malware', name: 'Malware.Win32.Andromeda' },
  { md5: '9778d5d219c5080b9a6a17bef029331c', type: 'Malware', name: 'Malware.Win32.Smokeloader' },
  { md5: 'f45de51cde158421ec8a2202e0f8e07e', type: 'Malware', name: 'Malware.Win32.TrickBot' },
  { md5: '7d05e43620dc5594d600d495f87c14cc', type: 'Malware', name: 'Malware.Win32.Emotet' },
  
  // 加密货币挖矿软件 (Cryptominer)
  { md5: 'd67d8ab4f4c10bf285fe5f775f174b7e', type: 'Cryptominer', name: 'Cryptominer.Win32.CoinMiner' },
  { md5: 'a3f390d88e4c41f2747bfa2f1b5f87db', type: 'Cryptominer', name: 'Cryptominer.Win32.XMRig' },
  { md5: '559aead08264d5795d3909718cdd05abd49572e8', type: 'Cryptominer', name: 'Cryptominer.Win32.JsMiner' },
  { md5: 'c16a5320fa475530d9583c34fd356ef5', type: 'Cryptominer', name: 'Cryptominer.Win32.LemonMiner' },
  
  // 僵尸网络 (Botnet)
  { md5: '072c8174440ede90e8dd075c40aab2d7', type: 'Botnet', name: 'Botnet.Win32.Mirai' },
  { md5: '99914b932bd37a50b983c5e7c90ae93b', type: 'Botnet', name: 'Botnet.Win32.Gafgyt' },
  { md5: '069059b7ef840f0c74a814ec9237b6ec', type: 'Botnet', name: 'Botnet.Win32.Asprox' },
  { md5: '4a0a19218e082a343a1b17e5333409af', type: 'Botnet', name: 'Botnet.Win32.Kraken' }
];

// 初始化数据文件 - 仅在文件不存在时创建空文件
async function initializeData() {
  try {
    // 检查病毒库文件是否存在，不存在则创建空文件
    try {
      await fs.access(DATABASE_FILE);
    } catch (error) {
      // 文件不存在，创建空文件
      await fs.writeFile(DATABASE_FILE, '');
      console.log('创建空病毒库文件');
    }
    
    // 检查版本信息文件是否存在，不存在则创建默认版本信息
    try {
      await fs.access(VERSION_FILE);
    } catch (error) {
      // 文件不存在，创建默认版本信息
      const versionInfo = {
        version: 0,
        lastUpdate: new Date().toISOString(),
        signatureCount: 0
      };
      await fs.writeFile(VERSION_FILE, JSON.stringify(versionInfo, null, 2));
      console.log('创建默认版本信息文件');
    }
    
    // 检查扫描日志文件是否存在，不存在则创建空日志文件
    try {
      await fs.access(SCAN_LOG_FILE);
    } catch (error) {
      // 文件不存在，创建空日志文件
      await fs.writeFile(SCAN_LOG_FILE, JSON.stringify([]));
      console.log('创建空扫描日志文件');
    }
    
    console.log('数据文件检查完成');
  } catch (error) {
    console.error('初始化数据文件时出错:', error);
  }
}

// 获取病毒库版本信息
app.get('/api/version', async (req, res) => {
  try {
    const versionData = await fs.readFile(VERSION_FILE, 'utf8');
    res.json(JSON.parse(versionData));
  } catch (error) {
    console.error('获取版本信息时出错:', error);
    res.status(500).json({ error: '无法获取版本信息' });
  }
});

// 获取病毒库文件
app.get('/api/database', async (req, res) => {
  try {
    const databaseContent = await fs.readFile(DATABASE_FILE, 'utf8');
    res.send(databaseContent);
  } catch (error) {
    console.error('获取病毒库文件时出错:', error);
    res.status(500).json({ error: '无法获取病毒库文件' });
  }
});

// 云查杀API
app.post('/api/scan', async (req, res) => {
  try {
    const { md5, fileName, fileSize } = req.body;
    // 获取客户端IP地址
    const clientIP = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
    
    // 读取病毒库文件
    const databaseContent = await fs.readFile(DATABASE_FILE, 'utf8');
    const signatures = databaseContent.split('\n').filter(line => line.trim() !== '');
    
    // 检查MD5是否在病毒库中
    const isThreat = signatures.includes(md5);
    
    // 创建扫描结果
    let scanResult;
    if (isThreat) {
      // 查找病毒详细信息
      const virusInfo = sampleSignatures.find(sig => sig.md5 === md5);
      scanResult = {
        isThreat: true,
        threatType: virusInfo ? virusInfo.type : 'Unknown',
        description: virusInfo ? virusInfo.name : '未知威胁',
        md5: md5,
        fileName: fileName
      };
    } else {
      scanResult = {
        isThreat: false,
        threatType: '',
        description: '文件安全',
        md5: md5,
        fileName: fileName
      };
    }
    
    // 记录扫描日志
    const logEntry = {
      ...scanResult,
      fileSize: fileSize,
      scanTime: new Date().toISOString(),
      clientIP: clientIP,  // 记录客户端IP
      user: 'anonymous'    // 记录用户信息
    };
    
    // 读取现有日志
    try {
      const logsData = await fs.readFile(SCAN_LOG_FILE, 'utf8');
      scanLogs = JSON.parse(logsData);
    } catch (error) {
      scanLogs = [];
    }
    
    // 添加新日志
    scanLogs.push(logEntry);
    
    // 限制日志数量为最新的1000条
    if (scanLogs.length > 1000) {
      scanLogs = scanLogs.slice(-1000);
    }
    
    // 保存日志
    await fs.writeFile(SCAN_LOG_FILE, JSON.stringify(scanLogs, null, 2));
    
    // 返回结果
    res.json(scanResult);
  } catch (error) {
    console.error('云查杀时出错:', error);
    res.status(500).json({ 
      isThreat: false, 
      error: '云查杀服务异常' 
    });
  }
});

// 批量云查杀API
app.post('/api/scan/batch', async (req, res) => {
  try {
    const { files } = req.body; // 期望一个包含文件信息的数组
    // 获取客户端IP地址
    const clientIP = req.headers['x-forwarded-for'] || req.connection.remoteAddress;
    
    // 验证输入
    if (!Array.isArray(files) || files.length === 0) {
      return res.status(400).json({ error: '无效的文件列表' });
    }
    
    // 读取病毒库文件
    const databaseContent = await fs.readFile(DATABASE_FILE, 'utf8');
    const signatures = databaseContent.split('\n').filter(line => line.trim() !== '');
    
    // 存储扫描结果
    const scanResults = [];
    
    // 处理每个文件
    for (const file of files) {
      const { md5, fileName, fileSize } = file;
      
      // 检查MD5是否在病毒库中
      const isThreat = signatures.includes(md5);
      
      // 创建扫描结果
      let scanResult;
      if (isThreat) {
        // 查找病毒详细信息
        const virusInfo = sampleSignatures.find(sig => sig.md5 === md5);
        scanResult = {
          isThreat: true,
          threatType: virusInfo ? virusInfo.type : 'Unknown',
          description: virusInfo ? virusInfo.name : '未知威胁',
          md5: md5,
          fileName: fileName
        };
      } else {
        scanResult = {
          isThreat: false,
          threatType: '',
          description: '文件安全',
          md5: md5,
          fileName: fileName
        };
      }
      
      // 记录扫描日志
      const logEntry = {
        ...scanResult,
        fileSize: fileSize,
        scanTime: new Date().toISOString(),
        clientIP: clientIP,  // 记录客户端IP
        user: 'anonymous'    // 记录用户信息
      };
      
      // 添加到结果列表
      scanResults.push(scanResult);
      
      // 读取现有日志
      try {
        const logsData = await fs.readFile(SCAN_LOG_FILE, 'utf8');
        scanLogs = JSON.parse(logsData);
      } catch (error) {
        scanLogs = [];
      }
      
      // 添加新日志
      scanLogs.push(logEntry);
      
      // 限制日志数量为最新的1000条
      if (scanLogs.length > 1000) {
        scanLogs = scanLogs.slice(-1000);
      }
      
      // 保存日志
      await fs.writeFile(SCAN_LOG_FILE, JSON.stringify(scanLogs, null, 2));
    }
    
    // 返回结果
    res.json({ results: scanResults });
  } catch (error) {
    console.error('批量云查杀时出错:', error);
    res.status(500).json({ 
      error: '批量云查杀服务异常' 
    });
  }
});

// 添加病毒签名
app.post('/api/signatures', async (req, res) => {
  try {
    const { md5, threatType, description } = req.body;
    
    // 验证输入
    if (!md5 || md5.length !== 32) {
      return res.status(400).json({ error: '无效的MD5值' });
    }
    
    // 检查是否已存在
    if (sampleSignatures.some(sig => sig.md5 === md5)) {
      return res.status(400).json({ error: '该MD5已存在于病毒库中' });
    }
    
    // 添加新签名到内存中的示例数据
    const newSignature = { md5, type: threatType || 'Unknown', name: description || '未知威胁' };
    sampleSignatures.push(newSignature);
    
    // 更新病毒库文件 - 将新特征码追加到文件末尾
    await fs.appendFile(DATABASE_FILE, md5 + '\n');
    
    // 更新版本信息
    try {
      let versionData;
      try {
        versionData = await fs.readFile(VERSION_FILE, 'utf8');
      } catch (readError) {
        // 如果文件不存在，创建默认版本信息
        const defaultVersionInfo = {
          version: sampleSignatures.length,
          lastUpdate: new Date().toISOString(),
          signatureCount: sampleSignatures.length
        };
        await fs.writeFile(VERSION_FILE, JSON.stringify(defaultVersionInfo, null, 2));
        versionData = JSON.stringify(defaultVersionInfo);
      }
      
      const versionInfo = JSON.parse(versionData);
      versionInfo.version += 1;
      versionInfo.lastUpdate = new Date().toISOString();
      versionInfo.signatureCount = sampleSignatures.length;
      await fs.writeFile(VERSION_FILE, JSON.stringify(versionInfo, null, 2));
    } catch (error) {
      console.error('更新版本信息时出错:', error);
    }
    
    res.json({ success: true, message: '病毒签名添加成功', signature: newSignature });
  } catch (error) {
    console.error('添加病毒签名时出错:', error);
    res.status(500).json({ error: '添加病毒签名失败' });
  }
});

// 获取病毒签名列表
app.get('/api/signatures', async (req, res) => {
  try {
    // 返回详细的病毒签名信息
    res.json({ signatures: sampleSignatures });
  } catch (error) {
    console.error('获取病毒签名列表时出错:', error);
    res.status(500).json({ error: '无法获取病毒签名列表' });
  }
});

// 删除病毒签名
app.delete('/api/signatures/:md5', async (req, res) => {
  try {
    const { md5 } = req.params;
    
    // 验证MD5格式
    if (!md5 || md5.length !== 32) {
      return res.status(400).json({ error: '无效的MD5值' });
    }
    
    // 从示例数据中查找并删除签名
    const index = sampleSignatures.findIndex(sig => sig.md5 === md5);
    if (index === -1) {
      return res.status(404).json({ error: '未找到指定的MD5' });
    }
    
    // 删除签名
    const deletedSignature = sampleSignatures.splice(index, 1)[0];
    
    // 更新病毒库文件 - 重新写入所有特征码（除了被删除的）
    const signaturesText = sampleSignatures.map(sig => sig.md5).join('\n') + (sampleSignatures.length > 0 ? '\n' : '');
    await fs.writeFile(DATABASE_FILE, signaturesText);
    
    // 更新版本信息
    try {
      let versionData;
      try {
        versionData = await fs.readFile(VERSION_FILE, 'utf8');
      } catch (readError) {
        // 如果文件不存在，创建默认版本信息
        const defaultVersionInfo = {
          version: sampleSignatures.length,
          lastUpdate: new Date().toISOString(),
          signatureCount: sampleSignatures.length
        };
        await fs.writeFile(VERSION_FILE, JSON.stringify(defaultVersionInfo, null, 2));
        versionData = JSON.stringify(defaultVersionInfo);
      }
      
      const versionInfo = JSON.parse(versionData);
      versionInfo.version += 1;
      versionInfo.lastUpdate = new Date().toISOString();
      versionInfo.signatureCount = sampleSignatures.length;
      await fs.writeFile(VERSION_FILE, JSON.stringify(versionInfo, null, 2));
    } catch (error) {
      console.error('更新版本信息时出错:', error);
    }
    
    res.json({ success: true, message: '病毒签名删除成功', deletedSignature });
  } catch (error) {
    console.error('删除病毒签名时出错:', error);
    res.status(500).json({ error: '删除病毒签名失败' });
  }
});

// 获取扫描日志
app.get('/api/logs', async (req, res) => {
  try {
    const logsData = await fs.readFile(SCAN_LOG_FILE, 'utf8');
    const logs = JSON.parse(logsData);
    
    // 支持分页
    const page = parseInt(req.query.page) || 1;
    const limit = parseInt(req.query.limit) || 50;
    const startIndex = (page - 1) * limit;
    const endIndex = startIndex + limit;
    
    const paginatedLogs = logs.slice(startIndex, endIndex);
    
    res.json({
      logs: paginatedLogs,
      total: logs.length,
      page: page,
      limit: limit
    });
  } catch (error) {
    console.error('获取扫描日志时出错:', error);
    res.status(500).json({ error: '无法获取扫描日志' });
  }
});

// 获取统计信息
app.get('/api/stats', async (req, res) => {
  try {
    // 读取现有日志
    try {
      const logsData = await fs.readFile(SCAN_LOG_FILE, 'utf8');
      scanLogs = JSON.parse(logsData);
    } catch (error) {
      scanLogs = [];
    }
    
    // 计算统计数据
    const today = new Date().toISOString().split('T')[0];
    const todayLogs = scanLogs.filter(log => log.scanTime.startsWith(today));
    
    const stats = {
      totalScans: scanLogs.length,
      todayScans: todayLogs.length,
      threatsDetected: scanLogs.filter(log => log.isThreat).length,
      todayThreats: todayLogs.filter(log => log.isThreat).length,
      signatureCount: sampleSignatures.length,
      lastUpdate: new Date().toISOString()
    };
    
    res.json(stats);
  } catch (error) {
    console.error('获取统计信息时出错:', error);
    res.status(500).json({ error: '无法获取统计信息' });
  }
});

// 清空扫描日志
app.delete('/api/logs', async (req, res) => {
  try {
    // 清空日志数组
    scanLogs = [];
    
    // 保存空日志到文件
    await fs.writeFile(SCAN_LOG_FILE, JSON.stringify([]));
    
    res.json({ success: true, message: '扫描日志已清空' });
  } catch (error) {
    console.error('清空扫描日志时出错:', error);
    res.status(500).json({ error: '清空扫描日志失败' });
  }
});

// 批量添加病毒签名
app.post('/api/signatures/batch', async (req, res) => {
  try {
    const { signatures } = req.body;
    
    // 验证输入
    if (!Array.isArray(signatures)) {
      return res.status(400).json({ error: '签名数据必须是数组格式', success: false });
    }
    
    if (signatures.length === 0) {
      return res.status(400).json({ error: '签名数据不能为空', success: false });
    }
    
    // 限制一次上传的特征码数量（最多10000个）
    if (signatures.length > 10000) {
      return res.status(400).json({ error: '一次最多只能上传10000个特征码', success: false });
    }
    
    let addedCount = 0;
    let skippedCount = 0;
    let newSignaturesText = '';
    const invalidSignatures = [];
    
    // 处理每个签名
    for (let i = 0; i < signatures.length; i++) {
      const signature = signatures[i];
      const { md5, type, name } = signature;
      
      // 验证MD5格式
      if (!md5 || typeof md5 !== 'string' || md5.length !== 32) {
        invalidSignatures.push({ index: i, reason: 'MD5值无效' });
        continue; // 跳过无效的MD5
      }
      
      // 检查是否已存在
      if (sampleSignatures.some(sig => sig.md5 === md5)) {
        skippedCount++;
        continue;
      }
      
      // 添加新签名到内存中的示例数据
      const newSignature = { 
        md5, 
        type: type && typeof type === 'string' ? type : 'Unknown', 
        name: name && typeof name === 'string' ? name : '未知威胁' 
      };
      sampleSignatures.push(newSignature);
      
      // 准备要追加到文件的文本
      newSignaturesText += md5 + '\n';
      addedCount++;
    }
    
    // 如果有无效的签名，记录日志
    if (invalidSignatures.length > 0) {
      console.warn(`批量上传中发现 ${invalidSignatures.length} 个无效签名:`, invalidSignatures);
    }
    
    // 如果有新增签名，更新文件
    if (addedCount > 0) {
      // 更新病毒库文件 - 将新特征码追加到文件末尾
      await fs.appendFile(DATABASE_FILE, newSignaturesText);
      
      // 更新版本信息
      try {
        let versionData;
        try {
          versionData = await fs.readFile(VERSION_FILE, 'utf8');
        } catch (readError) {
          // 如果文件不存在，创建默认版本信息
          const defaultVersionInfo = {
            version: sampleSignatures.length,
            lastUpdate: new Date().toISOString(),
            signatureCount: sampleSignatures.length
          };
          await fs.writeFile(VERSION_FILE, JSON.stringify(defaultVersionInfo, null, 2));
          versionData = JSON.stringify(defaultVersionInfo);
        }
        
        const versionInfo = JSON.parse(versionData);
        versionInfo.version += addedCount;
        versionInfo.lastUpdate = new Date().toISOString();
        versionInfo.signatureCount = sampleSignatures.length;
        await fs.writeFile(VERSION_FILE, JSON.stringify(versionInfo, null, 2));
      } catch (error) {
        console.error('更新版本信息时出错:', error);
        // 即使版本信息更新失败，也不影响主要功能
      }
    }
    
    res.json({ 
      success: true, 
      message: '批量添加完成', 
      addedCount, 
      skippedCount,
      invalidCount: invalidSignatures.length
    });
  } catch (error) {
    console.error('批量添加病毒签名时出错:', error);
    res.status(500).json({ success: false, error: '批量添加病毒签名失败: ' + error.message });
  }
});

// 启动服务器
async function startServer() {
  // 检查数据文件是否存在，如果不存在则初始化
  try {
    await fs.access(DATABASE_FILE);
    await fs.access(VERSION_FILE);
    await fs.access(SCAN_LOG_FILE);
    console.log('数据文件已存在');
  } catch (error) {
    console.log('数据文件不存在，正在初始化...');
    await initializeData();
  }
  
  // 从文件中读取现有的病毒特征码来初始化sampleSignatures数组
  try {
    const databaseContent = await fs.readFile(DATABASE_FILE, 'utf8');
    const signatures = databaseContent.split('\n').filter(line => line.trim() !== '');
    
    // 清空现有的sampleSignatures数组
    sampleSignatures = [];
    
    // 为每个特征码创建一个简单的对象（因为我们不知道它们的详细信息）
    for (const md5 of signatures) {
      // 确保MD5值有效才添加
      if (md5 && md5.length === 32) {
        sampleSignatures.push({
          md5: md5,
          type: 'Unknown',
          name: '未知威胁'
        });
      }
    }
    
    console.log(`从文件加载了 ${sampleSignatures.length} 个病毒特征码`);
  } catch (error) {
    console.error('从文件加载病毒特征码时出错:', error);
  }
  
  // 启动服务器
  app.listen(port, () => {
    console.log(`云查杀服务器运行在 http://localhost:${port}`);
  });
}

startServer();