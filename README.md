# HFUT WebVPN Assistant

一键连接合肥工业大学校园网 WebVPN 的 Chrome 扩展(Manifest V3,v1.0.0)。

保存一次账号凭据后,点击插件弹窗里的 **一键连接**,扩展会自动:

1. 检测当前 WebVPN 登录状态;
2. 若会话过期,先尝试恢复上次保存的会话 Cookie(免重新登录);
3. Cookie 也失效时,自动打开登录页并填写账号密码提交;
4. 登录成功后加密快照会话 Cookie,供下次恢复。

## 一键直达内网站点

弹窗顶部输入内网地址(如 `222.195.7.248:8080` 或 `http://jwc.hfut.edu.cn`),
点击 **直达**:扩展会先确保 WebVPN 登录(自动恢复会话/自动填表登录),
然后按网瑞达 wengine 的代理规则把地址重写为
`https://webvpn.hfut.edu.cn/http-8080/<加密host>/<路径>` 并在新标签页打开。

常用站点可保存为列表,之后一键点击直达。

URL 编码算法(经 webvpn.hfut.edu.cn 实测向量验证):
- host 段 = AES-128-CFB(Key=IV=`wrdvpnisthebest!`)加密 host 的 hex,
  前缀固定为 `77726476706e69737468656265737421`;
- 非默认端口并入协议段(`http-8080`);路径与查询原样拼接。
## 安装(开发者模式加载)

1. 打开 Chrome,访问 `chrome://extensions`;
2. 右上角打开 **开发者模式**;
3. 点击 **加载已解压的扩展程序**,选择本项目文件夹
   (含 `manifest.json` 的目录);
4. 工具栏出现 HFUT WebVPN 图标即安装成功。

## 使用

1. 点击扩展图标打开弹窗;
2. 首次使用:输入学号/工号与信息门户密码,点击 **保存**
   (密码使用 AES-256-GCM 加密后存储在本机浏览器,永不上传);
3. 以后每次想访问校内网站时,点击 **一键连接** 即可;
4. 想退出登录时点击 **断开连接**(会清除 WebVPN 会话 Cookie);
5. 点击 **清除全部本地数据** 可随时删除凭据、密钥与快照。

## 安全设计

- **凭证加密**:密码通过 Web Crypto API(AES-256-GCM)加密后才写入
  `chrome.storage.local`,密钥为设备随机生成,与密文分开保存;
- **凭证只在内存中解密**:自动登录时由 content script 向后台服务
  worker 请求,解密后的密码不落盘;且仅当请求来自"连接"动作打开的
  登录标签页、且页面位于 HFUT 白名单域(HTTPS)时才会下发;
- **Cookie 防污染**:
  - 只读写 `webvpn.hfut.edu.cn`、`ids.hfut.edu.cn`、
    `authserver.hfut.edu.cn` 三个域的 Cookie;
  - 恢复快照前逐条校验 Cookie 的域必须属于 `*.hfut.edu.cn`,
    不合规则直接丢弃,防止被篡改的快照写入任意域;
  - 恢复前先移除同名旧 Cookie,避免残留值冲突或重复;
  - 快照失效(恢复后仍未登录)时整体丢弃,不保留可疑数据;
- **最小权限**:不申请 `<all_urls>`,content script 只注入上述
  HFUT 域;无任何外部网络上报,数据不出本机。

## 隐私

详见 [PRIVACY.md](PRIVACY.md)。扩展不收集、不上传任何数据;所有凭据、
密钥、会话快照均保存在本机 `chrome.storage.local`,可通过弹窗一键清除。

## 免责声明

本扩展仅用于**自动化登录你本人**的校园网账号,请遵守学校相关网络使用
规定。因学校侧改版导致的登录失败,可在 GitHub 提 issue 反馈。

## 开发

```
HFUT-webvpn-plugin-extension/
├── manifest.json          # Manifest V3 配置(最小权限)
├── background.js          # 后台 service worker:连接状态机 + Cookie 管理
├── lib/crypto.js          # AES-256-GCM 加密封装
├── content/auto-login.js  # 登录页自动填写与提交
├── popup/                 # 弹窗 UI(状态/开关/凭据管理)
├── icons/                 # 图标
└── PRIVACY.md             # 隐私说明
```

## Roadmap

- [ ] 可选主口令模式(用口令派生密钥,替代设备密钥)
- [ ] 适配更多校内站点直达入口

## 已确认的系统适配情报

- HFUT WebVPN 由 **北京网瑞达(wengine)** 提供;
- 会话 Cookie 名:`wengine_vpn_ticketwebvpn_hfut_edu_cn`(host-only,
  域 `webvpn.hfut.edu.cn`),扩展的会话快照会精确捕获并恢复它;
- 登录表单采用启发式自动识别(密码框 + 用户名框关键字匹配),
  兼容网瑞达静态与 SPA 动态渲染的登录页。
## 断开 vs 彻底登出

- **断开连接**:仅清除浏览器内 WebVPN Cookie,加密快照保留;
  之后再点"一键连接/直达"会先恢复快照,无需重新登录。
- **清除全部本地数据**:删除凭据、密钥、快照并清 Cookie,
  相当于彻底登出(公用电脑请用这个)。
## 多学校支持与过期倒计时

- 弹窗顶部可切换学校:内置合肥工业大学、东北大学、哈尔滨工业大学(威海),
  或选"自定义学校"输入任意 `webvpn.xxx.edu.cn` 域名(限 .edu.cn);
- 切换学校时扩展会请求对应域名的访问权限,并清除旧学校的会话数据;
  凭据保留,请自行确认是否需要更新;
- 登录成功后,弹窗状态区显示"预计会话剩余 X 小时 Y 分钟"倒计时
  (基于各校配置的会话时长估算,仅供参考);
- 所有网瑞达(wengine)系统共用同一 URL 加密算法,新增学校只需在
  `lib/schools.js` 里补一条配置。
## License

[MIT](LICENSE)
