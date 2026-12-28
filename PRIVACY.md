# Privacy Policy / 隐私说明

HFUT WebVPN Assistant 不收集、不存储、不上传任何个人信息到任何服务器。

本扩展保存在本机浏览器(`chrome.storage.local`)中的数据:

| 数据 | 内容 | 加密 |
| --- | --- | --- |
| `hfut.deviceKey` | 设备级随机 AES 密钥 | — |
| `hfut.username` | 学号/工号 | 否 |
| `hfut.passwordBlob` | 信息门户密码密文 | AES-256-GCM |
| `hfut.sessionSnapshot` | WebVPN 会话 Cookie 快照密文 | AES-256-GCM |
| `hfut.autoLogin` | 临时自动登录标记(5 分钟有效) | 否 |

清除方式:弹窗中点击"清除全部本地数据",将删除以上全部内容,并清除
HFUT 域下的相关 Cookie。

扩展的网络行为:

- 仅向 `https://webvpn.hfut.edu.cn/` 发起会话探测请求(用于判断登录态);
- 不内嵌统计、埋点、远程脚本或第三方资源。
