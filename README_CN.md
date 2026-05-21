# Reqable Forwarder

Android 应用流量透明代理转发器，配合 Reqable 实现 HTTPS 抓包。**能够绕过大部分 App 的 VPN 检测和代理检测。**

通过 iptables DNAT 将 App 流量重定向到本地透明代理，提取 TLS SNI 后经 HTTP CONNECT 隧道转发至 Reqable。Reqable 使用其系统受信任的 CA 证书完成 TLS 解密。

与 VPN 代理方案不同，本工具在 **内核层 (iptables NAT)** 转发流量，App 完全无感知：无 VPN 虚拟网卡、无 HTTP 代理设置 (`http.proxyHost` 始终为 null)、无进程注入——因此绕过了常见的 VPN 检测、代理检测和反抓包机制。

## 架构

```
手机 App → iptables DNAT → Forwarder (:8088) → CONNECT 隧道 → Reqable (:9000) → 真实服务器
                                              ↑ SNI 提取               ↑ TLS 解密 (Reqable CA)
                                              ↑ Skip 列表直通           ↑ 明文展示
```

## 环境要求

- **PC**: Python 3.12+、Dear PyGui (`pip install dearpygui`)、Reqable 桌面版
- **手机**: Root + ADB 连接
- **证书**: Reqable CA 已安装为系统信任证书（通过 Magisk/KernelSU 或手动推送到 `/system/etc/security/cacerts/` 及 `/apex/com.android.conscrypt/cacerts/`）

## 快速开始

```bash
# 1. PC 打开 Reqable（代理模式，端口 9000）

# 2. 启动转发器
cd proxy
pip install dearpygui
python reqable_fwd.py

# 3. 选择 ADB 设备，点击 START

# 4. 手机上启动目标 App
```

## 配置文件

`fwd_config.json`（首次运行自动创建）：

| 字段 | 说明 | 默认值 |
|-------|-------------|---------|
| `listen.host` | 代理监听地址 | `10.225.250.24` |
| `listen.port` | 代理监听端口 | `8088` |
| `reqable.host` | Reqable 地址 | `10.225.250.24` |
| `reqable.port` | Reqable 代理端口 | `9000` |
| `adb` | ADB 可执行文件路径 | `adb` |
| `device` | ADB 设备序列号（自动检测） | `""` |
| `target_app` | 目标应用包名 | `com.moutai.mall` |
| `skip_snis` | 跳过的域名列表（不走 MITM） | `[]` |

## 界面说明

- **左面板**: ADB 设备选择、Reqable 地址、跳过域名管理
- **中面板**: iptables NAT 规则（实时刷新）
- **右面板**: START/STOP 按钮、连接状态
- **底部**: 流量日志（连接事件、ADB 操作记录）

Skip 列表中的域名将直接转发到真实服务器，不经过 MITM。适用于检测 TLS 拦截的安全 SDK 域名。

## 工作原理

1. **iptables DNAT**: 将目标 App UID 的所有 TCP/443 流量重定向到 `listen.host:listen.port`
2. **SNI 提取**: 读取 TLS ClientHello 获取目标主机名
3. **Skip 检查**: 跳过列表中的域名直接 TCP 透传，不做 MITM
4. **CONNECT 隧道**: 向 Reqable HTTP 代理发送 `CONNECT host:443`
5. **Reqable 解密**: Reqable 用自己的 CA 与真实服务器建立 TLS，解密流量
6. **流量展示**: 所有解密后的 HTTP 明文在 Reqable 界面中展示

## 常用操作

- 修改 Skip 列表：输入域名 → 点 `+` 添加 → 点 `X` 删除，自动保存
- 查看 iptables：中面板实时刷新，点 `R` 手动刷新
- 清除日志：底部 `CLEAR LOG` 按钮
- 退出：ESC 键，自动清理 iptables 规则
