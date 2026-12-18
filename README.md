# ChatAtlas（聊天图谱）

微信 4.x 最小只读工具：一次性获取数据库密钥（Windows / macOS / Linux），之后只读本地文件，查询联系人和某个联系人/群的聊天记录。内部模块名仍为 `wkr`。

只做三件事：
1. `setup`：获取并缓存数据库密钥（SQLCipher 4）。
2. `contacts`：读取 `contact/contact.db`，列出/搜索联系人、群聊。
3. `messages`：读取 `message/message_*.db`，按联系人/群查消息，显示时间、发送者和内容/类型（文本、图片、视频、语音、文件等）。

不解密图片/视频内容，不做语音转文字，不联网，不发消息，不写微信目录。

## 安装

需要 Python 3.10+。

```bash
pip install -r requirements.txt
```

## 用法

```bash
# 1. 环境自检（不会修改任何东西）
python3 main.py check

# 2. 一次性获取/刷新密钥（首次运行一次；微信重登后密钥失效时再跑）
#    Windows: 保持微信登录运行，普通权限运行即可
python main.py setup
#    Linux / macOS: 需要临时提权读取微信进程或附加调试器（仅此一次）
sudo python3 main.py setup

# 3. 查联系人
python3 main.py contacts
python3 main.py contacts 张

# 4. 查某个联系人的聊天记录
python3 main.py messages 张三
python3 main.py messages wxid_xxx --limit 100
python3 main.py messages 测试群 --start 2026-12-01 --end 2026-12-31
python3 main.py messages 张三 --type image      # text/image/video/voice/file/link/emoji/location...
python3 main.py messages 张三 --type video
python3 main.py contacts --json                  # JSON 输出
```

多账号时加 `--account <账号目录名或wxid片段>`，或直接 `--account-dir /path/to/xwechat_files/<wxid>`。
密钥和缓存默认在 `~/.chatatlas/accounts/<账号>/`（可用 `--state-dir` 改位置，旧环境变量 `WECHAT_READER_HOME` 仍兼容），权限 `0600`。

## 三平台取密钥方式

| 平台 | 流程 | 日常查询 |
| :--- | :--- | :--- |
| Windows 4.1+/4.2+ | 只读打开 `Weixin.exe` 进程内存，扫 `com.Tencent.WCDB.Config.Cipher` 取数据库密钥 | 免微信运行、免权限，只读本地缓存 |
| Linux 4.x | 缓存密钥 → 缓存 passphrase 离线 PBKDF2 → 只读 `/proc` + `process_vm_readv` 扫内存 → WeChat 4.1.x 的 SQLCipher 上下文密钥被 shield 掩码异或存储：定位 codec 上下文后，用 GDB 硬件 watchpoint 在密钥缓冲最后一字节捕获一次未加掩码的密钥，反推出进程级 shield 掩码，再离线解出所有已打开数据库的密钥 → 旧版回退 GDB/LLDB `PKCS5_PBKDF2_HMAC` 抓 passphrase | 解出的各库密钥存 `keys.json`；未打开的辅助库会跳过并在 setup 中警告，不影响联系人/聊天记录查询 |
| macOS 4.x | 缓存密钥 → 缓存 passphrase 离线 PBKDF2 → root Mach VM 扫内存（4.0.x）→ sudo LLDB 断在 `CCKeyDerivationPBKDF` 抓 passphrase（4.1.10+） | 缓存 passphrase 后新增分片可离线解锁，免 sudo |

说明：
- Linux/macOS 抓到 passphrase 后会缓存（`passphrase.json`，权限 0600），后续新增 `message_*.db` 分片由 `PBKDF2-HMAC-SHA512(passphrase, salt, 256000)` 离线派生密钥，不再扫内存或附加调试器。
- Windows 没有 passphrase 缓存，只缓存各数据库密钥；新增 `message_*.db` 分片或微信重登后重跑 `setup` 即可。
- macOS 4.1.10+ 若提示无法附加，需先重签名微信（会改应用签名，慎重）：`sudo codesign --force --deep --sign - /Applications/WeChat.app`，重启微信后再 `sudo python3 main.py setup`。
- Linux 若 `kernel.yama.ptrace_scope != 0`，需要 sudo 或放宽 ptrace 权限；抓 passphrase 时按提示在微信里退出账号再重新扫码登录一次。

## 消息类型说明

`messages` 输出的 `sender` 均来自消息行的 `real_sender_id`（经 `Name2Id` 和 `contact.db` 映射）；群聊取不到时退回解析正文开头的 `wxid:\n` 前缀。图片/视频/语音/文件只是消息类型不同，发送者判定相同，不需要解密媒体文件。

- `text`：正文；
- `image` / `video` / `voice`：分别显示 `[图片]` / `[视频消息]` / `[语音消息]`；
- `file`：显示 `[文件] 文件名` 并带 `file_name` 字段（未定位 `msg/file` 实体路径）；
- `appmsg_*` / `link` / `quote` / `merged_forward` / `miniprogram` 等为公众号/链接/引用等应用消息。

## 测试

```bash
python3 tests/smoke_test.py
```

测试会用合成加密数据库走一遍离线派生密钥、联系人查询和各类型消息查询（不依赖真实微信数据）。

## 注意

- 本工具严格只读，不修改微信目录、不发送消息、不联网。
- 密钥/passphrase 以明文十六进制存放在状态目录（`0600`），请勿分享该目录。
- 本项目部分实现参考自 MIT 许可的 `wechat-readonly-mcp`，见 `THIRD_PARTY_NOTICES.md`。
