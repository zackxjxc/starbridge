# 外部运行时目录

这里保存经过版本锁定和 SHA-256 哈希校验的客户端 Tailscale 运行时清单（`tailscaled` 与 `tailscale`）。

仓库不直接提交二进制可执行文件：
- Windows (`vendor/manifest.toml`)：锁定官方 MSI 安装包，静态解包提取原厂数字签名二进制并校验 `Tailscale Inc.` Authenticode 签名；
- macOS (`vendor/manifest.darwin-arm64.toml`)：锁定官方 GitHub Release 源码归档，在打包阶段使用 Go 编译并由 `codesign` 统一签名。
