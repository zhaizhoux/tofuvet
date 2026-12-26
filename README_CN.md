# tofuvet

零外部依赖的 **OpenTofu / Terraform**（`.tf` / `.tofu` / `.tfvars`）安全、状态加密与供应链静态审计 CLI，纯 Go 1.22+ 标准库实现，支持 Table / JSON / SARIF 2.1.0 输出。

## 核心特性

- **纯标准库单二进制**：无需 `tofu init` / `terraform init` 或云凭据，毫秒级静态扫描。
- **14 条高信号规则（`TF001`–`TF014`）**：覆盖硬编码凭据、IAM 通配符权限、`0.0.0.0/0` 高危端口暴露、公开存储桶、未加密远程 State、未固定版本的 Module/Provider、IMDSv1 与未加密磁盘、缺失 `sensitive = true` 的敏感变量/输出、弱 TLS 策略、关闭删除保护/KMS 轮换、`local-exec`/`remote-exec` 等。
- **CI 原生门禁**：支持 `--format sarif` 对接 GitHub Code Scanning，`--fail-on` 控制退出码，支持 `-` 从标准输入读取。
- **精细化忽略机制**：支持文件级 `# tofuvet:ignore-file`、行级 `# tofuvet:ignore TF013` 及命令行 `--ignore`。
- **一行体验**：`tofuvet --demo` 无需任何外部文件即可查看完整告警与修复建议。

## 快速开始

```bash
go install github.com/zhaizhoux/tofuvet/cmd/tofuvet@latest

# 运行内置高危示例
tofuvet --demo

# 递归审计 IaC 目录
tofuvet ./infra

# 输出 SARIF 2.1.0 供 GitHub Code Scanning 上传
tofuvet --format sarif --fail-on high ./infra > tofuvet.sarif

# 管道读取 stdin
cat main.tofu | tofuvet -
```

## 开源协议

[MIT](LICENSE) — 完整规则表与示例见 [README.md](README.md)。
