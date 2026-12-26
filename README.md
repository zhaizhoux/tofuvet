# tofuvet

Fast, zero-dependency security, state-encryption, and supply-chain linter for **OpenTofu & Terraform** (`.tf`, `.tofu`, `.tfvars`) — built in pure Go 1.22+ with Table, JSON, and GitHub Code Scanning SARIF 2.1.0 output.

## Why tofuvet?

- **Zero dependencies, sub-5ms runs**: Single static Go binary using only the standard library — no Python, Node.js, Ruby, Docker, or provider init required.
- **14 high-signal IaC checks (`TF001`–`TF014`)**: Catches hardcoded credentials, wildcard IAM (`Action: "*"` / `Resource: "*"` / `roles/owner`), `0.0.0.0/0` sensitive ingress, public S3/GCS buckets, unencrypted remote state backends, unpinned Git/registry modules, unconstrained provider versions, IMDSv1 & unencrypted EBS volumes, non-sensitive secret variables/outputs, legacy TLS policies, disabled deletion protection/KMS rotation, and `local-exec`/`remote-exec` provisioners.
- **CI-native exit gates & SARIF 2.1.0**: Drop into GitHub Actions with `--format sarif` and `--fail-on high`, or pipe generated HCL directly via stdin (`-`).
- **Inline & CLI suppressions**: Suppress vetted exceptions with `# tofuvet:ignore TF013` or `--ignore TF014`.
- **Instant zero-friction demo**: Run `tofuvet --demo` with no files needed to see every finding and fix.

## Quick Start

```bash
go install github.com/zhaizhoux/tofuvet/cmd/tofuvet@latest

# Try immediately with built-in vulnerable OpenTofu demo
tofuvet --demo

# Audit an entire IaC repository recursively
tofuvet ./infra

# Emit SARIF 2.1.0 for GitHub Code Scanning
tofuvet --format sarif --fail-on high ./infra > tofuvet.sarif

# Audit HCL piped from stdin
cat main.tofu | tofuvet -
```

## Sample Output (`tofuvet --demo --fail-on none`)

```text
CRITICAL TF003 demo/main.tofu:26  Resource "aws_security_group" exposes sensitive port or all traffic to 0.0.0.0/0 or ::/0
         fix: Restrict ingress CIDR blocks to VPN/bastion ranges or internal security group IDs.
CRITICAL TF004 demo/main.tofu:31  Public cloud storage access setting (`acl = "public-read"`)
         fix: Use private bucket ACLs and enable all four `aws_s3_bucket_public_access_block` flags.
CRITICAL TF002 demo/main.tofu:35  Overly permissive wildcard IAM statement (`policy = "{\"Action\": \"*\", \"Resource\": \"*\"}"`)
         fix: Scope IAM statements to the exact actions and resource ARNs required.
CRITICAL TF001 demo/main.tofu:42  Hardcoded credential assigned to "password"
         fix: Remove hardcoded values and pass secrets via environment variables, ephemeral variables, or a secrets manager data source.
HIGH     TF006 demo/main.tofu:2  backend "s3" does not enable state encryption (encrypt = true)
         fix: Set `encrypt = true` on `backend "s3"` and consider OpenTofu's native `encryption {}` block.
HIGH     TF008 demo/main.tofu:7  Provider "aws" in required_providers omits a `version` constraint
         fix: Constrain provider versions using pessimistic constraints such as "~> 5.70".
HIGH     TF010 demo/main.tofu:13  Secret-like variable "db_password" is missing `sensitive = true`
         fix: Add `sensitive = true` to secret-like `variable` and `output` blocks (or `ephemeral = true` in OpenTofu 1.10+).
HIGH     TF007 demo/main.tofu:18  Remote module "network" source "git::https://github.com/example/terraform-vpc.git" does not pin a `?ref=` commit/tag
         fix: Pin Git module sources with `?ref=<commit-sha>` and registry modules with an explicit `version`.
HIGH     TF005 demo/main.tofu:39  Insecure database setting (`publicly_accessible = true`)
         fix: Set `publicly_accessible = false` and `storage_encrypted = true` on database resources.
HIGH     TF005 demo/main.tofu:40  Insecure database setting (`storage_encrypted   = false`)
         fix: Set `publicly_accessible = false` and `storage_encrypted = true` on database resources.
MEDIUM   TF012 demo/main.tofu:41  Protection or key rotation disabled (`deletion_protection = false`)
         fix: Set `deletion_protection = true` on production databases and `enable_key_rotation = true` on KMS keys.
MEDIUM   TF013 demo/main.tofu:49  Provisioner "local-exec" executes imperative shell commands
         fix: Replace provisioners with native provider resources, cloud-init/user_data, or configuration management.
MEDIUM   TF011 demo/main.tofu:55  Deprecated TLS 1.0/1.1 policy configured (`ssl_policy = "ELBSecurityPolicy-2016-08"`)
         fix: Upgrade to a TLS 1.2+ or TLS 1.3 security policy (e.g. ELBSecurityPolicy-TLS13-1-2-2021-06).
LOW      TF014 demo/main.tofu:1  `terraform` block is missing `required_version` constraint
         fix: Declare `type` and `description` on every `variable` and pin `required_version` inside `terraform {}`.
LOW      TF014 demo/main.tofu:13  variable "db_password" is missing: type, description
         fix: Declare `type` and `description` on every `variable` and pin `required_version` inside `terraform {}`.

Summary: 1 file(s) scanned, 15 issue(s) (critical=4 high=6 medium=3 low=2)
```

## Built-in Rules (14)

| ID | Severity | Category | CWE | Summary |
|---|---|---|---|---|
| `TF001` | CRITICAL | secrets | CWE-798 | Hardcoded credential, password, or access key in HCL |
| `TF002` | CRITICAL | iam | CWE-250 | Overly permissive wildcard IAM policy (`*`) or owner role |
| `TF003` | CRITICAL | network | CWE-284 | Ingress rule exposes sensitive port or all traffic to `0.0.0.0/0` or `::/0` |
| `TF004` | CRITICAL | storage | CWE-732 | Public cloud storage bucket ACL or disabled public access block |
| `TF005` | HIGH | database | CWE-284 | Database is publicly accessible or storage encryption is disabled |
| `TF006` | HIGH | state | CWE-311 | Remote state backend disables encryption (`encrypt = false` or omitted) |
| `TF007` | HIGH | supply-chain | CWE-829 | Remote module lacks a pinned version or Git `?ref=` |
| `TF008` | HIGH | supply-chain | CWE-1104 | Provider block omits `version` constraint |
| `TF009` | HIGH | compute | CWE-250 | Compute instance allows IMDSv1 (`http_tokens = "optional"`) or unencrypted disk |
| `TF010` | HIGH | secrets | CWE-200 | Secret-named variable or output is missing `sensitive = true` |
| `TF011` | MEDIUM | tls | CWE-327 | Deprecated TLS 1.0/1.1 security policy configured on load balancer or CDN |
| `TF012` | MEDIUM | reliability | CWE-732 | Database `deletion_protection` disabled or KMS key rotation disabled |
| `TF013` | MEDIUM | execution | CWE-78 | Provisioner `local-exec` or `remote-exec` executes shell commands |
| `TF014` | LOW | hygiene | — | Variable missing `type`/`description` or `terraform` block missing `required_version` |

## CLI Flags

```text
tofuvet [flags] [file_or_dir ...]
  -format string     Output format: table, json, sarif (default "table")
  -fail-on string    Exit 1 on severity >= threshold: critical, high, medium, low, none (default "high")
  -ignore string     Comma-separated rule IDs to ignore (e.g. TF013,TF014)
  -demo              Run against a built-in vulnerable OpenTofu configuration
  -list-rules        Print all built-in rules and exit
  -version           Print version and exit
```

## Inline Suppressions

```hcl
# tofuvet:ignore-file TF014

# tofuvet:ignore TF013
provisioner "local-exec" {
  command = "echo audited"
}
```

## License

[MIT](LICENSE) — see [中文文档](README_CN.md).
