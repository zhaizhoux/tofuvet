package analyzer

// Severity represents the impact level of a tofuvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in OpenTofu/Terraform security or hygiene check.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in a .tf, .tofu, or .tfvars file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// Rules is the canonical catalog of all 14 tofuvet rules.
var Rules = []Rule{
	{
		ID:          "TF001",
		Name:        "hardcoded-secret",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential, password, or access key in HCL",
		Description: "Embedding secrets in .tf, .tofu, or .tfvars commits credentials to Git and persists them in Terraform/OpenTofu state.",
		Fix:         "Remove hardcoded values and pass secrets via environment variables, ephemeral variables, or a secrets manager data source.",
	},
	{
		ID:          "TF002",
		Name:        "iam-wildcard-privilege",
		Severity:    SeverityCritical,
		Category:    "iam",
		CWE:         "CWE-250",
		Title:       "Overly permissive wildcard IAM policy (`*`) or owner role",
		Description: "Granting `Action: \"*\"` / `Resource: \"*\"` or cloud owner roles violates least privilege and enables full account takeover.",
		Fix:         "Scope IAM statements to the exact actions and resource ARNs required.",
	},
	{
		ID:          "TF003",
		Name:        "open-ingress-cidr",
		Severity:    SeverityCritical,
		Category:    "network",
		CWE:         "CWE-284",
		Title:       "Ingress rule exposes sensitive port or all traffic to 0.0.0.0/0 or ::/0",
		Description: "Opening SSH (22), RDP (3389), database ports, or all protocols (`-1`) to the public internet invites immediate automated exploitation.",
		Fix:         "Restrict ingress CIDR blocks to VPN/bastion ranges or internal security group IDs.",
	},
	{
		ID:          "TF004",
		Name:        "public-storage-bucket",
		Severity:    SeverityCritical,
		Category:    "storage",
		CWE:         "CWE-732",
		Title:       "Public cloud storage bucket ACL or disabled public access block",
		Description: "Setting `acl = \"public-read\"`, granting `allUsers`, or disabling S3 public access blocks exposes sensitive objects to the internet.",
		Fix:         "Use private bucket ACLs and enable all four `aws_s3_bucket_public_access_block` flags.",
	},
	{
		ID:          "TF005",
		Name:        "insecure-database-config",
		Severity:    SeverityHigh,
		Category:    "database",
		CWE:         "CWE-284",
		Title:       "Database is publicly accessible or storage encryption is disabled",
		Description: "Exposing managed databases (`publicly_accessible = true`) or setting `storage_encrypted = false` violates baseline cloud security controls.",
		Fix:         "Set `publicly_accessible = false` and `storage_encrypted = true` on database resources.",
	},
	{
		ID:          "TF006",
		Name:        "unencrypted-state-backend",
		Severity:    SeverityHigh,
		Category:    "state",
		CWE:         "CWE-311",
		Title:       "Remote state backend disables encryption (`encrypt = false` or omitted)",
		Description: "Terraform/OpenTofu state files store resource attributes and secrets; leaving S3 backend encryption disabled exposes state at rest.",
		Fix:         "Set `encrypt = true` on `backend \"s3\"` and consider OpenTofu's native `encryption {}` block.",
	},
	{
		ID:          "TF007",
		Name:        "unpinned-module-source",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "Remote module lacks a pinned version or Git ref",
		Description: "Loading remote Git or registry modules without a pinned commit SHA or exact version allows silent upstream supply-chain drift.",
		Fix:         "Pin Git module sources with `?ref=<commit-sha>` and registry modules with an explicit `version`.",
	},
	{
		ID:          "TF008",
		Name:        "unconstrained-provider-version",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-1104",
		Title:       "Provider block omits version constraint or allows unbounded major upgrades",
		Description: "Leaving provider versions unconstrained causes non-reproducible plans and unexpected breaking provider releases.",
		Fix:         `Constrain provider versions using pessimistic constraints such as "~> 5.70".`,
	},
	{
		ID:          "TF009",
		Name:        "insecure-compute-imds-or-ebs",
		Severity:    SeverityHigh,
		Category:    "compute",
		CWE:         "CWE-250",
		Title:       "Compute instance allows IMDSv1 (`http_tokens = \"optional\"`) or unencrypted disk",
		Description: "IMDSv1 is vulnerable to SSRF credential theft, and `encrypted = false` leaves instance volumes unencrypted at rest.",
		Fix:         `Set metadata_options { http_tokens = "required" } and encrypted = true on all block devices.`,
	},
	{
		ID:          "TF010",
		Name:        "unsensitive-secret-var-or-output",
		Severity:    SeverityHigh,
		Category:    "secrets",
		CWE:         "CWE-200",
		Title:       "Secret-named variable or output is missing `sensitive = true`",
		Description: "Without `sensitive = true`, OpenTofu/Terraform prints secret values verbatim in CI plan and apply logs.",
		Fix:         "Add `sensitive = true` to secret-like `variable` and `output` blocks (or `ephemeral = true` in OpenTofu 1.10+).",
	},
	{
		ID:          "TF011",
		Name:        "weak-tls-policy",
		Severity:    SeverityMedium,
		Category:    "tls",
		CWE:         "CWE-327",
		Title:       "Deprecated TLS 1.0/1.1 security policy configured on load balancer or CDN",
		Description: "Legacy TLS policies (TLSv1, TLSv1.1, ELBSecurityPolicy-2016-08) permit downgraded cipher suites.",
		Fix:         "Upgrade to a TLS 1.2+ or TLS 1.3 security policy (e.g. ELBSecurityPolicy-TLS13-1-2-2021-06).",
	},
	{
		ID:          "TF012",
		Name:        "missing-deletion-or-key-rotation",
		Severity:    SeverityMedium,
		Category:    "reliability",
		CWE:         "CWE-732",
		Title:       "Database deletion_protection disabled or KMS key rotation disabled",
		Description: "Disabling `deletion_protection` risks accidental data loss, and `enable_key_rotation = false` leaves long-lived KMS keys unrotated.",
		Fix:         "Set `deletion_protection = true` on production databases and `enable_key_rotation = true` on KMS keys.",
	},
	{
		ID:          "TF013",
		Name:        "local-or-remote-exec-provisioner",
		Severity:    SeverityMedium,
		Category:    "execution",
		CWE:         "CWE-78",
		Title:       "Provisioner `local-exec` or `remote-exec` executes shell commands",
		Description: "Shell provisioners bypass declarative drift detection and risk OS command injection when interpolating dynamic attributes.",
		Fix:         "Replace provisioners with native provider resources, cloud-init/user_data, or configuration management.",
	},
	{
		ID:          "TF014",
		Name:        "hcl-hygiene-metadata",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Variable missing `type`/`description` or `terraform` block missing `required_version`",
		Description: "Untyped/undocumented variables and unpinned `required_version` hinder module reuse and team onboarding.",
		Fix:         "Declare `type` and `description` on every `variable` and pin `required_version` inside `terraform {}`.",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
