package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings across all scanned OpenTofu/Terraform files.
type Result struct {
	FilesScanned int       `json:"files_scanned"`
	Findings     []Finding `json:"findings"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsHCLFile reports whether path is an OpenTofu/Terraform configuration file.
func IsHCLFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".tf" || ext == ".tofu" || ext == ".tfvars"
}

// AnalyzePaths walks files and directories recursively and audits discovered HCL files.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == ".terraform" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsHCLFile(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
	}
	sortFindings(res.Findings)
	return res, nil
}

type hclBlock struct {
	kind      string
	labels    []string
	startLine int
	endLine   int
	body      string
}

var (
	blockHeadRe     = regexp.MustCompile(`^\s*(resource|data|module|variable|output|provider|terraform|backend|provisioner)\b(.*)$`)
	labelRe         = regexp.MustCompile(`"([^"]+)"`)
	secretAttrRe    = regexp.MustCompile(`(?i)^\s*([a-z0-9_]*(password|passwd|secret|token|api_?key|access_?key|private_?key|client_?secret)[a-z0-9_]*)\s*=\s*"([^"]+)"`)
	secretNameRe    = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|client_?secret)`)
	wildcardIAMRe   = regexp.MustCompile(`(?i)(\\?"Action\\?"\s*:\s*\\?"\*\\?"|actions\s*=\s*\[\s*"\*"\s*\]|\\?"Resource\\?"\s*:\s*\\?"\*\\?"|resources\s*=\s*\[\s*"\*"\s*\]|role\s*=\s*"roles/owner")`)
	openCIDRRe      = regexp.MustCompile(`"(0\.0\.0\.0/0|::/0)"`)
	sensitivePortRe = regexp.MustCompile(`\b(from_port|to_port)\s*=\s*(0|-1|22|3389|3306|5432|6379|27017)\b`)
	publicBucketRe  = regexp.MustCompile(`(?i)(acl\s*=\s*"(public-read|public-read-write|authenticated-read)"|block_public_acls\s*=\s*false|block_public_policy\s*=\s*false|ignore_public_acls\s*=\s*false|restrict_public_buckets\s*=\s*false|member\s*=\s*"all(Authenticated)?Users")`)
	dbInsecureRe    = regexp.MustCompile(`(?i)\b(publicly_accessible\s*=\s*true|storage_encrypted\s*=\s*false)\b`)
	imdsEbsRe       = regexp.MustCompile(`(?i)\b(http_tokens\s*=\s*"optional"|encrypted\s*=\s*false)\b`)
	encryptTrueRe   = regexp.MustCompile(`(?i)\bencrypt\s*=\s*true\b`)
	weakTLSRe       = regexp.MustCompile(`(?i)(ELBSecurityPolicy-2016-08|ELBSecurityPolicy-TLS-1-0|ELBSecurityPolicy-TLS-1-1|TLSv1(\.0|\.1)?\b|TLS_1_0|TLS_1_1)`)
	delRotOffRe     = regexp.MustCompile(`(?i)\b(deletion_protection\s*=\s*false|enable_key_rotation\s*=\s*false)\b`)
	provExecRe      = regexp.MustCompile(`^\s*provisioner\s+"(local-exec|remote-exec)"`)
	sourceAttrRe    = regexp.MustCompile(`^\s*source\s*=\s*"([^"]+)"`)
	versionAttrRe   = regexp.MustCompile(`^\s*version\s*=\s*"([^"]*)"`)
	reqProvEntryRe  = regexp.MustCompile(`^\s*([a-zA-Z0-9_-]+)\s*=\s*\{([^}]*)\}`)
)

// AnalyzeContent parses and audits a single .tf, .tofu, or .tfvars file.
func AnalyzeContent(file, content string, opts Options) Result {
	fileIg, lineIg := parseIgnores(content)

	var res Result
	res.FilesScanned = 1

	emit := func(ruleID string, line int, msg string) {
		if opts.Ignore[ruleID] || fileIg[ruleID] || fileIg["*"] {
			return
		}
		if li := lineIg[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := lineIg[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		res.Findings = append(res.Findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     file,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")

	// Line-level rules across the entire file
	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}

		// TF001: Hardcoded secrets
		if m := secretAttrRe.FindStringSubmatch(raw); m != nil {
			key := m[1]
			val := m[3]
			lk := strings.ToLower(key)
			if isLiteralSecret(val) && lk != "http_tokens" && !strings.HasSuffix(lk, "_arn") && !strings.HasSuffix(lk, "_id") && !strings.HasSuffix(lk, "_name") {
				emit("TF001", lineNo, fmt.Sprintf("Hardcoded credential assigned to %q", key))
			}
		}

		// TF002: IAM wildcard
		if wildcardIAMRe.MatchString(raw) {
			emit("TF002", lineNo, fmt.Sprintf("Overly permissive wildcard IAM statement (`%s`)", trimmed))
		}

		// TF004: Public storage bucket
		if publicBucketRe.MatchString(raw) {
			emit("TF004", lineNo, fmt.Sprintf("Public cloud storage access setting (`%s`)", trimmed))
		}

		// TF005: Database publicly accessible or unencrypted
		if dbInsecureRe.MatchString(raw) {
			emit("TF005", lineNo, fmt.Sprintf("Insecure database setting (`%s`)", trimmed))
		}

		// TF009: IMDSv1 or unencrypted EBS/volume
		if imdsEbsRe.MatchString(raw) {
			emit("TF009", lineNo, fmt.Sprintf("Insecure compute/volume configuration (`%s`)", trimmed))
		}

		// TF011: Weak TLS policy
		if weakTLSRe.MatchString(raw) {
			emit("TF011", lineNo, fmt.Sprintf("Deprecated TLS 1.0/1.1 policy configured (`%s`)", trimmed))
		}

		// TF012: Deletion protection / KMS rotation disabled
		if delRotOffRe.MatchString(raw) {
			emit("TF012", lineNo, fmt.Sprintf("Protection or key rotation disabled (`%s`)", trimmed))
		}

		// TF013: local-exec / remote-exec provisioner
		if m := provExecRe.FindStringSubmatch(raw); m != nil {
			emit("TF013", lineNo, fmt.Sprintf("Provisioner %q executes imperative shell commands", m[1]))
		}
	}

	// Block-level structural rules
	blocks := extractTopBlocks(lines)
	for _, b := range blocks {
		switch b.kind {
		case "resource":
			resType := ""
			if len(b.labels) > 0 {
				resType = b.labels[0]
			}
			// TF003: Open ingress CIDR on security groups / firewalls
			if strings.Contains(resType, "security_group") || strings.Contains(resType, "firewall") {
				if openCIDRRe.MatchString(b.body) && (sensitivePortRe.MatchString(b.body) || strings.Contains(b.body, `protocol = "-1"`) || strings.Contains(b.body, `protocol="-1"`)) {
					line := findLineInBlock(lines, b.startLine, b.endLine, openCIDRRe)
					emit("TF003", line, fmt.Sprintf("Resource %q exposes sensitive port or all traffic to 0.0.0.0/0 or ::/0", resType))
				}
			}
			// TF012: KMS key without enable_key_rotation = true
			if resType == "aws_kms_key" && !strings.Contains(b.body, "enable_key_rotation") {
				emit("TF012", b.startLine, "aws_kms_key does not set `enable_key_rotation = true`")
			}

		case "terraform":
			// TF014: Missing required_version
			if !strings.Contains(b.body, "required_version") {
				emit("TF014", b.startLine, "`terraform` block is missing `required_version` constraint")
			}
			// TF006: S3 backend without encrypt = true
			if strings.Contains(b.body, `backend "s3"`) {
				if !encryptTrueRe.MatchString(b.body) {
					line := findSubstrLine(lines, b.startLine, b.endLine, `backend "s3"`)
					emit("TF006", line, `backend "s3" does not enable state encryption (encrypt = true)`)
				}
			}
			// TF008: required_providers entries missing version
			for ln := b.startLine; ln <= b.endLine; ln++ {
				if m := reqProvEntryRe.FindStringSubmatch(lines[ln-1]); m != nil {
					inner := m[2]
					if strings.Contains(inner, "source") && !strings.Contains(inner, "version") {
						emit("TF008", ln, fmt.Sprintf("Provider %q in required_providers omits a `version` constraint", m[1]))
					}
				}
			}
			// Multi-line required_providers check
			checkMultilineRequiredProviders(lines, b.startLine, b.endLine, emit)

		case "module":
			modName := ""
			if len(b.labels) > 0 {
				modName = b.labels[0]
			}
			src := ""
			srcLine := b.startLine
			ver := ""
			verLine := b.startLine
			hasVersion := false
			for ln := b.startLine; ln <= b.endLine; ln++ {
				if m := sourceAttrRe.FindStringSubmatch(lines[ln-1]); m != nil {
					src = m[1]
					srcLine = ln
				}
				if m := versionAttrRe.FindStringSubmatch(lines[ln-1]); m != nil {
					ver = m[1]
					verLine = ln
					hasVersion = true
				}
			}
			if src != "" && !strings.HasPrefix(src, "./") && !strings.HasPrefix(src, "../") {
				if strings.HasPrefix(src, "git::") || strings.HasPrefix(src, "github.com/") || strings.HasPrefix(src, "https://") {
					if !strings.Contains(src, "?ref=") {
						emit("TF007", srcLine, fmt.Sprintf("Remote module %q source %q does not pin a `?ref=` commit/tag", modName, src))
					}
				} else if !hasVersion || strings.TrimSpace(ver) == "" || strings.Contains(ver, "*") {
					emit("TF007", verLine, fmt.Sprintf("Registry module %q omits a pinned `version` constraint", modName))
				}
			}

		case "variable":
			vname := ""
			if len(b.labels) > 0 {
				vname = b.labels[0]
			}
			if secretNameRe.MatchString(vname) && !strings.Contains(b.body, "sensitive") && !strings.Contains(b.body, "ephemeral") {
				emit("TF010", b.startLine, fmt.Sprintf("Secret-like variable %q is missing `sensitive = true`", vname))
			}
			if !strings.Contains(b.body, "type") || !strings.Contains(b.body, "description") {
				var missing []string
				if !strings.Contains(b.body, "type") {
					missing = append(missing, "type")
				}
				if !strings.Contains(b.body, "description") {
					missing = append(missing, "description")
				}
				emit("TF014", b.startLine, fmt.Sprintf("variable %q is missing: %s", vname, strings.Join(missing, ", ")))
			}

		case "output":
			oname := ""
			if len(b.labels) > 0 {
				oname = b.labels[0]
			}
			if secretNameRe.MatchString(oname) && !strings.Contains(b.body, "sensitive") {
				emit("TF010", b.startLine, fmt.Sprintf("Secret-like output %q is missing `sensitive = true`", oname))
			}
		}
	}

	sortFindings(res.Findings)
	return res
}

func checkMultilineRequiredProviders(lines []string, start, end int, emit func(string, int, string)) {
	inReqProv := false
	reqDepth := 0
	provName := ""
	provLine := 0
	provHasSource := false
	provHasVersion := false
	inProvObj := false

	for ln := start; ln <= end; ln++ {
		trimmed := strings.TrimSpace(lines[ln-1])
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if !inReqProv {
			if strings.HasPrefix(trimmed, "required_providers") && strings.Contains(trimmed, "{") {
				inReqProv = true
				reqDepth = 1
			}
			continue
		}
		if !inProvObj {
			// Skip single-line entries already checked by reqProvEntryRe
			if strings.Contains(trimmed, "=") && strings.Contains(trimmed, "{") && !strings.Contains(trimmed, "}") {
				provName = strings.TrimSpace(strings.SplitN(trimmed, "=", 2)[0])
				provLine = ln
				provHasSource = false
				provHasVersion = false
				inProvObj = true
				reqDepth++
				continue
			}
		} else {
			if strings.HasPrefix(trimmed, "source") {
				provHasSource = true
			}
			if strings.HasPrefix(trimmed, "version") {
				provHasVersion = true
			}
			if strings.Contains(trimmed, "}") {
				if provHasSource && !provHasVersion {
					emit("TF008", provLine, fmt.Sprintf("Provider %q in required_providers omits a `version` constraint", provName))
				}
				inProvObj = false
				reqDepth--
				continue
			}
		}
		if strings.Contains(trimmed, "}") && !strings.Contains(trimmed, "{") {
			reqDepth--
			if reqDepth <= 0 {
				inReqProv = false
			}
		}
	}
}

func extractTopBlocks(lines []string) []hclBlock {
	var blocks []hclBlock
	depth := 0
	var cur *hclBlock

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}

		if depth == 0 {
			if m := blockHeadRe.FindStringSubmatch(raw); m != nil && strings.Contains(raw, "{") {
				kind := m[1]
				rest := m[2]
				var labels []string
				for _, lm := range labelRe.FindAllStringSubmatch(rest, -1) {
					labels = append(labels, lm[1])
				}
				cur = &hclBlock{
					kind:      kind,
					labels:    labels,
					startLine: lineNo,
				}
			}
		}

		depth += countBraces(raw)
		if cur != nil && depth <= 0 {
			cur.endLine = lineNo
			cur.body = strings.Join(lines[cur.startLine-1:cur.endLine], "\n")
			blocks = append(blocks, *cur)
			cur = nil
			depth = 0
		}
	}
	return blocks
}

func countBraces(line string) int {
	delta := 0
	inStr := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inStr {
			escaped = true
			continue
		}
		if c == '"' {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if c == '#' || (c == '/' && i+1 < len(line) && line[i+1] == '/') {
			break
		}
		if c == '{' {
			delta++
		} else if c == '}' {
			delta--
		}
	}
	return delta
}

func findLineInBlock(lines []string, start, end int, re *regexp.Regexp) int {
	for ln := start; ln <= end; ln++ {
		if re.MatchString(lines[ln-1]) {
			return ln
		}
	}
	return start
}

func findSubstrLine(lines []string, start, end int, sub string) int {
	for ln := start; ln <= end; ln++ {
		if strings.Contains(lines[ln-1], sub) {
			return ln
		}
	}
	return start
}

func isLiteralSecret(val string) bool {
	v := strings.TrimSpace(val)
	lower := strings.ToLower(v)
	if v == "" || strings.Contains(v, "${") || strings.HasPrefix(v, "$") {
		return false
	}
	switch lower {
	case "null", "none", "changeme", "placeholder", "replace_me", "true", "false":
		return false
	}
	return true
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		idx := strings.IndexByte(raw, '#')
		if idx < 0 {
			idx = strings.Index(raw, "//")
		}
		if idx < 0 {
			continue
		}
		comment := raw[idx:]
		lower := strings.ToLower(comment)
		if pos := strings.Index(lower, "tofuvet:ignore-file"); pos >= 0 {
			for _, id := range parseRuleIDs(comment[pos+len("tofuvet:ignore-file"):]) {
				fileIg[id] = true
			}
			continue
		}
		if pos := strings.Index(lower, "tofuvet:ignore"); pos >= 0 {
			ids := parseRuleIDs(comment[pos+len("tofuvet:ignore"):])
			if len(ids) == 0 {
				ids = []string{"*"}
			}
			if lineIg[i+1] == nil {
				lineIg[i+1] = make(map[string]bool)
			}
			for _, id := range ids {
				lineIg[i+1][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func parseRuleIDs(raw string) []string {
	raw = strings.TrimLeft(raw, ":= ")
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var out []string
	for _, p := range parts {
		p = strings.ToUpper(strings.TrimSpace(p))
		if strings.HasPrefix(p, "TF") || p == "*" {
			out = append(out, p)
		}
	}
	return out
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
