package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func hasRule(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestHardenedOpenTofuZeroFindings(t *testing.T) {
	hcl := `
terraform {
  required_version = ">= 1.9.0"
  backend "s3" {
    bucket  = "prod-tofu-state"
    key     = "app/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}

variable "db_password" {
  type        = string
  description = "Database master password"
  sensitive   = true
}

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.16.0"
}

resource "aws_kms_key" "main" {
  description         = "App encryption key"
  enable_key_rotation = true
}

resource "aws_db_instance" "main" {
  publicly_accessible = false
  storage_encrypted   = true
  deletion_protection = true
}
`
	res := AnalyzeContent("main.tofu", hcl, Options{})
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for hardened HCL, got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestInsecureHCLTriggersAll14Rules(t *testing.T) {
	hcl := `
terraform {
  backend "s3" {
    bucket = "unencrypted-state"
    key    = "terraform.tfstate"
  }
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

variable "api_secret" {
  default = "demo-secret-value-99"
}

output "db_password" {
  value = var.api_secret
}

module "net" {
  source = "git::https://github.com/example/terraform-net.git"
}

resource "aws_security_group" "ssh_open" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket_acl" "pub" {
  acl = "public-read"
}

resource "aws_iam_policy" "admin" {
  policy = "{\"Action\": \"*\", \"Resource\": \"*\"}"
}

resource "aws_db_instance" "legacy" {
  publicly_accessible = true
  storage_encrypted   = false
  deletion_protection = false
  password            = "demo-db-pass-99"
}

resource "aws_instance" "web" {
  metadata_options {
    http_tokens = "optional"
  }
  root_block_device {
    encrypted = false
  }
  provisioner "local-exec" {
    command = "echo bootstrap"
  }
}

resource "aws_lb_listener" "https" {
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
`
	res := AnalyzeContent("main.tf", hcl, Options{})
	want := []string{
		"TF001", "TF002", "TF003", "TF004", "TF005", "TF006", "TF007",
		"TF008", "TF009", "TF010", "TF011", "TF012", "TF013", "TF014",
	}
	for _, id := range want {
		if !hasRule(res.Findings, id) {
			t.Errorf("expected rule %s to trigger; findings=%+v", id, res.Findings)
		}
	}
}

func TestDirWalkAndInlineSuppressions(t *testing.T) {
	dir := t.TempDir()
	src := `# tofuvet:ignore-file TF014
variable "db_password" { # tofuvet:ignore TF010
  type = string
}
`
	if err := os.WriteFile(filepath.Join(dir, "vars.tofu"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings, got %+v", res)
	}
}
