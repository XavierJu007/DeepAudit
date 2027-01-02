variable "vpc_id" {
  type        = string
  description = "Target VPC identifier"
}

variable "kms_key_arn" {
  type        = string
  description = "KMS key ARN for encrypted database storage"
}

resource "aws_security_group" "relay_internal" {
  name        = "telemetry-relay-internal"
  description = "Private HTTPS ingress from application VPC"
  vpc_id      = var.vpc_id

  ingress {
    description = "Internal TLS traffic"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }

  egress {
    description = "Internal TLS egress"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}

resource "aws_db_instance" "relay_state" {
  identifier                  = "telemetry-relay-db"
  engine                      = "postgres"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  storage_encrypted           = true
  kms_key_id                  = var.kms_key_arn
  publicly_accessible         = false
  manage_master_user_password = true
  vpc_security_group_ids      = [aws_security_group.relay_internal.id]
}
