variable "vpc_id" {
  type        = string
  description = "Target VPC identifier for collector bastion access"
}

resource "aws_security_group" "collector_bastion" {
  name        = "telemetry-collector-bastion"
  description = "Collector maintenance access group"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH access from internet"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTPS egress"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
