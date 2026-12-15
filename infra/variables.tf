variable "region" {
  description = "AWS region for Vautyn resources"
  type        = string
  default     = "us-east-1"
}

variable "project" {
  description = "Name prefix for all resources"
  type        = string
  default     = "vautyn"
}

variable "evidence_retention_days" {
  description = "Object Lock retention in days. Compliance mode: can be increased, never decreased."
  type        = number
  default     = 1
}

variable "correlation_pipeline_enabled" {
  description = "Enable EventBridge ingress and SQS-triggered correlation processing only after the Milestone 2.2 worker is ready"
  type        = bool
  default     = false
}

variable "correlation_mapping_only_enabled" {
  description = "Opt-in acceptance mode: enable the existing SQS worker mapping without creating the EventBridge SQS target. Defaults to false. Normal pipeline activation still uses correlation_pipeline_enabled, which creates the target and enables the mapping together."
  type        = bool
  default     = false
}

variable "correlation_concurrency_mode" {
  description = "reserved: dedicate 5 concurrent executions to the worker. demo_shared: leave the function unreserved so it shares account capacity. SQS maximum concurrency remains 5 in both modes. demo_shared does not guarantee capacity and is not equivalent to reserved mode."
  type        = string
  default     = "reserved"

  validation {
    condition     = contains(["reserved", "demo_shared"], var.correlation_concurrency_mode)
    error_message = "correlation_concurrency_mode must be reserved or demo_shared."
  }
}

variable "correlation_policy_processing" {
  description = "disabled omits policy environment variables. required sets VAUTYN_POLICY_PROCESSING=required and VAUTYN_BOUNDARY_PATH on the existing worker. This does not enable the SQS mapping or create an EventBridge correlation-queue target."
  type        = string
  default     = "disabled"

  validation {
    condition     = contains(["disabled", "required"], var.correlation_policy_processing)
    error_message = "correlation_policy_processing must be disabled or required."
  }
}

variable "correlation_boundary_path" {
  description = "Worker-readable path to one operator-authored boundary file. Required when correlation_policy_processing is required. Ignored when disabled. Events cannot choose this path or version."
  type        = string
  default     = ""
}

variable "collector_ingress_enabled" {
  description = "Create the IAM-authenticated HTTP API and grant the agent invoke permission on its two routes. Enabling ingress is a separate, explicit step."
  type        = bool
  default     = false
}

variable "attribution_acceptance_enabled" {
  description = "Create the disposable positive-attribution IAM resources and grant the agent AttachRolePolicy only on that exact role and customer-managed deny-only policy. Disabled by default so a generic ingress plan cannot add attachment permission."
  type        = bool
  default     = false
}

variable "attribution_case_b_enabled" {
  description = "Create a second customer-managed deny-only policy and grant the agent AttachRolePolicy for that exact policy onto the existing attribution target. Does not change the operator boundary allowlist, attach the policy, enable processing, or grant AdministratorAccess. Disabled by default."
  type        = bool
  default     = false
}

variable "attribution_case_e_enabled" {
  description = "Create the separate Case E execution role and its policy-A-only AttachRolePolicy grant. Requires attribution_acceptance_enabled. Keep this true in later activation and shutdown plans after deployment. Disabled by default."
  type        = bool
  default     = false
}

variable "investigator_hosting_enabled" {
  description = "Create the investigator read API, investigator-only IAM caller, Cognito sign-in, and CloudFront timeline. Defaults to false. Does not enable correlation processing or EventBridge SQS ingress."
  type        = bool
  default     = false
}

variable "s3_acceptance_enabled" {
  description = "Create a throwaway bucket and grant the agent PutBucketPolicy only on that bucket. Disabled by default. Never use evidence, state, CloudTrail or investigator buckets as test targets."
  type        = bool
  default     = false
}
