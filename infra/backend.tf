# Initialize with the account-specific backend configuration. Never migrate
# from an empty worktree: use the checkout holding the existing local state.
terraform {
  backend "s3" {}
}
