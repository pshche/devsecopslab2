# Версии зафиксированы (проверены в Docker Hub / GHCR).
# При недоступности тега — заменить здесь, единственная точка.
variable "gitlab_version" {
  type    = string
  default = "19.4.10-ce.0"
}
variable "gitlab_runner_version" {
  type    = string
  default = "alpine-v19.4.0"
}
variable "dtrack_apiserver_version" {
  type    = string
  default = "4.14.2"
}
variable "dtrack_frontend_version" {
  type    = string
  default = "4.14.2"
}
variable "registry_version" {
  type    = string
  default = "3"
}
variable "gate2_token_mr" {
  type      = string
  sensitive = true
}
variable "gate2_token_release" {
  type      = string
  sensitive = true
}
