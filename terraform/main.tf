terraform {
  required_providers {
    docker = { source = "kreuzwerker/docker", version = "~> 3.0" }
  }
}
provider "docker" {}

resource "docker_network" "lab" {
  name = "devsecops-lab"
}

locals {
  volumes = [
    "gitlab-config", "gitlab-logs", "gitlab-data",
    "runner-build-config", "runner-gate-config",
    "registry-data", "dtrack-apiserver-data", "gate2-audit",
  ]
}

resource "docker_volume" "lab" {
  for_each = toset(local.volumes)
  name     = each.value
}

# GitLab CE
resource "docker_container" "gitlab" {
  name     = "lab-gitlab"
  image    = "gitlab/gitlab-ce:${var.gitlab_version}"
  hostname = "gitlab.local"
  shm_size = 268435456
  restart  = "unless-stopped"

  ports {
    internal = 8080
    external = 8080
    ip       = "127.0.0.1"
  }
  ports {
    internal = 22
    external = 2222
    ip       = "127.0.0.1"
  }

  volumes {
    volume_name    = docker_volume.lab["gitlab-config"].name
    container_path = "/etc/gitlab"
  }
  volumes {
    volume_name    = docker_volume.lab["gitlab-logs"].name
    container_path = "/var/log/gitlab"
  }
  volumes {
    volume_name    = docker_volume.lab["gitlab-data"].name
    container_path = "/var/opt/gitlab"
  }

env = [
  "GITLAB_OMNIBUS_CONFIG=external_url 'http://gitlab.local:8080'\nnginx['listen_port'] = 8080\npuma['port'] = 8081\npuma['worker_processes'] = 2\nsidekiq['max_concurrency'] = 8\nprometheus_monitoring['enable'] = false\ngitlab_kas['enable'] = false\nregistry['enable'] = false\ngitlab_rails['gitlab_shell_ssh_port'] = 2222",
]


  networks_advanced { name = docker_network.lab.name }

  healthcheck {
    test         = ["CMD", "/opt/gitlab/bin/gitlab-healthcheck", "--fail", "--max-time", "10"]
    interval     = "120s"
    timeout      = "15s"
    retries      = 3
    start_period = "10m"
  }
}

# Runner build (not protected, с docker.sock)
resource "docker_container" "runner_build" {
  name    = "lab-runner-build"
  image   = "gitlab/gitlab-runner:${var.gitlab_runner_version}"
  restart = "unless-stopped"

  volumes {
    volume_name    = docker_volume.lab["runner-build-config"].name
    container_path = "/etc/gitlab-runner"
  }
  volumes {
    host_path      = "/var/run/docker.sock"
    container_path = "/var/run/docker.sock"
  }

  networks_advanced { name = docker_network.lab.name }
  depends_on = [docker_container.gitlab]
}

# Runner gate (protected, без docker.sock)
resource "docker_container" "runner_gate" {
  name    = "lab-runner-gate"
  image   = "gitlab/gitlab-runner:${var.gitlab_runner_version}"
  restart = "unless-stopped"

  volumes {
    volume_name    = docker_volume.lab["runner-gate-config"].name
    container_path = "/etc/gitlab-runner"
  }

  networks_advanced { name = docker_network.lab.name }
  depends_on = [docker_container.gitlab]
}

# Registry
resource "docker_container" "registry" {
  name    = "lab-registry"
  image   = "registry:${var.registry_version}"
  restart = "unless-stopped"

  ports {
    internal = 5000
    external = 5000
    ip       = "127.0.0.1"
  }

  volumes {
    volume_name    = docker_volume.lab["registry-data"].name
    container_path = "/var/lib/registry"
  }

  env = ["REGISTRY_STORAGE_DELETE_ENABLED=true"]
  networks_advanced { name = docker_network.lab.name }
}

# Dependency-Track
resource "docker_container" "dtrack_api" {
  name    = "lab-dtrack-apiserver"
  image   = "dependencytrack/apiserver:${var.dtrack_apiserver_version}"
  restart = "unless-stopped"

  ports {
    internal = 8080
    external = 8082
    ip       = "127.0.0.1"
  }

  volumes {
    volume_name    = docker_volume.lab["dtrack-apiserver-data"].name
    container_path = "/data"
  }

  env = ["ALPINE_BCRYPT_ROUNDS=4"]
  networks_advanced { name = docker_network.lab.name }
}

resource "docker_container" "dtrack_ui" {
  name    = "lab-dtrack-frontend"
  image   = "dependencytrack/frontend:${var.dtrack_frontend_version}"
  restart = "unless-stopped"

  ports {
    internal = 8080
    external = 8083
    ip       = "127.0.0.1"
  }

  env = ["API_BASE_URL=http://localhost:8082"]
  networks_advanced { name = docker_network.lab.name }
  depends_on = [docker_container.dtrack_api]
}

# Gate-2: сборка образа (только при изменении Dockerfile) и запуск
resource "null_resource" "gate2_build" {
  triggers = {
    source_hash = filebase64sha256("${path.module}/../gate-service/Dockerfile")
  }
  provisioner "local-exec" {
    command = "docker build -t devsecops-lab/gate-service:local ${path.module}/../gate-service"
  }
}

resource "docker_container" "gate_service" {
  name    = "lab-gate-service"
  image   = "devsecops-lab/gate-service:local"
  restart = "unless-stopped"

  ports {
    internal = 8080
    external = 8090
    ip       = "127.0.0.1"
  }

  volumes {
    volume_name    = docker_volume.lab["gate2-audit"].name
    container_path = "/var/log/gate2"
  }

  env = [
    "GATE2_TOKEN_MR=${var.gate2_token_mr}",
    "GATE2_TOKEN_RELEASE=${var.gate2_token_release}",
    "GATE2_AUDIT_LOG=/var/log/gate2/audit.log",
  ]

  networks_advanced { name = docker_network.lab.name }
  depends_on = [null_resource.gate2_build]
}
