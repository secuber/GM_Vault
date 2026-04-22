listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_disable   = 0
  tls_cert_file = "./test-gm-env/certs/server.pem"
  tls_key_file  = "./test-gm-env/certs/server.key"
}

storage "file" {
  path = "./test-gm-env/vault-data"
}

ui = true
disable_mlock = true
