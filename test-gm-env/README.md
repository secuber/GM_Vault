# Vault SM2 (Guomi) Test Environment

This directory contains configuration and certificates for running a Vault server with SM2/GMSSL support.

## Files

- `certs/`: Contains the generated SM2 certificates and keys.
  - `ca.pem`: The CA certificate (Self-signed SM2).
  - `ca.key`: The CA private key (SM2).
  - `server.pem`: The Server certificate (Signed by CA, SM2).
  - `server.key`: The Server private key (SM2).
  
- `gm-config.hcl`: Vault server configuration file using these certificates.
- `gen_certs.go`: Go script used to generate these certificates.

## Usage

1. **Start Vault Server**:
   Run the following command from the repository root:
   ```powershell
   .\vault.exe server -config=test-gm-env/gm-config.hcl
   ```

2. **Configure Client Environment**:
   Open a new terminal (runs as client) and set the environment variables to trust the custom CA:
   
   ```powershell
   # Set Vault Address (HTTPS)
   $env:VAULT_ADDR = "https://127.0.0.1:8200"

   # Set CA Certificate path for verification
   $env:VAULT_CACERT = Resolve-Path ".\test-gm-env\certs\ca.pem"
   
   # Verify connection
   .\vault.exe status
   ```

## Regenerate Certificates

If you need to regenerate the certificates (e.g., if they expire), run:
```powershell
go run test-gm-env/gen_certs.go
```
