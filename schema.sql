CREATE TABLE vault_credentials (
  team_id BIGINT UNSIGNED PRIMARY KEY,
  credential_id CHAR(26) UNIQUE,
  provider VARCHAR(16),
  ciphertext VARBINARY(1024),
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) CHARACTER SET ascii COLLATE ascii_bin;

CREATE TABLE vault_operations (
  operation_id CHAR(26) PRIMARY KEY,
  team_id BIGINT UNSIGNED NOT NULL,
  request_hash BINARY(32) NOT NULL,
  nonce CHAR(36) UNIQUE,
  action VARCHAR(12) NOT NULL,
  status VARCHAR(16) NOT NULL,
  hint VARCHAR(4) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX (team_id, created_at)
) CHARACTER SET ascii COLLATE ascii_bin;

CREATE TABLE vault_resources (
  credential_id CHAR(26) NOT NULL,
  kind VARCHAR(24) NOT NULL,
  resource_id VARCHAR(255) NOT NULL,
  PRIMARY KEY (credential_id, kind, resource_id),
  FOREIGN KEY (credential_id) REFERENCES vault_credentials(credential_id) ON DELETE CASCADE
) CHARACTER SET ascii COLLATE ascii_bin;
