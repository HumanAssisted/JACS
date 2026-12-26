# Configuration Reference

This is the comprehensive configuration guide covering zero-config quickstart, storage backends, observability, and environment variables. For the raw schema field list, see [Config File Schema](../schemas/configuration.md).

## Overview

### Key resolution for verifiers

`JACS_KEY_RESOLUTION` is an environment-only comma-separated source list.
The default is `local,registry`: local public-key cache/trust data, then the
configured registry when network policy permits. `dns` looks up the publisher's
TXT fingerprint and fetches the exact signed version's key over HTTPS when
`JACS_ALLOW_DNS` and `JACS_ALLOW_REMOTE_KEY_FETCH` are set; see the
[key discovery guide](https://github.com/HumanAssisted/JACS/blob/main/docs/key-discovery.md). `hai` is not a source name. Use independently trusted key evidence
and the [DNS guide](../rust/dns.md) for domain anchoring.

## Zero-Config Path

If you just want to sign and verify without manual config setup, use `quickstart(name, domain, ...)`:

```python
import jacs.simple as jacs
info = jacs.quickstart(name="config-agent", domain="config.example.com")
print(info.config_path, info.public_key_path, info.private_key_path)
```

```javascript
const jacs = require('@hai.ai/jacs/simple');
const info = await jacs.quickstart({
  name: 'config-agent',
  domain: 'config.example.com',
});
console.log(info.configPath, info.publicKeyPath, info.privateKeyPath);
```

```bash
jacs-compat quickstart --name config-agent --domain config.example.com
```

{{#include ../_snippets/quickstart-persistent-agent.md}}

## Minimal Configuration

Use `quickstart()` to create and sign a persistent config. A creation template
must include the schema's six required settings:

```json
{
  "$schema": "https://hai.ai/schemas/jacs.config.schema.json",
  "jacs_data_directory": "./jacs_data",
  "jacs_key_directory": "./jacs_keys",
  "jacs_agent_private_key_filename": "jacs.private.pem.enc",
  "jacs_agent_public_key_filename": "jacs.public.pem",
  "jacs_agent_key_algorithm": "pq2025",
  "jacs_default_storage": "fs"
}
```

This unsigned template does not load an existing identity. Existing-agent
configs also need the generated identity/version and valid config signature;
do not reconstruct them by editing this template.

## Signed-config integrity

Persistent agent configs are verified before JACS applies any config-controlled key path, storage backend, database URL, or network setting. A bad hash, signature, signer/identity mismatch, algorithm mismatch, unsafe key path, or invalid rotation journal stops the load; JACS does not continue with the tampered settings.

An unsigned file may be used as a template while creating a new identity. Loading an existing identity from an unsigned file is rejected by default. For a one-time, audited legacy migration only, set `JACS_ALLOW_UNSIGNED_AGENT_CONFIG=true`, load and immediately re-sign the config, then remove the variable. This compatibility path emits a `security_outcome` WARN event and increments `jacs_security_outcomes_total` with `source="config"`, `outcome="unverified"`, and `policy="permissive"`.

Config signatures prove integrity relative to the locally resolved signing key. They do not by themselves prove a real-world identity; deployments that need that guarantee must also pin or independently trust the agent key and protect the config/key directories from replacement.

## Complete Example Configuration

```json
{
  "$schema": "https://hai.ai/schemas/jacs.config.schema.json",
  "jacs_use_security": "false",
  "jacs_data_directory": "./jacs_data",
  "jacs_key_directory": "./jacs_keys",
  "jacs_agent_private_key_filename": "jacs.private.pem.enc",
  "jacs_agent_public_key_filename": "jacs.public.pem",
  "jacs_agent_key_algorithm": "pq2025",
  "jacs_default_storage": "fs",
  "observability": {
    "logs": {
      "enabled": true,
      "level": "info",
      "destination": {
        "type": "file",
        "path": "./logs"
      },
      "headers": {
        "Authorization": "Bearer token",
        "X-API-Key": "secret"
      }
    },
    "metrics": {
      "enabled": true,
      "destination": {
        "type": "prometheus",
        "endpoint": "http://localhost:9090/api/v1/write",
        "headers": {
          "Authorization": "Basic dXNlcjpwYXNz"
        }
      },
      "export_interval_seconds": 60,
      "headers": {
        "X-Service": "jacs"
      }
    },
    "tracing": {
      "enabled": true,
      "sampling": {
        "ratio": 0.1,
        "parent_based": true,
        "rate_limit": 100
      },
      "resource": {
        "service_name": "jacs",
        "service_version": "0.4.0",
        "environment": "production",
        "attributes": {
          "team": "platform",
          "region": "us-west-2"
        }
      }
    }
  }
}
```

## Observability Configuration

JACS supports comprehensive observability through configurable logging, metrics, and tracing. All observability features are optional and can be configured in the `jacs.config.json` file.

For the P2 compatibility/export WARN events and their `jacs_*_total` Prometheus counters (what to alert on and the likely fix), see [Failure Modes](../advanced/failure-modes.md#p2-compatibility-and-export-failures).

### Logs Configuration

Controls how JACS generates and outputs log messages.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `enabled` | boolean | Yes | Whether logging is enabled |
| `level` | string | Yes | Minimum log level: `trace`, `debug`, `info`, `warn`, `error` |
| `destination` | object | Yes | Where logs are sent (see destinations below) |
| `headers` | object | No | Additional headers for remote destinations |

#### Log Destinations

**File Logging**
```json
{
  "type": "file",
  "path": "./logs"
}
```
Writes logs to rotating files in the specified directory.

**Console Logging (stderr)**
```json
{
  "type": "stderr"
}
```
Outputs logs to standard error stream.

**OpenTelemetry Protocol (OTLP)**
```json
{
  "type": "otlp",
  "endpoint": "http://localhost:4317",
  "headers": {
    "Authorization": "Bearer token"
  }
}
```
Sends logs to an OTLP-compatible endpoint (like Jaeger, Grafana Cloud).

**Null (disabled)**
```json
{
  "type": "null"
}
```
Discards all log output.

### Metrics Configuration

Controls collection and export of application metrics.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `enabled` | boolean | Yes | Whether metrics collection is enabled |
| `destination` | object | Yes | Where metrics are exported (see destinations below) |
| `export_interval_seconds` | integer | No | How often to export metrics (default: 60) |
| `headers` | object | No | Additional headers for remote destinations |

#### Metrics Destinations

**Prometheus Remote Write**
```json
{
  "type": "prometheus",
  "endpoint": "http://localhost:9090/api/v1/write",
  "headers": {
    "Authorization": "Basic dXNlcjpwYXNz"
  }
}
```
Exports metrics in Prometheus format to a remote write endpoint.

**OpenTelemetry Protocol (OTLP)**
```json
{
  "type": "otlp",
  "endpoint": "http://localhost:4317",
  "headers": {
    "Authorization": "Bearer token"
  }
}
```
Exports metrics to an OTLP-compatible endpoint.

**File Export**
```json
{
  "type": "file",
  "path": "./metrics.txt"
}
```
Writes metrics to a local file.

**Console Output (stdout)**
```json
{
  "type": "stdout"
}
```
Prints metrics to standard output.

### Tracing Configuration

Controls distributed tracing for request flows.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `enabled` | boolean | Yes | Whether tracing is enabled |
| `sampling` | object | No | Sampling configuration (see below) |
| `resource` | object | No | Service identification (see below) |

#### Sampling Configuration

Controls which traces are collected to manage overhead.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `ratio` | number | 1.0 | Fraction of traces to sample (0.0-1.0) |
| `parent_based` | boolean | true | Whether to respect parent trace sampling decisions |
| `rate_limit` | integer | none | Maximum traces per second |

**Examples:**
- `"ratio": 1.0` - Sample all traces (100%)
- `"ratio": 0.1` - Sample 10% of traces
- `"ratio": 0.01` - Sample 1% of traces
- `"rate_limit": 10` - Maximum 10 traces per second

#### Resource Configuration

Identifies the service in distributed tracing systems.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `service_name` | string | Yes | Name of the service |
| `service_version` | string | No | Version of the service |
| `environment` | string | No | Environment (dev, staging, prod) |
| `attributes` | object | No | Custom key-value attributes |

## Authentication & Headers

For remote destinations (OTLP, Prometheus), you can specify authentication headers:

**Bearer Token Authentication:**
```json
"headers": {
  "Authorization": "Bearer your-token-here"
}
```

**Basic Authentication:**
```json
"headers": {
  "Authorization": "Basic dXNlcjpwYXNz"
}
```

**API Key Authentication:**
```json
"headers": {
  "X-API-Key": "your-api-key",
  "X-Auth-Token": "your-auth-token"
}
```

## Common Patterns

### Development Configuration
```json
"observability": {
  "logs": {
    "enabled": true,
    "level": "debug",
    "destination": { "type": "stderr" }
  },
  "metrics": {
    "enabled": true,
    "destination": { "type": "stdout" }
  }
}
```

### Production Configuration
```json
"observability": {
  "logs": {
    "enabled": true,
    "level": "info",
    "destination": {
      "type": "otlp",
      "endpoint": "https://logs.example.com:4317",
      "headers": {
        "Authorization": "Bearer prod-token"
      }
    }
  },
  "metrics": {
    "enabled": true,
    "destination": {
      "type": "prometheus",
      "endpoint": "https://metrics.example.com/api/v1/write"
    },
    "export_interval_seconds": 30
  },
  "tracing": {
    "enabled": true,
    "sampling": {
      "ratio": 0.05,
      "rate_limit": 100
    },
    "resource": {
      "service_name": "jacs",
      "service_version": "0.4.0",
      "environment": "production"
    }
  }
}
```

### File-based Configuration
```json
"observability": {
  "logs": {
    "enabled": true,
    "level": "info",
    "destination": {
      "type": "file",
      "path": "/var/log/jacs"
    }
  },
  "metrics": {
    "enabled": true,
    "destination": {
      "type": "file",
      "path": "/var/log/jacs/metrics.txt"
    },
    "export_interval_seconds": 60
  }
}
```

## Environment Variable Integration

The observability configuration works alongside JACS's core configuration system.

### Required Environment Variable

Only **one** environment variable is truly required (unless using the OS keychain):

- `JACS_PRIVATE_KEY_PASSWORD` - Password for encrypting/decrypting private keys (required for cryptographic operations, unless the password is stored in the OS keychain)

### Configuration-Based Settings

All other JACS settings are **configuration file fields** that have sensible defaults:

- `jacs_data_directory` - Where agent/document data is stored (default: `./jacs_data`)
- `jacs_key_directory` - Where cryptographic keys are stored (default: `./jacs_keys`)
- `jacs_agent_key_algorithm` - The agent's native signing algorithm (default: `pq2025`). New creation honors `pq2025`, opt-in RFC 10073 `mldsa87-ecdsa-p384-sha512` (current source; aliases `id-MLDSA87-ECDSA-P384-SHA512` / `MLDSA87-ECDSA-P384-SHA512`), `ed25519`, or the legacy input alias `ring-Ed25519`, then records the canonical value actually minted (`pq2025`, `mldsa87-ecdsa-p384-sha512`, or `ring-Ed25519`). Rotation preserves this value unless an identity explicitly upgrades (`ed25519` → `pq2025`/`mldsa87-ecdsa-p384-sha512`, `pq2025` → `mldsa87-ecdsa-p384-sha512`); downgrades from PQ or composite are rejected.
- `jacs_default_storage` - Storage backend (default: `fs`)
- `jacs_keychain_backend` - OS keychain backend for password storage (default: `"auto"`). See below.
- `jacs_use_security` / `JACS_ENABLE_FILESYSTEM_QUARANTINE` - Enable filesystem quarantine of executable files (default: `false`). The env var `JACS_USE_SECURITY` is deprecated; use `JACS_ENABLE_FILESYSTEM_QUARANTINE` instead.

### OS Keychain Configuration

The `jacs_keychain_backend` field controls whether JACS looks up the private key password from the OS credential store (macOS Keychain or Linux Secret Service):

```json
{
  "jacs_keychain_backend": "auto"
}
```

| Value | Description |
|-------|-------------|
| `"auto"` | Detect the platform default (macOS Keychain or Linux Secret Service). This is the default when the field is omitted. |
| `"macos-keychain"` | Explicitly use the macOS Keychain |
| `"linux-secret-service"` | Explicitly use the Linux D-Bus Secret Service (GNOME Keyring, KDE Wallet, KeePassXC) |
| `"disabled"` | Never consult the OS keychain. Recommended for CI, headless servers, and containers. |

You can also override via environment variable:

```bash
export JACS_KEYCHAIN_BACKEND=disabled  # skip keychain in CI
```

An explicit instance password takes precedence. Otherwise resolution checks the
password environment variable, the selected/legacy password file, then the
agent-specific OS keychain. The CLI rejects simultaneously configured explicit
environment and password-file sources. See the [CLI keychain commands](cli-commands.md#jacs-compat-keychain) for storing and managing passwords.

These can be overridden by environment variables if needed, but they are primarily configured through the `jacs.config.json` file.

The observability configuration is completely optional - JACS will work without any observability configuration.

### Unlocked Private Key

By default, an agent decrypts its private key for each signature and wipes it
right after that. `JACS_KEEP_KEY_UNLOCKED=true` or `1` lets the agents of a
process keep it in locked memory between signatures, which makes signing much
faster. Any other value forbids it, also where the code asks for it. There is no
configuration file field for it. See [Unlocked Key in Memory](../advanced/security.md#unlocked-key-in-memory).

## Storage Configuration

The `jacs_default_storage` field determines where JACS stores agent data, documents, and keys. This is a critical configuration that affects how your data is persisted and accessed.

### Available Storage Backends

| Backend | Value | Description | Use Case |
|---------|-------|-------------|----------|
| **Filesystem** | `"fs"` | Signed JSON documents on local disk | Default, development, single-node deployments |
| **Local Indexed SQLite** | `"rusqlite"` | Signed documents in SQLite with FTS search | Local search, bindings, MCP |
| **AWS S3** | `"aws"` | Amazon S3 object storage (requires the Rust `s3` feature) | Remote object storage |
| **Memory** | `"memory"` | In-memory object storage (non-persistent) | Testing, temporary data |
| **Web Local** | `"local"` | Browser local storage (WASM only) | Web applications |

For local indexed document search in JACS core, use `"rusqlite"`. Additional database backends such as PostgreSQL, DuckDB, Redb, and SurrealDB live in separate crates and are **not** core `jacs_default_storage` values.

### Backend-Specific Configuration

#### Filesystem Storage (`"fs"`)
```json
{
  "jacs_default_storage": "fs",
  "jacs_data_directory": "./jacs_data",
  "jacs_key_directory": "./jacs_keys"
}
```

**Requirements:** None - works out of the box
**Data location:** Local directories as specified in config
**Best for:** Development, local testing, single-machine deployments

#### Local Indexed SQLite (`"rusqlite"`)
```json
{
  "jacs_default_storage": "rusqlite",
  "jacs_data_directory": "./jacs_data",
  "jacs_key_directory": "./jacs_keys"
}
```

**Requirements:** Built with the default `sqlite` Cargo feature
**Database path:** `<jacs_data_directory>/jacs_documents.sqlite3`
**Best for:** Local full-text search, MCP/binding document operations, single-machine deployments that want indexed reads

#### AWS S3 Storage (`"aws"`)

AWS support is not compiled into the default JACS build. Enable it explicitly:

```bash
cargo add jacs --features s3
```

Without that feature, selecting `"aws"` fails with an actionable configuration
error instead of silently activating the cloud dependency stack.

```json
{
  "jacs_default_storage": "aws"
}
```

**Required Environment Variables:**
- `JACS_ENABLE_AWS_BUCKET_NAME` - S3 bucket name
- `AWS_ACCESS_KEY_ID` - AWS access key
- `AWS_SECRET_ACCESS_KEY` - AWS secret key
- `AWS_REGION` - AWS region (optional, defaults to us-east-1)

**Best for:** Production deployments, distributed systems, cloud-native applications

#### Memory Storage (`"memory"`)
```json
{
  "jacs_default_storage": "memory"
}
```

**Requirements:** None
**Data persistence:** None - data is lost when application stops
**Best for:** Unit testing, temporary operations, development scenarios

### Storage Behavior

- **Filesystem (`fs`)** stores signed documents as JSON files under `jacs_data/documents/`.
- **Rusqlite (`rusqlite`)** stores signed documents in `jacs_data/jacs_documents.sqlite3` and is the indexed `DocumentService` path used by bindings and MCP.
- **Agent files and keys** remain path-based assets under `jacs_data/` and `jacs_keys/`.
- **Observability data** (logs, metrics) can use separate storage via observability configuration.

- **Documents from others** with a signature that cannot be verified are kept apart and not listed.
  `JACS_STORE_UNVERIFIED_DOCUMENTS=true` stores them like all others. See
  [Storage Backends](../advanced/storage.md#documents-from-others).

### DocumentService Guarantees

- Every `DocumentService` read verifies the stored JACS document before returning it.
- Every `create()` and `update()` verifies the signed document before persisting it.
- If an update payload changes a signed JACS document without re-signing it, the write fails.
- Visibility changes create a new signed version instead of mutating metadata in place.

### Configuration Examples

**Development Setup (Filesystem)**
```json
{
  "jacs_default_storage": "fs",
  "jacs_data_directory": "./dev_data",
  "jacs_key_directory": "./dev_keys"
}
```

**Production Setup (AWS S3)**

Build the application with `jacs`'s `s3` feature before selecting this backend.

```json
{
  "jacs_default_storage": "aws"
}
```

With environment variables:
```bash
export JACS_ENABLE_AWS_BUCKET_NAME="my-jacs-production-bucket"
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_REGION="us-west-2"
```

### Security Considerations

- **AWS S3**: Ensure proper IAM permissions for bucket access
- **Rusqlite**: Protect the local database file with the same filesystem permissions you use for other signed artifacts
- **Filesystem**: Ensure proper file system permissions for data and key directories
- **Keys**: Regardless of storage backend, always set `JACS_PRIVATE_KEY_PASSWORD` for key encryption

### Migration Between Storage Backends

When changing storage backends, you'll need to:

1. Export existing data from the current backend
2. Update the `jacs_default_storage` configuration
3. Set any required environment variables for the new backend
4. Import data into the new backend

JACS doesn't automatically migrate data between storage backends - this must be done manually or via custom scripts.
