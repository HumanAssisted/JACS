# Config Schema

```txt
https://hai.ai/schemas/jacs.config.schema.json
```

Jacs Configuration File

| Abstract            | Extensible | Status         | Identifiable | Custom Properties | Additional Properties | Access Restrictions | Defined In                                                                              |
| :------------------ | :--------- | :------------- | :----------- | :---------------- | :-------------------- | :------------------ | :-------------------------------------------------------------------------------------- |
| Can be instantiated | No         | Unknown status | No           | Forbidden         | Allowed               | none                | [jacs.config.schema.json](../../schemas/jacs.config.schema.json "open original schema") |

## Config Type

`object` ([Config](jacs.md))

# Config Properties

| Property                                                                | Type      | Required | Nullable       | Defined by                                                                                                                                                |
| :---------------------------------------------------------------------- | :-------- | :------- | :------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [jacs\_use\_security](#jacs_use_security)                               | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_use_security.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_use_security")                             |
| [jacs\_data\_directory](#jacs_data_directory)                           | `string`  | Required | cannot be null | [Config](jacs-properties-jacs_data_directory.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_data_directory")                         |
| [jacs\_key\_directory](#jacs_key_directory)                             | `string`  | Required | cannot be null | [Config](jacs-properties-jacs_key_directory.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_key_directory")                           |
| [jacs\_agent\_private\_key\_filename](#jacs_agent_private_key_filename) | `string`  | Required | cannot be null | [Config](jacs-properties-jacs_agent_private_key_filename.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_private_key_filename") |
| [jacs\_agent\_public\_key\_filename](#jacs_agent_public_key_filename)   | `string`  | Required | cannot be null | [Config](jacs-properties-jacs_agent_public_key_filename.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_public_key_filename")   |
| [jacs\_agent\_key\_algorithm](#jacs_agent_key_algorithm)                | `string`  | Required | cannot be null | [Config](jacs-properties-jacs_agent_key_algorithm.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_key_algorithm")               |
| [jacs\_agent\_schema\_version](#jacs_agent_schema_version)              | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_agent_schema_version.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_schema_version")             |
| [jacs\_header\_schema\_version](#jacs_header_schema_version)            | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_header_schema_version.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_header_schema_version")           |
| [jacs\_signature\_schema\_version](#jacs_signature_schema_version)      | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_signature_schema_version.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_signature_schema_version")     |
| [jacs\_private\_key\_password](#jacs_private_key_password)              | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_private_key_password.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_private_key_password")             |
| [jacs\_default\_storage](#jacs_default_storage)                         | `string`  | Required | cannot be null | [Config](jacs-properties-jacs_default_storage.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_default_storage")                       |
| [jacs\_agent\_domain](#jacs_agent_domain)                               | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_agent_domain.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_domain")                             |
| [jacs\_dns\_validate](#jacs_dns_validate)                               | `boolean` | Optional | cannot be null | [Config](jacs-properties-jacs_dns_validate.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_dns_validate")                             |
| [jacs\_dns\_strict](#jacs_dns_strict)                                   | `boolean` | Optional | cannot be null | [Config](jacs-properties-jacs_dns_strict.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_dns_strict")                                 |
| [jacs\_dns\_required](#jacs_dns_required)                               | `boolean` | Optional | cannot be null | [Config](jacs-properties-jacs_dns_required.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_dns_required")                             |
| [agent\_email](#agent_email)                                            | `string`  | Optional | cannot be null | [Config](jacs-properties-agent_email.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/agent_email")                                         |
| [jacs\_keychain\_backend](#jacs_keychain_backend)                       | `string`  | Optional | cannot be null | [Config](jacs-properties-jacs_keychain_backend.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_keychain_backend")                     |
| [observability](#observability)                                         | `object`  | Optional | cannot be null | [Config](jacs-properties-observability.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/observability")                                     |

## jacs\_use\_security

use strict security features - false or 0 or 1 as string

`jacs_use_security`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_use_security.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_use_security")

### jacs\_use\_security Type

`string`

## jacs\_data\_directory

path to store documents and agents

`jacs_data_directory`

* is required

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_data_directory.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_data_directory")

### jacs\_data\_directory Type

`string`

## jacs\_key\_directory

path to store keys

`jacs_key_directory`

* is required

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_key_directory.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_key_directory")

### jacs\_key\_directory Type

`string`

## jacs\_agent\_private\_key\_filename

name of private key to use. Will include .enc if password is supplied.

`jacs_agent_private_key_filename`

* is required

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_agent_private_key_filename.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_private_key_filename")

### jacs\_agent\_private\_key\_filename Type

`string`

## jacs\_agent\_public\_key\_filename

name of public key

`jacs_agent_public_key_filename`

* is required

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_agent_public_key_filename.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_public_key_filename")

### jacs\_agent\_public\_key\_filename Type

`string`

## jacs\_agent\_key\_algorithm

algorithm to use for creating and using keys

`jacs_agent_key_algorithm`

* is required

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_agent_key_algorithm.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_key_algorithm")

### jacs\_agent\_key\_algorithm Type

`string`

### jacs\_agent\_key\_algorithm Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value                         | Explanation |
| :---------------------------- | :---------- |
| `"ring-Ed25519"`              |             |
| `"pq2025"`                    |             |
| `"es256"`                     |             |
| `"mldsa87-ecdsa-p384-sha512"` |             |

## jacs\_agent\_schema\_version

version number of the schema used to validate agent

`jacs_agent_schema_version`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_agent_schema_version.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_schema_version")

### jacs\_agent\_schema\_version Type

`string`

## jacs\_header\_schema\_version

version number of the schema used to validate headers

`jacs_header_schema_version`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_header_schema_version.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_header_schema_version")

### jacs\_header\_schema\_version Type

`string`

## jacs\_signature\_schema\_version

version number of the schema used to validate signature

`jacs_signature_schema_version`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_signature_schema_version.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_signature_schema_version")

### jacs\_signature\_schema\_version Type

`string`

## jacs\_private\_key\_password

DEPRECATED - DO NOT USE. Passwords in config files are a security risk. Use the JACS\_PRIVATE\_KEY\_PASSWORD environment variable instead. This field will trigger a security warning and be ignored.

`jacs_private_key_password`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_private_key_password.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_private_key_password")

### jacs\_private\_key\_password Type

`string`

## jacs\_default\_storage

default storage to use

`jacs_default_storage`

* is required

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_default_storage.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_default_storage")

### jacs\_default\_storage Type

`string`

### jacs\_default\_storage Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value         | Explanation |
| :------------ | :---------- |
| `"fs"`        |             |
| `"aws"`       |             |
| `"hai"`       |             |
| `"memory"`    |             |
| `"database"`  |             |
| `"sqlite"`    |             |
| `"rusqlite"`  |             |
| `"surrealdb"` |             |
| `"duckdb"`    |             |
| `"redb"`      |             |

## jacs\_agent\_domain

Optional domain used for DNSSEC-validated public key fingerprint (\_v1.agent.jacs.<domain>.)

`jacs_agent_domain`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_agent_domain.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_agent_domain")

### jacs\_agent\_domain Type

`string`

## jacs\_dns\_validate

If true, attempt DNS TXT fingerprint validation when a domain is present (default true if domain present).

`jacs_dns_validate`

* is optional

* Type: `boolean`

* cannot be null

* defined in: [Config](jacs-properties-jacs_dns_validate.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_dns_validate")

### jacs\_dns\_validate Type

`boolean`

## jacs\_dns\_strict

If true, require DNSSEC-validated TXT and disallow embedded fallback when validating.

`jacs_dns_strict`

* is optional

* Type: `boolean`

* cannot be null

* defined in: [Config](jacs-properties-jacs_dns_strict.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_dns_strict")

### jacs\_dns\_strict Type

`boolean`

## jacs\_dns\_required

If true, require a domain and DNS validation to be present; fail validation if missing.

`jacs_dns_required`

* is optional

* Type: `boolean`

* cannot be null

* defined in: [Config](jacs-properties-jacs_dns_required.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_dns_required")

### jacs\_dns\_required Type

`boolean`

## agent\_email

Cached @hai.ai email address for this agent, persisted after registration or first email status fetch.

`agent_email`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-agent_email.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/agent_email")

### agent\_email Type

`string`

### agent\_email Constraints

**email**: the string must be an email address, according to [RFC 5322, section 3.4.1](https://tools.ietf.org/html/rfc5322 "check the specification")

## jacs\_keychain\_backend

OS keychain backend for password storage. 'auto' detects the platform default. 'disabled' skips keychain entirely (recommended for CI/headless).

`jacs_keychain_backend`

* is optional

* Type: `string`

* cannot be null

* defined in: [Config](jacs-properties-jacs_keychain_backend.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/jacs_keychain_backend")

### jacs\_keychain\_backend Type

`string`

### jacs\_keychain\_backend Constraints

**enum**: the value of this property must be equal to one of the following values:

| Value                    | Explanation |
| :----------------------- | :---------- |
| `"auto"`                 |             |
| `"macos-keychain"`       |             |
| `"linux-secret-service"` |             |
| `"disabled"`             |             |

## observability

Observability configuration for logging, metrics, and tracing

`observability`

* is optional

* Type: `object` ([Details](jacs-properties-observability.md))

* cannot be null

* defined in: [Config](jacs-properties-observability.md "https://hai.ai/schemas/jacs.config.schema.json#/properties/observability")

### observability Type

`object` ([Details](jacs-properties-observability.md))
