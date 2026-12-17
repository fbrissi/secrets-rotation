# Architecture

This repository is a small Python package of AWS Secrets Manager rotation Lambdas, plus the Terraform modules that
deploy them. It follows Domain-Driven Design (DDD) with a strict, inward dependency rule: the domain models what a
rotation is, and the outer layers talk to AWS, third-party APIs, and the Lambda runtime.

## Layout

```text
src/secrets_rotation/
  domain/          rotation step enum, version stages, value objects, errors, ports (SecretStore, CredentialIssuer)
  application/     RotateSecret use case: the four Secrets Manager steps over the domain ports
  infrastructure/  adapters: aws (Secrets Manager store, IAM access keys), cloudflare (token API over urllib),
                   postgres (alternating users over a standard-library protocol client), random value generator
  interfaces/      Lambda entrypoints: map the rotation event to the use case, nothing else
  composition/     one composition root per rotator: wires the concrete adapters from environment configuration
tests/
  unit/{domain,application,infrastructure,interfaces,composition}/
  architecture/    enforces the dependency rule
terraform/
  rotator/         packages and deploys one rotator with a least-privilege role
  bootstrap/       Terraform backend bootstrap (other repositories reference this path by git ref)
```

The Terraform paths are stable: other repositories reference `terraform/rotator` and `terraform/bootstrap` by git
ref, so never move or rename them. `terraform/rotator` packages `src/secrets_rotation` and points the Lambda handler at
the composition root of the selected rotator.

## Dependency rule

```mermaid
flowchart TD
    C[composition] --> N[interfaces]
    C --> I[infrastructure]
    C --> A[application]
    N --> A
    A --> D[domain]
    I --> D
    I --> E[AWS APIs, third-party APIs]
```

- **Domain** depends on the Python standard library only. No boto3, no HTTP client, no environment variables, no
  logging configuration.
- **Application** depends on the domain only. It never imports infrastructure, interfaces, composition, or boto3.
- **Infrastructure** implements domain ports. It may import the domain, never application, interfaces, or
  composition.
- **Interfaces** stay thin: they parse the Lambda event into domain inputs, call the use case, and return. They never
  import infrastructure or composition, and hold no rotation logic.
- **Composition** is the only place that builds concrete adapters. Each rotator has exactly one composition root,
  which reads its environment configuration, builds the adapters, builds the use case, and exposes the Lambda handler.

The rule is enforced twice: the import-linter contracts in `pyproject.toml` (`PYTHONPATH=src lint-imports`) and the
architecture test under `tests/architecture/`, which also asserts that every domain import is in
`sys.stdlib_module_names`.

## Layers

### Domain

The domain owns what a rotation means, independent of AWS:

- The rotation step enum (`createSecret`, `setSecret`, `testSecret`, `finishSecret`) and the version stages
  (`AWSCURRENT`, `AWSPENDING`, `AWSPREVIOUS`).
- Value objects: the secret identifier, the client request token (version id), the secret value as a JSON object, and
  the secret metadata (rotation enabled, version ids to stages). They validate on construction.
- Errors: a rotation error that must fail the step (Secrets Manager retries and keeps `AWSCURRENT`) and the specific
  invariants it covers (unknown step, rotation disabled, version not pending, value not a JSON object).
- Ports, as `typing.Protocol` classes:
  - `SecretStore`: describe a secret, read a value by stage or version, put a pending value, move a stage, and put
    a value directly as current on a secret a rotation keeps in sync (a per-user secret) without rotating it.
  - `CredentialIssuer`: what each rotator does to the external system: create the new credential from the current
    value, apply it, prove it works, and clean up after promotion.
  - `ValueGenerator`: a source of new random values (Secrets Manager `GetRandomPassword` in production).

Invariants live here, close to the model: a pending version is promoted only after its test passes, keys a rotator
does not own are kept, and a version already `AWSCURRENT` is a no-op.

### Application

`RotateSecret` is the single use case. It receives a domain request (secret id, token, step), loads the metadata
through `SecretStore`, checks the invariants, and runs the step:

1. `createSecret`: return when the pending version exists; otherwise ask the `CredentialIssuer` for a new value from
   the current one and store it as `AWSPENDING`.
2. `setSecret`: apply the pending value through the `CredentialIssuer` when creating it did not already.
3. `testSecret`: prove the pending value works through the `CredentialIssuer`.
4. `finishSecret`: move `AWSCURRENT` to the pending version, then let the `CredentialIssuer` clean up the previous
   credential.

It contains no boto3 call, no HTTP request, no environment access, and no Lambda event shape.

### Infrastructure

Adapters for concrete systems, each implementing a domain port:

- `aws`: the Secrets Manager `SecretStore` and the IAM access key `CredentialIssuer` (with an STS check), over boto3
  clients passed in by the composition root.
- `cloudflare`: the API token `CredentialIssuer`, over `urllib.request` with an injectable opener for tests.
- `postgres`: the alternating-users `CredentialIssuer`, over a minimal PostgreSQL protocol client (TLS, SCRAM-SHA-256,
  simple queries) built on `socket` and `ssl`, with an injectable socket factory and TLS wrapper for tests. Errors
  keep the SQLSTATE only, since a server message can echo a statement.
- `random_value`: the generator `CredentialIssuer` that regenerates selected keys.

Adapters translate upstream failures into domain errors. They keep only the upstream error code and message, never
a request or response body that can carry a credential.

### Interfaces

One Lambda entrypoint module maps the Secrets Manager rotation event (`SecretId`, `ClientRequestToken`, `Step`) to the
use case request and calls it. Unknown or malformed events fail with a domain error. Nothing else belongs here.

### Composition

`composition/<rotator>.py` per rotator (`random_value`, `iam_access_key`, `cloudflare_token`,
`postgres_alternating_users`). It reads its
configuration from the environment (for example the keys to regenerate, or the minter secret id), builds the boto3
clients and adapters, and exposes `lambda_handler`. Tests build the use case with fakes instead and never import a
composition root with real clients.

## Secret handling

- No secret value is ever logged, raised in an exception message, or returned from a handler. Log the secret id, the
  step, and the version id only.
- Errors from AWS or third-party APIs keep only the error code and message, never a body or header.
- Tests prove it: for every rotator and step, a test runs the flow with a sentinel secret value and asserts that the
  sentinel appears in no log record (`caplog`), no exception message or `repr`, and no handler return value,
  including the failure paths.

## Errors

- Domain errors represent violated rotation invariants and fail the step, so Secrets Manager retries and
  `AWSCURRENT` stays in place.
- Infrastructure errors are translated into domain errors before they cross inward.
- The interface lets the error propagate to the Lambda runtime (a failed invocation is how a rotation step reports
  failure); it adds no secret value on the way.

## Testing strategy

Tests follow the layers:

- `tests/unit/domain`: value objects, enums, errors, and invariants, with no fakes needed.
- `tests/unit/application`: `RotateSecret` with in-memory `SecretStore` and `CredentialIssuer` fakes, covering every
  step, every invariant, idempotent re-runs, and every port failure.
- `tests/unit/infrastructure`: each adapter against stubbed boto3 clients (`botocore.stub.Stubber`) or a fake
  `urllib` opener, covering success, malformed upstream responses, upstream errors, and configuration errors.
- `tests/unit/interfaces`: event mapping and malformed events.
- `tests/unit/composition`: each composition root end to end over fake clients, its environment configuration,
  and the secret-leak tests (every rotator and step, success and failure paths).
- `tests/architecture`: the dependency rule.
- `tests/integration`: adapters against a real system (PostgreSQL 18 in a throwaway container), skipped unless their
  environment variables are set; never part of the coverage gate.

Unit tests never call real AWS or third-party APIs; the PostgreSQL unit tests run against an in-memory server that
speaks the protocol and checks SCRAM verifiers. Statement and branch coverage stay at 95% or higher
(`[tool.coverage.report] fail_under` in `pyproject.toml`, `branch = true`).

## Runtime

Python 3.13. Runtime dependencies are the standard library plus the boto3 that the Lambda runtime provides; nothing
is vendored into the package. Development tools are pinned in the `dev` dependency group of `pyproject.toml`.

## Public repository

The repository is public. Code, tests, fixtures, and docs contain no account IDs, real secret names or ARNs, tokens,
or company internals. Use placeholders such as `123456789012` and `example/secret`.
