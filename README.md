# 🦾 machbarkeit-backend

[![MegaLinter](https://github.com/diz-unimr/machbarkeit-backend/actions/workflows/mega-linter.yml/badge.svg)](https://github.com/diz-unimr/machbarkeit-backend/actions/workflows/mega-linter.yml)
[![build](https://github.com/diz-unimr/machbarkeit-backend/actions/workflows/build.yaml/badge.svg)](https://github.com/diz-unimr/machbarkeit-backend/actions/workflows/build.yaml)
[![docker](https://github.com/diz-unimr/machbarkeit-backend/actions/workflows/release.yaml/badge.svg)](https://github.com/diz-unimr/machbarkeit-backend/actions/workflows/release.yaml)
[![codecov](https://codecov.io/gh/diz-unimr/machbarkeit-backend/graph/badge.svg?token=Izcyq8RwyX)](https://codecov.io/gh/diz-unimr/machbarkeit-backend)


> Backend service for the Machbarkeit Web App

This service implements the Backend for frontend (BFF) pattern. It serves as dedicated backend for the Machbarkeit Web
app in order to provide:

- Ontology data via the MDR service (configured)
- (Asynchronous) Feasibility request execution

## Ontology

Ontology data is proxied through the MDR service (see API)

## Feasibility requests

Feasibility request handling is done asynchronously.<br/>
Clients can send feasibility requests via the API endpoint `/feasibility/request` (see API below). If accepted (202),
the backend provides the result url in the `Location`-Header of the response.

This url can then be polled for the feasibility result which will return a 404 response if the result is not yet
available (poll again!) or the actual result otherwise.

### Broker scenario

This supports request execution against data repositories in protected networks that are not directly accessible from
the backend.<br />
In this scenario the backend serves as a broker that delegates incoming requests from the frontend. A request execution
service (see [machbarkeit-query](https://github.com/diz-unimr/machbarkeit-query)) connected via websocket can execute
the request against a data repository and send the feasibility result back to the broker (i.e. the backend).
The persisted request is then updated with the result data and can be obtained by the frontend with a request to
`/feasibility/request/{id}`.

**Example deployment:**

![machbarkeit broker / query scenario](img/machbarkeit_architecture_backend.svg)

### Format

Feasibility requests are represented in the
[structured query](https://github.com/num-codex/codex-structured-query/blob/main/structured-query/documentation/2021_01_29StructeredQueriesDocumentation(Draft).md)
format which is also used by the [FLARE](https://github.com/medizininformatik-initiative/flare/blob/main/docs/api.md)
service.

## Backend API

> [!NOTE]
> Endpoints are protected via OIDC. Authentication is supported via Authorization Code flow (see `/login`) or Bearer
> token with an Access token obtained from the Identity Provider (confidential client).

Protected endpoints can be accessed with a **Session cookie** (public clients) or **Bearer token** (confidential)

**OpenAPI**

A copy of the current OpenAPI Specification is available at [docs/openapi.json](docs/openapi.json) and can be obtained
at runtime at `/api-docs/openapi.json` or interactively at `/swagger-ui`.

### Authentication

<details>
 <summary><code>GET</code> <code><b>/login</b></code> <code>(Login to obtain a session cookie)</code></summary>

#### Responses

| Status | Description                       | Header                                       |
|--------|-----------------------------------|----------------------------------------------|
| `200`  | Already logged in                 |                                              |
| `307`  | Redirect to authentication server | _On success:_ `Set-Cookie: {session cookie}` |

</details>

------------------------------------------------------------------------------------------

### Feasibility

<details>
 <summary><code>POST</code> <code><b>/feasibility/request</b></code> <code>(Create a feasibility request)</code></summary>

#### Request Body

* **Required:** `true`
* **Content-Type:** `application/sq+json`
* **Schema:** [`StructuredQuery`](#structuredquery)

#### Responses

| Status | Description                                            | Headers                                                | Content-Type       | Schema                                      |
|:-------|:-------------------------------------------------------|:-------------------------------------------------------|:-------------------|:--------------------------------------------|
| `203`  | Request accepted. See Location header for result       | `Location` (`string`): Result endpoint for the request | `application/json` | [`FeasibilityRequest`](#feasibilityrequest) |
| `503`  | No feasibility service subscribed to execute the query | -                                                      | `text/plain`       | `string`                                    |

⚠️ The actual feasibility result can be obtained by polling the endpoint returned by the `Location`-Header. Currently,
requests are not accepted if no execution service is connected via websocket.

</details>

<details>
 <summary><code>GET</code> <code><b>/feasibility/request/{id}</b></code> <code>(Get a feasibility result by id)</code></summary>

Request execution is asynchronous. If the result isn't available yet, this will return a `404`.
All other responses are returned as is from the feasibility request execution service.

#### Path Parameters

| Name | Type     | Format | Required | Description |
|:-----|:---------|:-------|:---------|:------------|
| `id` | `string` | `uuid` | Yes      | -           |

#### Responses

| Status | Description                            | Content-Type       | Schema                                      |
|:-------|:---------------------------------------|:-------------------|:--------------------------------------------|
| `200`  | Ok                                     | `application/json` | [`FeasibilityRequest`](#feasibilityrequest) |
| `404`  | Not Found. Result is not available yet | -                  | -                                           |
| `500`  | Internal Server Error                  | `text/plain`       | `string`                                    |
| `503`  | Service Unavailable                    | `text/plain`       | `string`                                    |
| `504`  | Gateway Timeout                        | `text/plain`       | `string`                                    |

</details>

<details>
 <summary><code>GET</code> <code><b>/feasibility/request</b></code> <code>(Get all feasibility requests by user)</code></summary>

##### Responses

| Status | Description  | Content-Type       | Schema                                             |
|:-------|:-------------|:-------------------|:---------------------------------------------------|
| `200`  | Ok           | `application/json` | Array of [`FeasibilityResult`](#feasibilityresult) |
| `401`  | Unauthorized | `text/plain`       | `string`                                           |

</details>

**Feasibility request templates**

<details>
 <summary><code>POST</code> <code><b>/feasibility/template</b></code> <code>(Create a request template)</code></summary>

#### Request Body

* **Required:** `true`
* **Content-Type:** `application/sq+json`
* **Schema:** [`StructuredQuery`](#structuredquery)

#### Responses

| Status | Description                            | Content-Type       | Schema                                        |
|:-------|:---------------------------------------|:-------------------|:----------------------------------------------|
| `201`  | Template created                       | `application/json` | [`FeasibilityTemplate`](#feasibilitytemplate) |
| `409`  | Template with that name already exists | `text/plain`       | `string`                                      |

</details>

<details>
 <summary><code>PUT</code> <code><b>/feasibility/template/{id}</b></code> <code>(Update a Feasibility template by id)</code></summary>

#### Path Parameters

| Name | Type     | Format | Required | Description |
|:-----|:---------|:-------|:---------|:------------|
| `id` | `string` | `uuid` | Yes      | -           |

#### Request Body

* **Required:** `true`
* **Content-Type:** `application/sq+json`
* **Schema:** [`StructuredQuery`](#structuredquery)

#### Responses

| Status | Description      | Content-Type       | Schema                                        |
|:-------|:-----------------|:-------------------|:----------------------------------------------|
| `200`  | Template updated | `application/json` | [`FeasibilityTemplate`](#feasibilitytemplate) |
| `404`  | Not Found        | -                  | -                                             |

</details>

<details>
<summary><code>DELETE</code> <code><b>/feasibility/template/{id}</b></code> <code>(Delete a Feasibility template by id)</code></summary>

#### Path Parameters

| Name | Type     | Format | Required | Description |
|:-----|:---------|:-------|:---------|:------------|
| `id` | `string` | `uuid` | Yes      | -           |

#### Responses

| Status | Description | Content-Type | Schema |
|:-------|:------------|:-------------|:-------|
| `200`  | Ok          | -            | -      |
| `404`  | Not Found   | -            | -      |

</details>

<details>
<summary><code>GET</code> <code><b>/feasibility/template</b></code> <code>(Get Feasibility templates for a user)</code></summary>

#### Responses

| Status | Description | Content-Type       | Schema                                                 |
|:-------|:------------|:-------------------|:-------------------------------------------------------|
| `200`  | Ok          | `application/json` | Array of [`FeasibilityTemplate`](#feasibilitytemplate) |

</details>

**Feasibility websocket (wss)**

<summary><code><b>/feasibility/ws</b></code> <code>(Subscribe to incoming feasibility requests)</code></summary>

### Schemas

#### `FeasibilityRequest`

| Property          | Type                                  | Format      | Required | Constraints / Notes    |
|:------------------|:--------------------------------------|:------------|:---------|:-----------------------|
| `id`              | `string`                              | `uuid`      | Yes      | -                      |
| `date`            | `string`                              | `date-time` | Yes      | -                      |
| `name`            | `string \| null`                      | -           | No       | Nullable               |
| `query`           | [`StructuredQuery`](#structuredquery) | -           | Yes      | -                      |
| `status`          | [`QueryState`](#querystate)           | -           | Yes      | -                      |
| `result_body`     | `string \| null`                      | -           | No       | Nullable               |
| `result_code`     | `integer \| null`                     | `int32`     | No       | Nullable, `minimum: 0` |
| `result_duration` | `integer \| null`                     | `int64`     | No       | Nullable               |

#### `FeasibilityResult`

| Property   | Type                                  | Format      | Required | Constraints / Notes |
|:-----------|:--------------------------------------|:------------|:---------|:--------------------|
| `id`       | `string`                              | `uuid`      | Yes      | -                   |
| `date`     | `string`                              | `date-time` | Yes      | -                   |
| `duration` | `integer`                             | `int64`     | Yes      | -                   |
| `name`     | `string \| null`                      | -           | No       | Nullable            |
| `query`    | [`StructuredQuery`](#structuredquery) | -           | Yes      | -                   |
| `result`   | `integer \| null`                     | `int64`     | Yes      | -                   |
| `status`   | [`ResultState`](#resultstate)         | -           | Yes      | -                   |

#### `FeasibilityTemplate`

| Property       | Type                                  | Format      | Required | Constraints / Notes |
|:---------------|:--------------------------------------|:------------|:---------|:--------------------|
| `id`           | `string`                              | `uuid`      | Yes      | -                   |
| `created`      | `string`                              | `date-time` | Yes      | -                   |
| `last_updated` | `string`                              | `date-time` | Yes      | -                   |
| `name`         | `string`                              | -           | Yes      | -                   |
| `query`        | [`StructuredQuery`](#structuredquery) | -           | Yes      | -                   |

#### `QueryState`

* **Type:** `string`
* **Allowed values:** `"pending"`, `"completed"`

#### `ResultState`

* **Type:** `string`
* **Allowed values:** `"pending"`, `"completed"`, `"error"`

#### `StructuredQuery`

* **Type:** JSON Object in the Structured Query format (`application/sq+json`).

------------------------------------------------------------------------------------------

### Metadata repository (MDR) API

> [!IMPORTANT]
> Authentication required

See [mdr-service REST API](https://github.com/diz-unimr/mdr-service?tab=readme-ov-file#rest-endpoints)

## Configuration properties

Application properties are read from a properties file ([app.yaml](./app.yaml)) with default values.

| Name                      | Default                 | Description                                                        |
|---------------------------|-------------------------|--------------------------------------------------------------------|
| `log_level`               | info                    | Log level (error,warn,info,debug,trace)                            |
| `base_url`                | <http://localhost:3000> | Base url of the backend (i.e. _this_ service)                      |
| `auth.oidc.client_id`     |                         | OIDC Client id                                                     |
| `auth.oidc.client_secret` |                         | OIDC Client secret                                                 |
| `auth.oidc.issuer_url`    |                         | OIDC Issuer url                                                    |
| `cors.allow_origin`       |                         | Sets the _Access-Control-Allow-Origin_ header for CORS requests    |
| `session.lifetime`        | 86400 _(1 day)_         | Sets the session cookie's _Max-Age_ property                       |
| `session.cross_domain`    | false                   | Enable / disable Cross domain cookies                              |
| `mdr.endpoint`            |                         | Endpoint of the MDR service for the `/mdr` endpoints (see MDR API) |

### Environment variables

Override configuration properties by providing environment variables with their respective property names. Replace `.`
with double underscore (`__`).

## Example deployment

Docker compose:

```yaml
backend:
image: ghcr.io/diz-unimr/machbarkeit-backend:1.4.0
environment:
  LOG_LEVEL: debug
  BASE_URL: http://localhost:3000
  AUTH__OIDC__ISSUER_URL: https://idp/auth/realms/Machbarkeit
  AUTH__OIDC__CLIENT_ID: machbarkeit
  AUTH__OIDC__CLIENT_SECRET: ${CLIENT_SECRET}
  CORS__ALLOW_ORIGIN: https://other-host.local,https://yet-another-host.local
  SESSION_LIFETIME: 3600 # 1 hour
  SESSION__CROSS_DOMAIN: true
  MDR__ENDPOINT: https://mdr-service
ports:
  - "3000:3000"
```

## License

[AGPL-3.0](https://www.gnu.org/licenses/agpl-3.0.en.html)
