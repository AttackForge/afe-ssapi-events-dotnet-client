# AGENTS.md

Reference .NET client for the AttackForge Enterprise Self-Service Events API. Customers clone it and
put their own integration code in `Notification()`, so keep it small, readable and easy to modify.
This repository is public: never commit API keys, tenant hostnames or event data.

## Commands

```sh
dotnet build
HOSTNAME="<tenant host>" EVENTS="vulnerability-created,vulnerability-updated" X_SSAPI_KEY="<key>" dotnet run
dotnet run --project tests
dotnet run --project tests -- -method "*Heartbeat*"
```

Needs the .NET 10 SDK. There is no linter.

The tests are an xunit v3 project, which is an executable: use `dotnet run`, because `dotnet test`
fails without further configuration. They start the client as a child process in a temporary
directory, against a mock of the Events API on localhost, so they need no tenant or API key. The
client always connects with `wss://`, so the tests create a throwaway certificate and point
`SSL_CERT_FILE` at it. .NET reads that variable on Linux only, so run the tests there.

The tests send made-up events to the real `Notification()`, so in a copy with integration code they
run that code too. The client gets only the environment variables the tests set, not those of the
shell. The event tests rely on `Notification()` printing the event.

`tests/StartupHook.cs` runs inside the client, before its `Main()`, in the tests that ask for it. It
shortens the times that the client waits, by setting static fields of `Program` by name.

Two tests wait for the 31 second heartbeat timeout, so the whole suite takes about 85 seconds. Leave
them out with `-method- "*GoesSilent*" -method- "*DuringAnOutage*"`.

## Configuration

All configuration is through environment variables:

| Variable | Required | Purpose |
| --- | --- | --- |
| `HOSTNAME` | yes | Tenant host, without a scheme. Some environments, such as containers, already set this to the machine name. |
| `EVENTS` | yes | Comma-separated event types to subscribe to |
| `X_SSAPI_KEY` | yes | API key, sent as the `X-SSAPI-KEY` header |
| `PORT` | no | Defaults to 443 |
| `FROM` | no | ISO 8601 timestamp to replay events from. Used only when `.replay_timestamp` cannot be opened. |

## How it works

The logic is in `Program.cs`; the other files at the root are the message types. The client has no
package dependencies. It speaks JSON-RPC 2.0 over a WebSocket to `/api/ss/events`:

- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from`. It
  exits with code 1 if the request fails or gets no response within 5 seconds. If the connection
  drops first, it reconnects and subscribes again.
- **Events:** messages with a `method` and no `id` are events, and go to
  `Notification(method, parameters)`.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31
  seconds without one, the client drops the connection, without a closing handshake, and reconnects.
- **Reconnect:** a dropped connection is replaced at once, or after 1 second if its subscription was
  not confirmed. A failed attempt is repeated after 1 second. An attempt that takes over 30 seconds,
  TLS and WebSocket handshakes included, has failed.
- **Replay:** each event's `params.timestamp` is written to `.replay_timestamp` in the working
  directory, and is sent as `from` on the next subscribe. Only the first 24 characters are kept, the
  length of `2024-01-01T00:00:00.000Z`. It is stored after `Notification()` returns, so an event
  can be delivered twice if the client stops in between. An event whose handler throws is replayed
  only if the client reconnects before a later event is stored. With neither a stored timestamp nor
  `FROM`, the client sends the time it started, and stores it when the first event arrives. The file is
  read only until the client has handled an event: after that it uses the timestamp it has in memory.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `Notification()`. The README tells
  customers to look for them.
- `Notification()` runs on the thread that reads the socket. Slow work in it blocks heartbeat
  replies. An exception it throws is caught and reported as `JSON parse error - ignoring message`.
- `SsApiEventParams` has properties for `timestamp`, `user` and `data`. Any other field of an event is
  kept in `OtherFields`.
- `ClientWebSocket` allows only one send at a time. Sending from integration code needs a lock shared
  with the existing sends.
- The root project excludes `tests/` through `DefaultItemExcludes`. Without that it would compile the
  tests into the client. The solution file leaves the test project out, so that building the client
  downloads no packages.
- Avoid adding dependencies to the client.
- `.replay_timestamp` is runtime state. Do not commit it. Deleting it changes where replay starts.
- When changing configuration, the .NET version or setup steps, update `README.md` too.
