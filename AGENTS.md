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
shortens the times that the client waits, by setting static fields of `Program` by name, and makes
`Notification()` slow to fail on one event.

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
| `FROM` | no | ISO 8601 timestamp to replay events from. Used for each event type without a valid timestamp in `.replay_timestamp`. |

## How it works

The logic is in `Program.cs`; the other files at the root are the message types and `Replay.cs`, the
replay position of an event type. The client has no package dependencies. It speaks JSON-RPC 2.0 over a
WebSocket to `/api/ss/events`:

- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from` for each
  different replay position, with the event types that have it. It exits with code 1 if a request fails
  or gets no response within 5 seconds. If the connection drops first, it reconnects and subscribes
  again. While connected it subscribes again every hour, because the server stops sending an event type
  when access to it is lost, and does not start again by itself. A failure then is only printed.
- **Events:** messages with a `method` and no `id` are events. They are handled one at a time, in the
  order they arrive, on a thread of their own, which passes them to `Notification(method, parameters)`.
  If it throws, the error is printed and the next event is handled.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31
  seconds without one, the client drops the connection, without a closing handshake, and reconnects.
- **Reconnect:** a dropped connection is replaced at once, or after 1 second if its subscription was
  not confirmed. A failed attempt is repeated after 1 second. An attempt that takes over 30 seconds,
  TLS and WebSocket handshakes included, has failed.
- **Replay:** each event type has a replay position of its own. With one for all, the other types would
  move it on while the server is not sending a type, and what was missed of that type would be lost. The
  server replays only events later than `from`, and can publish an event after another with a later
  timestamp. So once `Notification()` returns, the replay position becomes ten minutes before the
  event's `params.timestamp`, unless that would move it back, and is sent as `from` on the next
  subscribe. An event that is not later than the position first moves it to 1 ms before that event.
  Events already handled are then sent again: the client skips those it remembers, which are the ones
  later than the position. It recognises them by a hash of the method and the whole of `params`, so an
  event is handled again if the user's access to its fields has changed. That is deliberate: matching on
  the timestamp and record ID could drop one of two changes made in the same millisecond. An event whose
  handler throws is not remembered, and is handled again if a later replay includes it.
- **Stored position:** `.replay_timestamp` in the working directory holds a line with the position and
  name of each event type, then one with the time, hash and event type of each remembered event,
  separated by tabs. It is read only when the client starts. A file with only a timestamp, as earlier
  versions wrote, is valid and applies to every event type. The file is overwritten in place, never
  emptied first, so a failed write keeps the positions it holds. An event type with no valid stored
  position is replayed from `FROM` or else the time the client started, which is stored when the first
  event arrives.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `Notification()`. The README tells
  customers to look for them.
- `Notification()` does not run on the thread that reads the socket, so that heartbeats are answered
  while it works. Events received in the meantime wait in memory, without a limit.
- `SsApiEventParams` has properties for `timestamp`, `user` and `data`. Any other field of an event is
  kept in `OtherFields`.
- `ClientWebSocket` allows only one send at a time. Send through `Send()`, which holds a lock for it.
- The root project excludes `tests/` through `DefaultItemExcludes`. Without that it would compile the
  tests into the client. The solution file leaves the test project out, so that building the client
  downloads no packages.
- Avoid adding dependencies to the client.
- `.replay_timestamp` is runtime state. Do not commit it. Deleting it changes where replay starts.
- When changing configuration, the .NET version or setup steps, update `README.md` too.
