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
sets static fields of `Program` by name, to shorten the times that the client waits, and makes
`Notification()` wait or fail on the events that a test marks. Fields that a test sets cannot be
`readonly`. One test limits the file size of the client with `prlimit`, from util-linux.

The whole suite takes about two minutes, most of it spent waiting for the client to reconnect. Each test
has its own server and directory, so several runs with different `-method` filters can go side by side.

## Configuration

All configuration is through environment variables:

| Variable | Required | Purpose |
| --- | --- | --- |
| `HOSTNAME` | yes | Tenant host, without a scheme. Some environments, such as containers, already set this to the machine name. |
| `EVENTS` | yes | Comma-separated event types to subscribe to |
| `X_SSAPI_KEY` | yes | API key, sent as the `X-SSAPI-KEY` header |
| `PORT` | no | Defaults to 443 |
| `FROM` | no | ISO 8601 timestamp to replay events from. Without a time zone it is UTC. Used as the client starts, for each event type without a valid position in `.replay_timestamp`. |

## How it works

The logic is in `Program.cs`. `Connection.cs` holds the state of one connection and `Replay.cs` that of one
event type; the other files at the root are the message types. The client has no package dependencies. It
speaks JSON-RPC 2.0 over a WebSocket to `/api/ss/events`:

- **Subscribe:** once connected, the client sends a `subscribe` request with `events` and `from` for each
  different replay position, with the event types that have it. A request refused with `-32603`, `-32000`
  or `-32001` is sent again on the same connection, after 1 second and then twice as long after each
  further refusal, up to 1 minute. Without an answer in 30 seconds, the client sends a ping.
  The answer can be waiting behind the events that the server sent before it, and the reply to the ping then
  waits behind the answer. If the reply arrives and the answer has not, the client drops the connection and
  reconnects. The reply has no time limit: when nothing arrives, the heartbeat timeout ends the connection.
  `ClientWebSocket` cannot send a WebSocket ping, so this is a request for a method, `ping`, that the server does
  not have. The server replies to it at once, with an error.
  Any other error means that the request itself is wrong, so the client exits with code 1, once it
  has handled the events it received.
- **Order of the requests:** the server sends the replay of the first request by itself, then those of the
  others merged in the order of their timestamps, so events keep their order within a type but not always
  between types. The type of an event that `Notification()` failed to handle twice gets a request of its
  own at the end until the event succeeds, because it can depend on one of another type. After each
  further failure, another of the other requests goes first, so that each is replayed before the event.
  One failure can be temporary, and does not change the order.
- **Events:** messages with a `method` and no `id` are events. Each connection has a thread that passes them
  to `Notification(method, parameters)`, one at a time and in the order they arrive. It starts once every
  request is answered, and a refusal counts as an answer. The client reconnects only when this thread has
  handled the events it received, because they decide where the replay starts.
- **Waiting events:** while 1000 events wait for `Notification()`, the client reads nothing more, heartbeats
  included, so that a long replay does not use up the memory. If it takes none of them for as long as the
  heartbeat timeout, the connection drops, and the replay after the reconnect has the events that were not
  read. As after any lost connection, that leaves out one published over ten minutes late. The limit does not
  apply before every request is answered: no event is handled until then, and an answer can come after events.
- **Failed events:** if `Notification()` throws, the client drops the connection, handles none of the events
  after that one, and reconnects, so the event is replayed until it succeeds. The wait is 1 second, and
  doubles with each further failure of the same event, up to 1 minute. An event that does not fit
  `SsApiEventParams` is logged and skipped instead, because it would fail in the same way each time. Half of a
  surrogate pair, left where text was cut off in the middle of an emoji, is replaced with `U+FFFD` for the same
  reason: any code that reads or prints that text would throw. The server does not replay an event without a
  valid timestamp, so one that waits behind a failed event is still handled, and one that fails is skipped.
- **Heartbeat:** the server sends `heartbeat` requests, which the client must answer. After 31 seconds in
  which nothing arrives, the client drops the connection, without a closing handshake, and reconnects. Any
  data counts, also a part of a message, because a heartbeat waits behind the events that the server sent
  before it, and a large one can take longer than that. The server closes a connection that has not replied by
  the time its next heartbeat is due. The client cannot see that a heartbeat is waiting, so 10 seconds after
  each reply it sends another one that no heartbeat asked for, with a null `id`. The server takes a reply with
  any `id`.
- **Reconnect:** a dropped connection is replaced after 1 second. The wait doubles, up to 1 minute, with each
  connection in a row that fails or ends before every request is answered. An attempt that takes over 30
  seconds, TLS and WebSocket handshakes included, has failed. After a `401` the wait is 5 minutes, because
  the server also sends that when it could not read the key. After a `403` or close code `1008` the client
  exits with code 1, once it has handled the events it received: the cause has to be fixed first. The client
  also reconnects every hour, because the server stops sending an event type when access to it is lost, and
  does not start again by itself. Subscribing again on the open connection would not end a replay under way.
- **Replay:** each event type has a replay position of its own. With one for all, the other types would
  move it on while the server is not sending a type, and what was missed of that type would be lost. The
  server replays only events later than `from`, and can publish an event after another with a later
  timestamp. So once `Notification()` returns, the position becomes ten minutes before the event's
  `params.timestamp`, or before the present time if that is earlier, unless that would move it back. An
  event that is not later than the position moves it to 1 ms before that event until it is handled. When it
  is the first of its type, the position moves to ten minutes before it, but not to before `FROM` unless the
  event itself is earlier, and goes on from there. New events cannot move the position past the rest of a
  replay, because the server holds them back until it has sent all of the replay.
- **Handled events:** those are then sent again, so the client skips the ones it remembers: the last 1000 of
  the type, and any later than the position. It recognises them by a hash of the method and the whole of
  `params`, so an event is handled again if the user's access to its fields has changed. That is deliberate:
  matching on the timestamp and record ID could drop one of two changes made in the same millisecond.
- **Stored position:** `.replay_timestamp` in the working directory holds a line with the position and
  name of each event type, then one with the time, hash and event type of each remembered event later than
  its position, separated by spaces. It is read only when the client starts. A file with only a timestamp,
  as earlier versions wrote, is valid and applies to every event type. A position later than the present
  time is limited to it, unless the file has a handled event of the type: the clock of the client is then
  behind. The file is overwritten in place, never emptied first, so a failed write keeps the positions it
  holds. It is written after each event, but with more than 100 remembered events in it and others waiting, only
  once 1% as many have been handled, because each write takes longer the more it holds. If the client is killed
  in between, those are handled again. An event type with no valid stored position is replayed from `FROM`, or
  else from ten minutes before the client started, which is stored when the first event arrives.

## Conventions

- Keep the `ENTER YOUR INTEGRATION CODE HERE` comments in `Notification()`. The README tells
  customers to look for them.
- `Notification()` does not run on the thread that reads the socket, so that heartbeats are answered
  while it works. Up to 1000 of the events received in the meantime wait in memory. It is synchronous: the
  client cannot see an exception from `async void` code, and would count the event as handled.
- `replays` and `failures` have no lock: only the event thread uses them while it runs, and the main thread
  waits for it to end before it subscribes again.
- `SsApiEventParams` has properties for `timestamp`, `user` and `data`. Any other field of an event is
  kept in `OtherFields`.
- `ClientWebSocket` allows only one send at a time. Send through `Send()`, which holds a lock for it.
- The root project excludes `tests/` through `DefaultItemExcludes`. Without that it would compile the
  tests into the client. The solution file leaves the test project out, so that building the client
  downloads no packages.
- Avoid adding dependencies to the client.
- `.replay_timestamp` is runtime state. Do not commit it. Deleting it changes where replay starts.
- When changing configuration, the .NET version or setup steps, update `README.md` too.
