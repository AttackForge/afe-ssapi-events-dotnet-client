using System;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace com.attackforge
{
    class Program
    {
        // Covers the TLS and WebSocket handshakes too, which a server or proxy may never complete
        static TimeSpan connectTimeout = TimeSpan.FromSeconds(30);

        // The server answers without waiting for a replay to end, so a long one does not use up this time
        static TimeSpan subscribeTimeout = TimeSpan.FromSeconds(30);

        // The answer waits behind the events that the server sent before it, so the client waits for as long again when at least
        // this many bytes arrived in that time. A large event on a slow link does, but the usual live events stay below it, so that
        // a request that is never answered is noticed.
        const int busyBytes = 64 * 1024;

        // The longest it waits in all, because events that keep arriving can also hide that a request is never answered
        static TimeSpan maxSubscribeWait = TimeSpan.FromMinutes(10);

        // How long the client goes without any data before it connects again. The server sends a heartbeat every 30 seconds.
        static TimeSpan heartbeatTimeout = TimeSpan.FromSeconds(31);

        // How long after the last heartbeat reply the client sends another one, without a heartbeat to answer. The server closes
        // a connection that has not replied by the time its next heartbeat is due, but its heartbeats wait behind the events that
        // it sent before them. The client cannot see that they do, so it always sends these.
        static TimeSpan earlyReplyInterval = TimeSpan.FromSeconds(10);

        // Doubles with each failure in a row, up to the maximum
        static TimeSpan retryDelay = TimeSpan.FromSeconds(1);
        static TimeSpan maxRetryDelay = TimeSpan.FromMinutes(1);

        // After a 401, which the server also answers when it could not read the API key
        static TimeSpan unauthorizedDelay = TimeSpan.FromMinutes(5);

        // The server stops sending an event type when access to it is lost, and starts again only after another subscribe.
        // Subscribing again on the same connection would not end a replay under way, whose events would then arrive twice.
        static TimeSpan reconnectInterval = TimeSpan.FromHours(1);

        // Errors that can pass: an internal error, a server error, and no access to any event.
        // Others mean that the request itself is wrong.
        static readonly int[] temporaryErrors = { -32603, -32000, -32001 };

        // Connections in a row that failed, or dropped before every subscribe request had an answer
        static int failedConnections = 0;

        // The replay of each event type. With one for all, other types would move it on while the server is not sending a type.
        // Read from .replay_timestamp only once, as the file may not be writable.
        static readonly Dictionary<string, Replay> replays = new Dictionary<string, Replay>();

        // Whether .replay_timestamp holds what replays does, apart from the unstored events
        static bool replaysStored = false;

        // Events handled since .replay_timestamp was last written, and how many handled events it held then
        static int unstoredEvents = 0;
        static int storedEvents = 0;

        // How long before the latest event a replay starts, because one with an earlier timestamp can be published after it
        static readonly TimeSpan replayOverlap = TimeSpan.FromMinutes(10);

        // The most events to remember of each type, apart from those that a replay would include
        static int maxHandledEvents = 1000;

        // The client stops reading while this many events wait to be handled, or a long replay could use up the memory
        static int maxWaitingEvents = 1000;

        // Failures of each event since it last succeeded, by its hash, with the last to fail at the end.
        // Counted for each, because events of two types that both fail take turns.
        static readonly OrderedDictionary<string, (string Type, DateTimeOffset Time, int Count)> failures = new OrderedDictionary<string, (string Type, DateTimeOffset Time, int Count)>();


        static void Notification(String method, SsApiEventParams parameters)
        {
            Console.WriteLine("method: {0}", method);
            Console.WriteLine("params");

            JsonSerializerOptions options = new JsonSerializerOptions();
            options.WriteIndented = true;

            Console.WriteLine(JsonSerializer.Serialize(parameters, options));

            /* ENTER YOUR INTEGRATION CODE HERE */
            /* method contains the event type e.g. vulnerability-created */
            /* parameters contains the event body e.g. JSON object with timestamp & vulnerability details */
	    }


        static void Main(string[] args)
        {
            foreach (string name in new[] { "HOSTNAME", "EVENTS", "X_SSAPI_KEY" })
            {
                if (Environment.GetEnvironmentVariable(name) == null)
                {
                    Console.WriteLine("Environment variable {0} is undefined", name);
                    Environment.Exit(1);
                }
            }

            if (EventTypes().Length == 0)
            {
                Console.WriteLine("Environment variable EVENTS has no event types");
                Environment.Exit(1);
            }

            LoadReplays();

            // A loop, because connecting again from within Connect() would add to the stack each time
            while (true)
            {
                Connect();
            }
        }

        // Returns once the connection has dropped, or could not be made, and it is time to connect again
        private static void Connect()
        {
            Console.Write("Connecting...");

            string port = Environment.GetEnvironmentVariable("PORT") ?? "443";
            Uri uri = new Uri(string.Format("wss://{0}:{1}/api/ss/events", Environment.GetEnvironmentVariable("HOSTNAME"), port));

            Connection connection = new Connection();

            connection.Socket.Options.SetRequestHeader("X-SSAPI-KEY", Environment.GetEnvironmentVariable("X_SSAPI_KEY"));

            // Keeps the status of an answer that refuses the connection
            connection.Socket.Options.CollectHttpResponseDetails = true;

            // This is to trust all certificates including self signed - not recommended for production
            //connection.Socket.Options.RemoteCertificateValidationCallback = (sender, certificate, chain, sslPolicyErrors) =>
            //{
            //    return true;
            //};

            // Not on the thread that reads the socket, which has to answer heartbeats while Notification() works
            Thread eventThread = new Thread(() => HandleEvents(connection)) { IsBackground = true };
            eventThread.Start();

            // The server takes a reply with any ID. This one answers no heartbeat in particular.
            connection.EarlyReplyTimer = new Timer(_ => ReplyToHeartbeat(connection, null));

            try
            {
                using CancellationTokenSource timeout = new CancellationTokenSource(connectTimeout);
                connection.Socket.ConnectAsync(uri, timeout.Token).Wait();

                Console.WriteLine("success");

                RestartHeartbeatTimeout(connection);
                ScheduleEarlyReply(connection);
                Subscribe(connection);
                Receive(connection);
            }
            catch (Exception e)
            {
                Console.WriteLine("failed");
                Console.WriteLine(e);

                if (connection.Socket.HttpStatusCode == HttpStatusCode.Forbidden)
                {
                    Console.WriteLine("The server refused the connection with status 403");
                    Console.WriteLine("Trying again does not help until the cause is fixed - exiting");
                    Environment.Exit(1);
                }

                if (connection.Socket.HttpStatusCode == HttpStatusCode.Unauthorized)
                {
                    Console.WriteLine("Check X_SSAPI_KEY - trying again in {0} s", unauthorizedDelay.TotalSeconds);
                    connection.RetryAfter(unauthorizedDelay);
                }
            }

            connection.HeartbeatTimer.Dispose();
            connection.EarlyReplyTimer.Dispose();
            connection.Drop();
            connection.Dropped.Cancel();
            connection.Subscribed.TrySetResult(false);
            connection.Events.CompleteAdding();

            failedConnections = connection.Subscribed.Task.Result ? 0 : failedConnections + 1;
            long retryAt = Environment.TickCount64 + (long)RetryDelay(Math.Max(failedConnections, 1)).TotalMilliseconds;

            // The events still being handled decide where the next replay starts
            if (!eventThread.Join(retryDelay))
            {
                Console.WriteLine("Waiting for Notification() to finish before reconnecting");
                eventThread.Join();
            }

            if (connection.Socket.CloseStatus == WebSocketCloseStatus.PolicyViolation)
            {
                Console.WriteLine("The server closed the connection: {0}", connection.Socket.CloseStatusDescription);
                Console.WriteLine("Trying again does not help until the cause is fixed - exiting");
                Environment.Exit(1);
            }

            if (connection.RequestIsWrong)
            {
                Environment.Exit(1);
            }

            connection.Socket.Dispose();

            long wait = Math.Max(retryAt, connection.RetryAt) - Environment.TickCount64;
            Thread.Sleep((int)Math.Max(wait, 0));
        }

        private static TimeSpan RetryDelay(int failures)
        {
            return TimeSpan.FromSeconds(Math.Min(retryDelay.TotalSeconds * Math.Pow(2, failures - 1), maxRetryDelay.TotalSeconds));
        }

        private static void RestartHeartbeatTimeout(Connection connection)
        {
            connection.HeartbeatTimer.Change(heartbeatTimeout, Timeout.InfiniteTimeSpan);
        }

        private static void ScheduleEarlyReply(Connection connection)
        {
            connection.EarlyReplyTimer.Change(earlyReplyInterval, Timeout.InfiniteTimeSpan);
        }

        private static string[] EventTypes()
        {
            return Environment.GetEnvironmentVariable("EVENTS").Split(",", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToArray();
        }

        private static string FormatTimestamp(DateTimeOffset time)
        {
            return time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'.'fff'Z'", CultureInfo.InvariantCulture);
        }

        // Null if it is not valid. One from before 1970 is not either: it means that no time was set.
        private static DateTimeOffset? ParseTimestamp(string timestamp)
        {
            if (!DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset time) || time < DateTimeOffset.UnixEpoch)
            {
                return null;
            }

            // Whole milliseconds, as they are sent and stored
            return DateTimeOffset.FromUnixTimeMilliseconds(time.ToUnixTimeMilliseconds());
        }

        private static DateTimeOffset Earliest(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;

        private static DateTimeOffset Latest(DateTimeOffset a, DateTimeOffset b) => a > b ? a : b;

        // Handles the events of a connection one at a time, in the order they arrive. Returns once it has dropped and none is left.
        private static void HandleEvents(Connection connection)
        {
            connection.Subscribed.Task.Wait();

            bool failed = false;

            foreach ((string method, JsonElement parameters) in connection.Events.GetConsumingEnumerable())
            {
                SsApiEventParams eventParameters;

                try
                {
                    eventParameters = JsonSerializer.Deserialize<SsApiEventParams>(parameters.GetRawText());
                }
                catch (Exception e)
                {
                    // Not replayed, because it would fail again each time and hold back the later events
                    Console.WriteLine("Failed to read event - skipping it");
                    Console.WriteLine(e);
                    StoreHandledEvents(connection);
                    continue;
                }

                DateTimeOffset? time = ParseTimestamp(eventParameters.Timestamp);

                // A time of 0 was not set. Only FROM can ask for a replay from there.
                if (time == DateTimeOffset.UnixEpoch)
                {
                    time = null;
                }

                // A replayed event has the same hash, unless the user's access to its fields has changed. It is then handled again.
                // Comparing only the timestamp and the record could drop one of two changes made in the same millisecond.
                string hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(method + "\n" + parameters.GetRawText())));

                // The server sends only the event types subscribed to, which all have a replay
                if (!replays.TryGetValue(method, out Replay replay))
                {
                    replays[method] = replay = new Replay { From = DateTimeOffset.UtcNow };
                    replaysStored = false;
                }

                DateTimeOffset position = replay.From;

                if (time <= position)
                {
                    IncludeInReplay(replay, time.Value);
                }

                // Not stored before the first event, because FROM is ignored from then on
                if (!replaysStored || !File.Exists(".replay_timestamp"))
                {
                    StoreReplays();
                }

                // The replay includes this event, and those after it, once more. One without a valid timestamp is not replayed.
                if (failed && time != null)
                {
                    continue;
                }

                // Without a valid timestamp, an equal event can be a new one
                if (time == null || !replay.HandledEvents.ContainsKey(hash))
                {
                    try
                    {
                        Notification(method, eventParameters);

                        if (time != null)
                        {
                            ClearFailures(method, time.Value);
                        }
                    }
                    catch (Exception e) when (time == null)
                    {
                        Console.WriteLine("Failed to handle event - skipping it, because it has no valid timestamp to replay it from");
                        Console.WriteLine(e);
                    }
                    catch (Exception e)
                    {
                        TimeSpan delay = RetryDelay(CountFailure(method, time.Value, hash));
                        Console.WriteLine("Failed to handle event - reconnecting in {0} s to replay it", delay.TotalSeconds);
                        Console.WriteLine(e);

                        failed = true;
                        connection.RetryAfter(delay);
                        connection.Drop();
                        continue;
                    }
                }

                // Only once the event is handled, so that it is replayed if the client stops before then
                if (time != null)
                {
                    RememberEvent(replay, position, hash, time.Value);
                }

                StoreHandledEvents(connection);
            }

            if (unstoredEvents > 0)
            {
                StoreReplays();
            }
        }

        // Moves the position to before an event that a replay would leave out, until the event is handled.
        // If that fails, the replay can include events that were handled but are no longer remembered. They are handled again,
        // because nothing tells them from other late events, and skipping one of those would lose it.
        private static void IncludeInReplay(Replay replay, DateTimeOffset time)
        {
            DateTimeOffset from = time.AddMilliseconds(-1);

            // The first event shows that the replay started too late, so others before it can still arrive.
            // Those from before FROM are not wanted.
            if (replay.HandledEvents.Count == 0)
            {
                DateTimeOffset start = ParseTimestamp(Environment.GetEnvironmentVariable("FROM")) ?? DateTimeOffset.MinValue;
                from = Earliest(from, Latest(time - replayOverlap, start));
            }

            // One from before 1970 is not valid when it is loaded
            replay.From = Latest(from, DateTimeOffset.UnixEpoch);
            replaysStored = false;
        }

        private static void RememberEvent(Replay replay, DateTimeOffset position, string hash, DateTimeOffset time)
        {
            // Never ends up further back, because the events before the position can be forgotten.
            // Only where the first replay starts can move back, to before the first event.
            DateTimeOffset earliest = replay.HandledEvents.Count > 0 ? position : replay.From;

            // Safe during a replay, because the server holds back new events until it has sent all of the replay.
            // Not past the present time, or one event with a wrong time would lose the later ones.
            DateTimeOffset from = Latest(earliest, Earliest(time, DateTimeOffset.UtcNow) - replayOverlap);

            // Skipping an event of a replay usually changes nothing
            if (from == replay.From && replay.HandledEvents.ContainsKey(hash))
            {
                return;
            }

            replay.From = from;
            replay.HandledEvents.TryAdd(hash, time);

            // Forgets the oldest first, but none that is still to come in a replay
            int excess = Math.Max(replay.HandledEvents.Count - maxHandledEvents, 0);

            foreach (string old in replay.HandledEvents.Where(handled => handled.Value <= from).Take(excess).Select(handled => handled.Key).ToList())
            {
                replay.HandledEvents.Remove(old);
            }

            unstoredEvents++;
        }

        // Returns how many times the event has failed
        private static int CountFailure(string type, DateTimeOffset time, string hash)
        {
            int count = failures.TryGetValue(hash, out var failure) ? failure.Count + 1 : 1;

            failures.Remove(hash);
            failures.Add(hash, (type, time, count));

            return count;
        }

        // Also of earlier events of the type. They came before this one in the replay, so they no longer fail, but can have
        // another hash than when they did.
        private static void ClearFailures(string type, DateTimeOffset time)
        {
            foreach (string hash in failures.Where(failure => failure.Value.Type == type && failure.Value.Time <= time).Select(failure => failure.Key).ToList())
            {
                failures.Remove(hash);
            }
        }

        // Each line has a time and an event type, with a hash between them when it is of a handled event
        private static void LoadReplays()
        {
            try
            {
                string[] lines = File.ReadAllText(".replay_timestamp").Trim().Split('\n', StringSplitOptions.TrimEntries);

                // An earlier version of the client stored only one timestamp, for all event types
                if (ParseTimestamp(lines[0]) is DateTimeOffset shared)
                {
                    lines = EventTypes().Select(type => FormatTimestamp(shared) + " " + type).ToArray();
                }

                foreach (string[] fields in lines.Select(line => line.Split(' ')))
                {
                    if (ParseTimestamp(fields[0]) is not DateTimeOffset time)
                    {
                        continue;
                    }

                    if (fields.Length == 2)
                    {
                        replays[fields[1]] = new Replay { From = time };
                    }
                    else if (fields.Length == 3 && replays.TryGetValue(fields[2], out Replay replay))
                    {
                        replay.HandledEvents[fields[1]] = time;
                    }
                }

                // With a handled event, a position past the present time is right: the clock of the client is behind.
                // Moved back, events already handled would be handled again.
                foreach (Replay replay in replays.Values.Where(replay => replay.HandledEvents.Count == 0))
                {
                    replay.From = Earliest(replay.From, DateTimeOffset.UtcNow);
                }

                foreach ((string type, Replay replay) in replays)
                {
                    Console.WriteLine("Loaded replay timestamp from storage: {0} {1}", FormatTimestamp(replay.From), type);
                }

                if (replays.Count == 0)
                {
                    Console.WriteLine("Invalid timestamp stored in \".replay_timestamp\"");
                }
            }
            catch
            {
                // Nothing is stored before the first event
            }

            // Also a type added to EVENTS after the others were stored
            string[] missing = EventTypes().Where(type => !replays.ContainsKey(type)).ToArray();
            replaysStored = missing.Length == 0;

            if (missing.Length == 0)
            {
                return;
            }

            if (replays.Count > 0)
            {
                Console.WriteLine("No valid timestamp stored for: {0}", string.Join(", ", missing));
            }

            // Earlier than now, because the clock of the client can be ahead of the server's
            DateTimeOffset start = DateTimeOffset.UtcNow - replayOverlap;
            string from = Environment.GetEnvironmentVariable("FROM");

            if (!string.IsNullOrEmpty(from))
            {
                if (ParseTimestamp(from) is not DateTimeOffset parsed)
                {
                    Console.WriteLine("Environment variable FROM is not a valid ISO 8601 timestamp: {0}", from);
                    Environment.Exit(1);
                    return;
                }

                // Not past the present time, or events until then would be missed
                start = Earliest(parsed, DateTimeOffset.UtcNow);
                Console.WriteLine("Loaded replay timestamp from environment: {0}", FormatTimestamp(start));
            }

            foreach (string type in missing)
            {
                replays[type] = new Replay { From = start };
            }
        }

        // Text that was cut off in the middle of an emoji holds half of a surrogate pair, which .NET can neither read nor print.
        // Matches whole pairs and other escapes too, so that a half is not found within them.
        private static string ReplaceHalfSurrogatePairs(string json)
        {
            return Regex.Replace(json, @"\\u[dD][89abAB]..\\u[dD][c-fC-F]..|(?<half>\\u[dD][89a-fA-F]..)|\\.",
                match => match.Groups["half"].Success ? "\\ufffd" : match.Value);
        }

        private static void ProcessCompleteMessage(Connection connection, string text)
        {
            try
            {
                JsonElement message = JsonDocument.Parse(ReplaceHalfSurrogatePairs(text)).RootElement;

                if (message.ValueKind != JsonValueKind.Object || !message.TryGetProperty("jsonrpc", out JsonElement jsonrpc) || jsonrpc.GetString() != "2.0")
                {
                    return;
                }

                bool methodExists = message.TryGetProperty("method", out JsonElement method) && method.ValueKind == JsonValueKind.String;
                bool parametersExists = message.TryGetProperty("params", out JsonElement parameters) && parameters.ValueKind == JsonValueKind.Object;
                bool resultExists = message.TryGetProperty("result", out JsonElement result);
                bool errorExists = message.TryGetProperty("error", out JsonElement error) && error.ValueKind != JsonValueKind.Null;
                bool idExists = message.TryGetProperty("id", out JsonElement id) && id.ValueKind == JsonValueKind.String;

                if (methodExists && parametersExists && !idExists)
                {
                    connection.Events.Add((method.GetString(), parameters));
                }
                else if (methodExists && idExists)
                {
                    if (method.GetString() == "heartbeat")
                    {
                        ReplyToHeartbeat(connection, id.GetString());
                    }
                }
                else if ((resultExists || errorExists) && idExists)
                {
                    if (connection.PendingRequests.TryRemove(id.GetString(), out TaskCompletionSource<JsonRpcResponse> request))
                    {
                        // Not left to SendSubscription(), which can be too late if the server closes the connection at once
                        if (errorExists && !IsTemporary(error))
                        {
                            Console.WriteLine("Subscription request {0} failed", id.GetString());
                            Console.WriteLine(error);
                            Console.WriteLine("The request is wrong - exiting");
                            connection.RequestIsWrong = true;
                            connection.Drop();
                            return;
                        }

                        request.SetResult(new JsonRpcResponse
                        {
                            Id = id.GetString(),
                            Result = resultExists ? result : null,
                            Error = errorExists ? error : null
                        });

                        // A refusal counts as an answer, so that the events of other types do not wait for this one
                        if (connection.PendingRequests.IsEmpty)
                        {
                            connection.Subscribed.TrySetResult(true);
                        }
                    }
                }
            }
            catch (Exception e)
            {
                Console.WriteLine("JSON parse error - ignoring message");
                Console.WriteLine(e);
            }
        }

        private static void ReplyToHeartbeat(Connection connection, string id)
        {
            try
            {
                Send(connection, new HeartbeatResponse
                {
                    JsonRPC = "2.0",
                    ID = id,
                    Result = DateTimeOffset.Now.ToString("yyyy-MM-dd'T'HH:mm:ss'.'FFFzzz", CultureInfo.InvariantCulture)
                });

                ScheduleEarlyReply(connection);
            }
            catch
            {
                Console.WriteLine("Failed to respond to Heartbeat");
                connection.Drop();
            }
        }

        // Returns once the connection has dropped, or has lasted for the reconnect interval
        private static void Receive(Connection connection)
        {
            byte[] buffer = new byte[1024];
            MemoryStream message = new MemoryStream();

            using CancellationTokenSource interval = new CancellationTokenSource(reconnectInterval);

            while (true)
            {
                WebSocketReceiveResult result;

                WaitForEvents(connection, interval.Token);

                try
                {
                    result = connection.Socket.ReceiveAsync(new ArraySegment<byte>(buffer), interval.Token).GetAwaiter().GetResult();
                }
                catch
                {
                    Console.WriteLine(interval.IsCancellationRequested ? "Connection closed for the hourly reconnect" : "Connection dropped");
                    return;
                }

                // Any data shows that the server is there, also a part of a message. A heartbeat cannot arrive during a large event,
                // or before the events that the server sent ahead of it, which can take longer than the timeout on a slow link.
                RestartHeartbeatTimeout(connection);

                if (result.MessageType == WebSocketMessageType.Close)
                {
                    Console.WriteLine("Connection closed by the server");
                    return;
                }

                connection.ReceivedBytes += result.Count;
                message.Write(buffer, 0, result.Count);

                if (result.EndOfMessage)
                {
                    if (message.Length > 0)
                    {
                        // Decoded as a whole, because a read can end part way through a character
                        ProcessCompleteMessage(connection, new UTF8Encoding().GetString(message.ToArray()));
                    }

                    message.SetLength(0);
                }
            }
        }

        // Returns once few enough events wait to be handled, or the connection has to end. Does not wait before every subscribe
        // request is answered: no event is handled until then, and an answer can come after the events.
        // While it waits, the client does not read heartbeats either. If no event is handled until the heartbeat timeout, the
        // connection drops. The replay has the events not read, except one published over ten minutes late: the position does not
        // move back for an event that the client has not read. The same goes for events missed while there is no connection.
        // None is lost for having no timestamp, because the server gives one to every event.
        private static void WaitForEvents(Connection connection, CancellationToken interval)
        {
            int waiting = int.MaxValue;

            while (connection.Subscribed.Task.IsCompleted && connection.Events.Count >= maxWaitingEvents
                && connection.Socket.State == WebSocketState.Open && !interval.IsCancellationRequested)
            {
                connection.IsPaused = true;
                connection.PausedAt = Environment.TickCount64;

                // Far more than the limit can wait by the last answer. Slow integration code still gets through them.
                if (connection.Events.Count < waiting)
                {
                    waiting = connection.Events.Count;
                    RestartHeartbeatTimeout(connection);
                }

                Thread.Sleep(10);
            }

            connection.IsPaused = false;
        }

        // Rewrites every stored event, so in a large burst not after each one: up to 1% of them can be handled again
        // if the client stops before the next time
        private static void StoreHandledEvents(Connection connection)
        {
            if (unstoredEvents > storedEvents / 100 || (unstoredEvents > 0 && connection.Events.Count == 0))
            {
                StoreReplays();
            }
        }

        private static void StoreReplays()
        {
            // The positions go first, because a write that is cut short loses the end
            IEnumerable<string> positions = replays.Select(replay => FormatTimestamp(replay.Value.From) + " " + replay.Key);

            // A replay includes the events handled after the position, so a restarted client has to skip them
            string[] handledEvents = replays.SelectMany(replay => replay.Value.HandledEvents
                .Where(handled => handled.Value > replay.Value.From)
                .Select(handled => FormatTimestamp(handled.Value) + " " + handled.Key + " " + replay.Key)).ToArray();

            byte[] content = new UTF8Encoding().GetBytes(string.Join("\n", positions.Concat(handledEvents)));
            replaysStored = false;
            unstoredEvents = 0;
            storedEvents = handledEvents.Length;

            try
            {
                // Not emptied first, so that a failed write leaves the stored positions as they were
                using (FileStream fs = new FileStream(".replay_timestamp", FileMode.OpenOrCreate, FileAccess.Write))
                {
                    // Spaces cover the rest of longer content, and are ignored when it is loaded if they cannot be cut off
                    byte[] buffer = new byte[Math.Max(content.Length, fs.Length)];
                    Array.Fill(buffer, (byte)' ');
                    content.CopyTo(buffer, 0);

                    fs.Write(buffer, 0, buffer.Length);
                    fs.Flush(true);
                    fs.SetLength(content.Length);
                }

                replaysStored = true;
            }
            catch (Exception e)
            {
                Console.WriteLine("Failed to store replay timestamp");
                Console.WriteLine(e.Message);
            }
        }

        // ClientWebSocket allows only one send at a time
        private static void Send(Connection connection, object message)
        {
            byte[] buffer = JsonSerializer.SerializeToUtf8Bytes(message);

            lock (connection.Socket)
            {
                connection.Socket.SendAsync(new ArraySegment<byte>(buffer), WebSocketMessageType.Text, true, CancellationToken.None).Wait();
            }
        }

        // Sends one request for each different replay position, with every event type that has it
        private static void Subscribe(Connection connection)
        {
            string[] types = EventTypes();

            // An event that keeps failing can depend on one of another type, so its type gets a request of its own, at the end.
            // Not after one failure, which can be temporary: events that depend on the failed one would then go first.
            var failing = failures.Values.LastOrDefault(failure => failure.Count > 1 && types.Contains(failure.Type));

            List<string[]> requests = types
                .Where(type => type != failing.Type)
                .GroupBy(type => replays[type].From)
                .Select(group => group.ToArray())
                .ToList();

            if (failing.Type != null)
            {
                // The server sends the replay of the first request by itself, and merges those of the others in the order of
                // their timestamps. So each of the other requests goes first in turn, one after each failure.
                int first = (failing.Count - 2) % Math.Max(requests.Count, 1);
                requests = requests.Skip(first).Concat(requests.Take(first)).Append(new[] { failing.Type }).ToList();
            }

            foreach (string[] events in requests)
            {
                _ = SendSubscription(connection, events, FormatTimestamp(replays[events[0]].From));
            }
        }

        // Sends the request before it returns, and then waits for the answer. Sends it again when it is refused for now.
        private static async Task SendSubscription(Connection connection, string[] events, string from)
        {
            string requestId = null;

            try
            {
                for (int attempt = 1; ; attempt++)
                {
                    requestId = Guid.NewGuid().ToString();

                    TaskCompletionSource<JsonRpcResponse> answer = new TaskCompletionSource<JsonRpcResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
                    connection.PendingRequests[requestId] = answer;

                    Send(connection, new SubscriptionRequest
                    {
                        JsonRPC = "2.0",
                        Method = "subscribe",
                        Params = new SubscriptionParams { Events = events, From = from },
                        ID = requestId
                    });

                    JsonRpcResponse response = await WaitForAnswer(connection, answer.Task);

                    if (response.Error == null)
                    {
                        Console.WriteLine("Subscribed to the following events: {0}", response.Result);
                        return;
                    }

                    Console.WriteLine("Subscription request {0} failed", requestId);
                    Console.WriteLine(response.Error);

                    // The connection stays open, and heartbeats keep arriving, so nothing else shows that there is no subscription
                    TimeSpan delay = RetryDelay(attempt);
                    Console.WriteLine("Trying again in {0} s", delay.TotalSeconds);
                    await Task.Delay(delay, connection.Dropped.Token);
                }
            }
            catch (OperationCanceledException)
            {
                // The connection dropped. The client subscribes again on the next one.
            }
            catch (TimeoutException)
            {
                Console.WriteLine("Subscription request {0} timed out - reconnecting", requestId);
                connection.Drop();
            }
            catch (Exception e)
            {
                Console.WriteLine("Subscription request {0} could not be sent - reconnecting", requestId);
                Console.WriteLine(e.Message);
                connection.Drop();
            }
        }

        // Throws a TimeoutException when no answer arrives in time, although the client reads and few events arrive
        private static async Task<JsonRpcResponse> WaitForAnswer(Connection connection, Task<JsonRpcResponse> answer)
        {
            long deadline = Environment.TickCount64 + (long)maxSubscribeWait.TotalMilliseconds;

            while (true)
            {
                long started = Environment.TickCount64;
                long received = connection.ReceivedBytes;

                try
                {
                    return await answer.WaitAsync(subscribeTimeout, connection.Dropped.Token);
                }
                catch (TimeoutException) when (Environment.TickCount64 < deadline && !IsHoldingTooManyEvents(connection)
                    && (connection.PausedAt >= started || connection.ReceivedBytes - received >= busyBytes))
                {
                    // While paused, the client does not read an answer either. If that lasts, the heartbeat timeout ends it.
                }
            }
        }

        // Until every request is answered, no event is handled, and the client reads on however many of them wait
        private static bool IsHoldingTooManyEvents(Connection connection)
        {
            return !connection.Subscribed.Task.IsCompleted && connection.Events.Count >= maxWaitingEvents;
        }

        private static bool IsTemporary(JsonElement error)
        {
            return error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("code", out JsonElement code)
                && code.ValueKind == JsonValueKind.Number
                && code.TryGetInt32(out int number)
                && temporaryErrors.Contains(number);
        }
    }
}
