using System;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace com.attackforge
{
    class Program
    {
        static ClientWebSocket webSocket = null;
        static ConcurrentDictionary<string, TaskCompletionSource<JsonRpcResponse>> pendingRequests;
        static System.Timers.Timer heartbeatTimer;

        // The connection that heartbeatTimer watches. A timeout can still run after webSocket has been replaced.
        static ClientWebSocket watchedSocket = null;

        static volatile bool subscribed;

        // Covers the TLS and WebSocket handshakes too, which a server or proxy may never complete
        static TimeSpan connectTimeout = TimeSpan.FromSeconds(30);

        // Handled one at a time, in the order they arrive, on a thread of their own
        static readonly BlockingCollection<(string Method, JsonElement Parameters)> receivedEvents = new BlockingCollection<(string Method, JsonElement Parameters)>();

        // ClientWebSocket allows only one send at a time
        static readonly SemaphoreSlim sendLock = new SemaphoreSlim(1);

        // The server stops sending an event type when access to it is lost, and starts again only after another subscribe
        static TimeSpan resubscribeInterval = TimeSpan.FromHours(1);

        // The replay of each event type. With one for all, other types would move it on while the server is not sending a type.
        // Read from .replay_timestamp only once, as the file may not be writable.
        static readonly ConcurrentDictionary<string, Replay> replays = new ConcurrentDictionary<string, Replay>();

        // Whether .replay_timestamp holds what replays does
        static bool replaysStored = false;

        // How long before the latest event a replay starts, because one with an earlier timestamp can be published after it
        static readonly TimeSpan replayOverlap = TimeSpan.FromMinutes(10);

        static readonly string startTimestamp = FormatTimestamp(DateTimeOffset.UtcNow);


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
            pendingRequests = new ConcurrentDictionary<string, TaskCompletionSource<JsonRpcResponse>>();

            heartbeatTimer = new System.Timers.Timer(30000 + 1000);

            heartbeatTimer.Elapsed += (source, e) =>
            {
                Console.WriteLine("No heartbeat received - dropping the connection");
                TerminateWebSocket(watchedSocket);
            };

            new Thread(HandleEvents) { IsBackground = true }.Start();

            // A loop, because connecting again from within Connect() would add to the stack each time
            while (true)
            {
                Connect();
            }
        }

        // Returns once the connection has dropped, or could not be made
        private static void Connect()
        {
            Console.Write("Connecting...");

            if (Environment.GetEnvironmentVariable("HOSTNAME") == null)
            {
                Console.WriteLine("Environment variable HOSTNAME is undefined");
                Environment.Exit(1);
            }

            if (Environment.GetEnvironmentVariable("EVENTS") == null)
            {
                Console.WriteLine("Environment variable EVENTS is undefined");
                Environment.Exit(1);
            }

            if (EventTypes().Length == 0)
            {
                Console.WriteLine("Environment variable EVENTS has no event types");
                Environment.Exit(1);
            }

            if (Environment.GetEnvironmentVariable("X_SSAPI_KEY") == null)
            {
                Console.WriteLine("Environment variable X_SSAPI_KEY is undefined");
                Environment.Exit(1);
            }

            string port = "443";

            if (Environment.GetEnvironmentVariable("PORT") != null)
            {
                port = Environment.GetEnvironmentVariable("PORT");
            }

            webSocket = new ClientWebSocket();

            webSocket.Options.SetRequestHeader("X-SSAPI-KEY", Environment.GetEnvironmentVariable("X_SSAPI_KEY"));

            // This is to trust all certificates including self signed - not recommended for production
            //webSocket.Options.RemoteCertificateValidationCallback = (sender, certificate, chain, sslPolicyErrors) =>
            //{
            //    return true;
            //};

            Uri uri = new Uri(string.Format("wss://{0}:{1}/api/ss/events", Environment.GetEnvironmentVariable("HOSTNAME"), port));

            try
            {
                webSocket.ConnectAsync(uri, new CancellationTokenSource(connectTimeout).Token).Wait();

                Console.WriteLine("success");

                CancellationTokenSource connectionDropped = new CancellationTokenSource();

                Subscribe(connectionDropped.Token);
                Heartbeat();

                StartReceiving(connectionDropped);
            }
            catch (Exception e)
            {
                Console.WriteLine("failed");
                Console.WriteLine(e);

                Thread.Sleep(1000);
            }
        }

        private static void Heartbeat()
        {
            heartbeatTimer.Stop();
            watchedSocket = webSocket;
            heartbeatTimer.Start();
        }

        private static string[] EventTypes()
        {
            return Environment.GetEnvironmentVariable("EVENTS").Split(",", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToArray();
        }

        private static string FormatTimestamp(DateTimeOffset time)
        {
            return time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'.'fff'Z'", CultureInfo.InvariantCulture);
        }

        private static DateTimeOffset? ParseTimestamp(string timestamp)
        {
            return DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset time) ? time : null;
        }

        // Not on the thread that reads the socket, which has to answer heartbeats while Notification() works
        private static void HandleEvents()
        {
            foreach ((string method, JsonElement parameters) in receivedEvents.GetConsumingEnumerable())
            {
                try
                {
                    HandleEvent(method, parameters);
                }
                catch (Exception e)
                {
                    Console.WriteLine("Failed to handle event - continuing with the next");
                    Console.WriteLine(e);
                }
            }
        }

        private static void HandleEvent(string method, JsonElement parameters)
        {
            SsApiEventParams payload = JsonSerializer.Deserialize<SsApiEventParams>(parameters.GetRawText());
            DateTimeOffset? time = ParseTimestamp(payload.Timestamp);

            // A replayed event has the same hash, unless the user's access to its fields has changed. It is then handled again.
            // Comparing only the timestamp and the record could drop one of two changes made in the same millisecond.
            string hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(method + "\n" + parameters.GetRawText())));

            Replay replay = replays.GetOrAdd(method, _ => new Replay { From = startTimestamp });

            // Without a valid timestamp, an equal event can be a new one
            if (time != null && replay.HandledEvents.ContainsKey(hash))
            {
                return;
            }

            // A replay has to include this event until it is handled
            if (time <= ParseTimestamp(replay.From))
            {
                replay.From = FormatTimestamp(time.Value.AddMilliseconds(-1));
                replaysStored = false;
            }

            // With nothing stored, a client that stops while handling this event would not start again from here.
            // Not stored before the first event, because FROM is ignored from then on.
            if (!replaysStored || !File.Exists(".replay_timestamp"))
            {
                StoreReplays();
            }

            Notification(method, payload);

            // Only once the event is handled, so that it is replayed if the client stops before then
            if (time != null)
            {
                RememberEvent(replay, hash, time.Value);
                StoreReplays();
            }
        }

        private static void RememberEvent(Replay replay, string hash, DateTimeOffset time)
        {
            DateTimeOffset? from = ParseTimestamp(replay.From);

            if (from == null || time - replayOverlap > from)
            {
                from = time - replayOverlap;
                replay.From = FormatTimestamp(from.Value);
            }

            replay.HandledEvents[hash] = time;

            foreach (string old in replay.HandledEvents.Where(handled => handled.Value <= from).Select(handled => handled.Key).ToList())
            {
                replay.HandledEvents.Remove(old);
            }
        }

        // Each line has a time and an event type, with a hash between them when it is of a handled event.
        // An earlier version of the client stored only one time, for all event types.
        private static void LoadReplays()
        {
            try
            {
                string[] lines = File.ReadAllText(".replay_timestamp").Trim().Split('\n');

                foreach (string[] fields in lines.Select(line => line.Trim().Split('\t')))
                {
                    if (ParseTimestamp(fields[0]) is not DateTimeOffset time)
                    {
                        continue;
                    }

                    if (fields.Length == 1)
                    {
                        foreach (string type in EventTypes())
                        {
                            replays[type] = new Replay { From = fields[0] };
                        }
                    }
                    else if (fields.Length == 2)
                    {
                        replays[fields[1]] = new Replay { From = fields[0] };
                    }
                    else if (replays.TryGetValue(fields[2], out Replay replay))
                    {
                        replay.HandledEvents[fields[1]] = time;
                    }
                }

                foreach ((string type, Replay replay) in replays)
                {
                    Console.WriteLine("Loaded replay timestamp from storage: {0} {1}", replay.From, type);
                }

                if (replays.IsEmpty)
                {
                    Console.WriteLine("Invalid timestamp stored in \".replay_timestamp\"");
                }
            }
            catch
            {
                // Nothing is stored before the first event
            }

            string[] missing = EventTypes().Where(type => !replays.ContainsKey(type)).ToArray();
            replaysStored = missing.Length == 0;

            if (missing.Length > 0)
            {
                string from = startTimestamp;

                if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("FROM")))
                {
                    from = Environment.GetEnvironmentVariable("FROM");
                    Console.WriteLine("Loaded replay timestamp from environment: {0}", from);
                }

                foreach (string type in missing)
                {
                    replays[type] = new Replay { From = from };
                }
            }
        }

        private static async void ProcessCompleteMessage(string text)
        {
            try
            {
                JsonDocument json = JsonDocument.Parse(text);

                if (json.RootElement.ValueKind == JsonValueKind.Object)
                {
                    JsonElement jsonrpc = new JsonElement();

                    if (json.RootElement.TryGetProperty("jsonrpc", out jsonrpc) && jsonrpc.GetString() == "2.0")
                    {
                        JsonElement method = new JsonElement();
                        bool methodExists = json.RootElement.TryGetProperty("method", out method) && method.ValueKind == JsonValueKind.String;

                        JsonElement parameters = new JsonElement();
                        bool parametersExists = json.RootElement.TryGetProperty("params", out parameters) && parameters.ValueKind == JsonValueKind.Object;

                        JsonElement result = new JsonElement();
                        bool resultExists = json.RootElement.TryGetProperty("result", out result);

                        JsonElement error = new JsonElement();
                        bool errorExists = json.RootElement.TryGetProperty("error", out error);

                        JsonElement id = new JsonElement();
                        bool idExists = json.RootElement.TryGetProperty("id", out id) && id.ValueKind == JsonValueKind.String;


                        if (methodExists && parametersExists && !idExists)
                        {
                            receivedEvents.Add((method.GetString(), parameters));
                        }
                        else if (methodExists && idExists)
                        {
                            if (method.GetString() == "heartbeat")
                            {
                                Heartbeat();

                                HeartbeatResponse heartbeatResponse = new HeartbeatResponse
                                {
                                    JsonRPC = "2.0",
                                    ID = id.GetString(),
                                    Result = DateTimeOffset.Now.ToString("yyyy-MM-dd'T'HH:mm:ss'.'FFFzzz", CultureInfo.InvariantCulture)
                                };

                                // The client may have reconnected, and replaced webSocket, by the time the reply fails
                                ClientWebSocket heartbeatSocket = webSocket;

                                try
                                {
                                    await Send(heartbeatSocket, heartbeatResponse);
                                }
                                catch
                                {
                                    Console.WriteLine("Failed to respond to Heartbeat");
                                    TerminateWebSocket(heartbeatSocket);
                                }
			                }
                        }
                        else if (resultExists && idExists)
                        {
                            JsonRpcResponse response = new JsonRpcResponse
                            {
                                Id = id.GetString(),
                                Result = result
                            };

                            if (pendingRequests.ContainsKey(id.GetString())) 
			                {
                                pendingRequests[id.ToString()].SetResult(response);
			                }
                        }
                        else if (errorExists && idExists)
                        {
				            JsonRpcResponse response = new JsonRpcResponse
				            {
				                Id = id.GetString(),
				                Error = error
				            };

                            if (pendingRequests.ContainsKey(id.GetString())) 
			                {
                                pendingRequests[id.ToString()].SetResult(response);
			                }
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

        private static void StartReceiving(CancellationTokenSource connectionDropped)
        {
            bool run = true;

            byte[] buffer = new byte[1024];
            MemoryStream message = new MemoryStream();

            while (run)
            {
                try
                {
                    Task<WebSocketReceiveResult> task = webSocket.ReceiveAsync(new ArraySegment<byte>(buffer), new CancellationTokenSource().Token);
                    task.Wait();

                    WebSocketReceiveResult result = task.Result;

                    message.Write(buffer, 0, result.Count);

                    if (result.EndOfMessage)
                    {
                        if (message.Length > 0)
                        { 
                            // Decoded as a whole, because a read can end part way through a character
                            ProcessCompleteMessage(new UTF8Encoding().GetString(message.ToArray()));
			            }

                        message.SetLength(0);
                    }

                }
                catch
                {
                    run = false;
                }
            }

            // Started again once there is a new connection, which it could otherwise drop while connecting
            heartbeatTimer.Stop();

            // Ends a send that is still waiting, which would otherwise hold up those on the next connection
            TerminateWebSocket(webSocket);

            connectionDropped.Cancel();

            // A server that drops every connection before it answers would otherwise be retried without pause
            if (!subscribed)
            {
                Thread.Sleep(1000);
            }
        }

        private static void StoreReplays()
        {
            // The timestamps go first, because a write that is cut short loses the end
            IEnumerable<string> timestamps = replays.Select(replay => replay.Value.From + "\t" + replay.Key);
            IEnumerable<string> handledEvents = replays.SelectMany(replay => replay.Value.HandledEvents
                .Select(handled => FormatTimestamp(handled.Value) + "\t" + handled.Key + "\t" + replay.Key));

            byte[] content = new UTF8Encoding().GetBytes(string.Join("\n", timestamps.Concat(handledEvents)));
            replaysStored = false;

            try
            {
                // Not emptied first, so that a failed write leaves the stored timestamps as they were
                using (FileStream fs = new FileStream(".replay_timestamp", FileMode.OpenOrCreate, FileAccess.Write))
                {
                    // Spaces cover the rest of longer content, and are ignored when it is loaded
                    byte[] buffer = new byte[Math.Max(content.Length, fs.Length)];
                    Array.Fill(buffer, (byte)' ');
                    content.CopyTo(buffer, 0);

                    fs.Write(buffer, 0, buffer.Length);
                }

                replaysStored = true;
            }
            catch (Exception e)
            {
                Console.WriteLine("Failed to store replay timestamp");
                Console.WriteLine(e.Message);
            }
        }

        private static async Task Send(ClientWebSocket socket, object message)
        {
            byte[] buffer = JsonSerializer.SerializeToUtf8Bytes(message);

            await sendLock.WaitAsync();

            try
            {
                await socket.SendAsync(new ArraySegment<byte>(buffer), WebSocketMessageType.Text, true, new CancellationTokenSource().Token);
            }
            finally
            {
                sendLock.Release();
            }
        }

        private static async void Subscribe(CancellationToken connectionDropped)
        {
            // The client may have reconnected, and replaced webSocket, by the time a request fails
            ClientWebSocket subscribedSocket = webSocket;
            subscribed = false;

            if (replays.IsEmpty)
            {
                LoadReplays();
            }

            bool exitOnFailure = true;

            while (!connectionDropped.IsCancellationRequested)
            {
                // One request for each different timestamp, with every event type that has it
                await Task.WhenAll(EventTypes()
                    .GroupBy(type => replays[type].From)
                    .Select(types => SendSubscription(subscribedSocket, types.ToArray(), types.Key, exitOnFailure, connectionDropped))
                    .ToList());

                // A failure to subscribe again leaves the subscriptions as they were
                exitOnFailure = false;

                // Does not throw when the connection drops
                await Task.WhenAny(Task.Delay(resubscribeInterval, connectionDropped));
            }
        }

        private static async Task SendSubscription(ClientWebSocket subscribedSocket, string[] events, string from, bool exitOnFailure, CancellationToken connectionDropped)
        {
            string outcome = exitOnFailure ? "exiting" : "trying again later";

            Guid requestId = Guid.NewGuid();

            var request = new SubscriptionRequest
            {
                JsonRPC = "2.0",
                Method = "subscribe",
                Params = new SubscriptionParams { Events = events, From = from },
                ID = requestId.ToString()
            };

            try
            {
                TaskCompletionSource<JsonRpcResponse> subscriptionCompletionSource = new TaskCompletionSource<JsonRpcResponse>();
                pendingRequests[requestId.ToString()] = subscriptionCompletionSource;


                await Send(subscribedSocket, request);
                Task completed = await Task.WhenAny(subscriptionCompletionSource.Task, Task.Delay(5000, connectionDropped));

                if (completed == subscriptionCompletionSource.Task)
                {
                    JsonRpcResponse response = subscriptionCompletionSource.Task.Result;

                    if (response.Result != null) {
                        subscribed = true;
                        Console.WriteLine("Subscribed to the following events: {0}", response.Result.ToString());
                        pendingRequests.TryRemove(requestId.ToString(), out _);
		            }
                    else if (response.Error != null) { 
                        Console.WriteLine("Subscription request {0} failed - {1}", response.Id, outcome);
                        Console.WriteLine(response.Error.ToString());
                        pendingRequests.TryRemove(requestId.ToString(), out _);

                        if (exitOnFailure)
                        {
                            Environment.Exit(1);
                        }
		            }
                }
                else if (connectionDropped.IsCancellationRequested)
                {
                    pendingRequests.TryRemove(requestId.ToString(), out _);
                    Console.WriteLine("Connection dropped before subscription request {0} was answered", requestId.ToString());
                }
                else
                {
                    pendingRequests.TryRemove(requestId.ToString(), out _);
                    Console.WriteLine("Subscription request {0} timed out - {1}", requestId.ToString(), outcome);

                    if (exitOnFailure)
                    {
                        Environment.Exit(1);
                    }
                }
            }
            catch
            {
                pendingRequests.TryRemove(requestId.ToString(), out _);

                await Task.Delay(1000);
                TerminateWebSocket(subscribedSocket);
            }
        }

        private static void TerminateWebSocket(ClientWebSocket socket)
        {
            // Not CloseAsync(), which waits for an answer that a silent server never sends
            socket.Abort();
        }
    }
}
