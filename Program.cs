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
        static Dictionary<string, TaskCompletionSource<JsonRpcResponse>> pendingRequests;
        static System.Timers.Timer heartbeatTimer;

        // The connection that heartbeatTimer watches. A timeout can still run after webSocket has been replaced.
        static ClientWebSocket watchedSocket = null;

        static volatile bool subscribed;

        // Covers the TLS and WebSocket handshakes too, which a server or proxy may never complete
        static TimeSpan connectTimeout = TimeSpan.FromSeconds(30);

        // Handled one at a time, in the order they arrive, on a thread of their own
        static readonly BlockingCollection<(string Method, JsonElement Parameters)> receivedEvents = new BlockingCollection<(string Method, JsonElement Parameters)>();

        // Read from .replay_timestamp only once, as the file may not be writable
        static Replay replay = null;

        // Whether .replay_timestamp holds what replay does
        static bool replayStored = false;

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
            pendingRequests = new Dictionary<string, TaskCompletionSource<JsonRpcResponse>>();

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

            // Without a valid timestamp, an equal event can be a new one
            if (time != null && replay.HandledEvents.ContainsKey(hash))
            {
                return;
            }

            // A replay has to include this event until it is handled
            if (time <= ParseTimestamp(replay.From))
            {
                replay.From = FormatTimestamp(time.Value.AddMilliseconds(-1));
                replayStored = false;
            }

            // With nothing stored, a client that stops while handling this event would not start again from here.
            // Not stored before the first event, because FROM is ignored from then on.
            if (!replayStored || !File.Exists(".replay_timestamp"))
            {
                StoreReplay();
            }

            Notification(method, payload);

            // Only once the event is handled, so that it is replayed if the client stops before then
            if (time != null)
            {
                RememberEvent(hash, time.Value);
                StoreReplay();
            }
        }

        private static void RememberEvent(string hash, DateTimeOffset time)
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

        // The first line has the time that the replay starts from. The others have the time and hash of a handled event.
        // An earlier version of the client stored only the time.
        private static void LoadReplay()
        {
            replay = new Replay();

            try
            {
                string[] lines = File.ReadAllText(".replay_timestamp").Trim().Split('\n');

                if (ParseTimestamp(lines[0]) != null)
                {
                    replay.From = lines[0].Trim();
                    replayStored = true;

                    foreach (string[] fields in lines.Skip(1).Select(line => line.Trim().Split('\t')))
                    {
                        if (fields.Length == 2 && ParseTimestamp(fields[0]) is DateTimeOffset time)
                        {
                            replay.HandledEvents[fields[1]] = time;
                        }
                    }

                    Console.WriteLine("Loaded replay timestamp from storage: {0}", replay.From);
                    return;
                }

                Console.WriteLine("Invalid timestamp stored in \".replay_timestamp\"");
            }
            catch
            {
                // Nothing is stored before the first event
            }

            replay.From = startTimestamp;

            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("FROM")))
            {
                replay.From = Environment.GetEnvironmentVariable("FROM");
                Console.WriteLine("Loaded replay timestamp from environment: {0}", replay.From);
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

                                byte[] buffer = new UTF8Encoding().GetBytes(JsonSerializer.Serialize(heartbeatResponse));

                                // The client may have reconnected, and replaced webSocket, by the time the reply fails
                                ClientWebSocket heartbeatSocket = webSocket;

                                try
                                {
                                    await heartbeatSocket.SendAsync(new ArraySegment<byte>(buffer), WebSocketMessageType.Text, true, new CancellationTokenSource().Token);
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

            connectionDropped.Cancel();

            // A server that drops every connection before it answers would otherwise be retried without pause
            if (!subscribed)
            {
                Thread.Sleep(1000);
            }
        }

        private static void StoreReplay()
        {
            IEnumerable<string> lines = replay.HandledEvents
                .Select(handled => FormatTimestamp(handled.Value) + "\t" + handled.Key)
                .Prepend(replay.From);

            byte[] content = new UTF8Encoding().GetBytes(string.Join("\n", lines));
            replayStored = false;

            try
            {
                // Not emptied first, so that a failed write leaves the stored timestamp as it was
                using (FileStream fs = new FileStream(".replay_timestamp", FileMode.OpenOrCreate, FileAccess.Write))
                {
                    // Spaces cover the rest of longer content, and are ignored when it is loaded
                    byte[] buffer = new byte[Math.Max(content.Length, fs.Length)];
                    Array.Fill(buffer, (byte)' ');
                    content.CopyTo(buffer, 0);

                    fs.Write(buffer, 0, buffer.Length);
                }

                replayStored = true;
            }
            catch (Exception e)
            {
                Console.WriteLine("Failed to store replay timestamp");
                Console.WriteLine(e.Message);
            }
        }

        private static async void Subscribe(CancellationToken connectionDropped)
        {
            // The client may have reconnected, and replaced webSocket, by the time the request fails
            ClientWebSocket subscribedSocket = webSocket;
            subscribed = false;

            if (replay == null)
            {
                LoadReplay();
            }

            string[] events = Environment.GetEnvironmentVariable("EVENTS").Split(",", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            Guid requestId = Guid.NewGuid();

            var request = new SubscriptionRequest
            {
                JsonRPC = "2.0",
                Method = "subscribe",
                Params = new SubscriptionParams { Events = events, From = replay.From },
                ID = requestId.ToString()
            };

            string jsonString = JsonSerializer.Serialize(request);

            byte[] buffer = new UTF8Encoding().GetBytes(jsonString);

            try
            {
                TaskCompletionSource<JsonRpcResponse> subscriptionCompletionSource = new TaskCompletionSource<JsonRpcResponse>();
                pendingRequests.Add(requestId.ToString(), subscriptionCompletionSource);


                await subscribedSocket.SendAsync(new ArraySegment<byte>(buffer), WebSocketMessageType.Text, true, new CancellationTokenSource().Token);
                // The server answers before it sends any event, so a slow Notification() cannot use up this time
                Task completed = await Task.WhenAny(subscriptionCompletionSource.Task, Task.Delay(5000, connectionDropped));

                if (completed == subscriptionCompletionSource.Task)
                {
                    JsonRpcResponse response = subscriptionCompletionSource.Task.Result;

                    if (response.Result != null) {
                        subscribed = true;
                        Console.WriteLine("Subscribed to the following events: {0}", response.Result.ToString());
                        pendingRequests.Remove(requestId.ToString());
		            }
                    else if (response.Error != null) { 
                        Console.WriteLine("Subscription request {0} failed - exiting", response.Id);
                        Console.WriteLine(response.Error.ToString());
                        pendingRequests.Remove(requestId.ToString());
                        Environment.Exit(1);
		            }
                }
                else if (connectionDropped.IsCancellationRequested)
                {
                    pendingRequests.Remove(requestId.ToString());
                    Console.WriteLine("Connection dropped before subscription request {0} was answered", requestId.ToString());
                }
                else
                {
                    pendingRequests.Remove(requestId.ToString());
                    Console.WriteLine("Subscription request {0} timed out - exiting", requestId.ToString());
                    Environment.Exit(1);
                }
            }
            catch
            {
                pendingRequests.Remove(requestId.ToString());

                Thread.Sleep(1000);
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
