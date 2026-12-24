using System;
using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace com.attackforge
{
    // A connection to the server, with what the client keeps only for as long as it lasts
    public class Connection
    {
        public ClientWebSocket Socket { get; } = new ClientWebSocket();

        // Received, but not handled yet
        public BlockingCollection<(string Method, JsonElement Parameters)> Events { get; } = new BlockingCollection<(string Method, JsonElement Parameters)>();

        // Subscribe requests without an answer, by ID
        public ConcurrentDictionary<string, TaskCompletionSource<JsonRpcResponse>> PendingRequests { get; } = new ConcurrentDictionary<string, TaskCompletionSource<JsonRpcResponse>>();

        // True once every subscribe request is answered, or false if the connection drops before that
        public TaskCompletionSource<bool> Subscribed { get; } = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        public CancellationTokenSource Dropped { get; } = new CancellationTokenSource();

        // Makes the client exit once the connection has dropped, but only when it has handled the events it received
        public bool RequestIsWrong { get; set; }

        // True while the client does not read, because too many events wait to be handled
        public volatile bool IsPaused;

        // The last time that the client was paused, on the clock of Environment.TickCount64
        public long PausedAt
        {
            get => Interlocked.Read(ref pausedAt);
            set => Interlocked.Exchange(ref pausedAt, value);
        }

        private long pausedAt = -1;

        // Written only by the thread that reads the socket
        public long ReceivedBytes
        {
            get => Interlocked.Read(ref receivedBytes);
            set => Interlocked.Exchange(ref receivedBytes, value);
        }

        private long receivedBytes;

        // Drops the connection when nothing arrives in time
        public Timer HeartbeatTimer { get; }

        // Sends a heartbeat reply when the last one was a while ago
        public Timer EarlyReplyTimer { get; set; }

        // The earliest time to connect again, on the clock of Environment.TickCount64
        public long RetryAt { get; set; }

        public Connection()
        {
            HeartbeatTimer = new Timer(_ =>
            {
                Console.WriteLine(IsPaused
                    ? "Too many events are waiting - reconnecting once they are handled"
                    : "No heartbeat received - dropping the connection");
                Drop();
            });
        }

        public void RetryAfter(TimeSpan delay)
        {
            RetryAt = Math.Max(RetryAt, Environment.TickCount64 + (long)delay.TotalMilliseconds);
        }

        // Not CloseAsync(), which waits for an answer that a silent server never sends
        public void Drop() => Socket.Abort();
    }
}
