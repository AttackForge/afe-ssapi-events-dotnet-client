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

        // Set before the connection is dropped. The client then exits, but only once it has handled the events it received.
        public bool RequestIsWrong { get; set; }

        // Drops the connection when no heartbeat arrives in time
        public Timer HeartbeatTimer { get; }

        // The earliest time to connect again, on the clock of Environment.TickCount64
        public long RetryAt { get; set; }

        public Connection()
        {
            HeartbeatTimer = new Timer(_ =>
            {
                Console.WriteLine("No heartbeat received - dropping the connection");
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
