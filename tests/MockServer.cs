using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace com.attackforge.tests
{
    // A local stand-in for the Events API. It accepts connections and leaves the rest to the test.
    public sealed class MockServer : IDisposable
    {
        private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
        private readonly X509Certificate2 certificate;
        private readonly Channel<MockConnection> connections = Channel.CreateUnbounded<MockConnection>();
        private readonly ConcurrentQueue<string> refusals = new ConcurrentQueue<string>();
        private readonly Channel<string> refused = Channel.CreateUnbounded<string>();
        private readonly List<IDisposable> opened = new List<IDisposable>();

        public MockServer(X509Certificate2 certificate)
        {
            this.certificate = certificate;
            listener.Start();
            _ = AcceptConnections();
        }

        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

        public Task<MockConnection> NextConnection(CancellationToken cancel) => connections.Reader.ReadAsync(cancel).AsTask();

        // Answers the next attempt to connect with this HTTP status. Those after it are accepted, unless refused too.
        public void RefuseNext(string status) => refusals.Enqueue(status);

        public Task<string> NextRefusal(CancellationToken cancel) => refused.Reader.ReadAsync(cancel).AsTask();

        public void Dispose()
        {
            listener.Stop();

            lock (opened)
            {
                opened.ForEach(connection => connection.Dispose());
            }
        }

        private async Task AcceptConnections()
        {
            try
            {
                while (true)
                {
                    TcpClient tcp = await listener.AcceptTcpClientAsync();
                    tcp.NoDelay = true;

                    lock (opened)
                    {
                        opened.Add(tcp);
                    }

                    SslStream stream = new SslStream(tcp.GetStream());
                    await stream.AuthenticateAsServerAsync(certificate);

                    if (refusals.TryDequeue(out string status))
                    {
                        await MockConnection.ReadRequest(stream);
                        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 " + status + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"));
                        await stream.ShutdownAsync();
                        refused.Writer.TryWrite(status);
                        continue;
                    }

                    connections.Writer.TryWrite(await MockConnection.Open(tcp, stream));
                }
            }
            catch (Exception e)
            {
                // Reaches a test that is waiting for a connection. Expected when the listener stops.
                connections.Writer.TryComplete(e);
            }
        }
    }

    public sealed class MockConnection
    {
        private readonly TcpClient tcp;
        private readonly WebSocket webSocket;

        public string Path { get; }

        public Dictionary<string, string> Headers { get; }

        private MockConnection(TcpClient tcp, WebSocket webSocket, string path, Dictionary<string, string> headers)
        {
            this.tcp = tcp;
            this.webSocket = webSocket;
            Path = path;
            Headers = headers;
        }

        // Returns the lines of an HTTP request
        public static async Task<string[]> ReadRequest(Stream stream)
        {
            StringBuilder request = new StringBuilder();
            byte[] next = new byte[1];

            while (!request.ToString().EndsWith("\r\n\r\n"))
            {
                if (await stream.ReadAsync(next, 0, 1) == 0)
                {
                    throw new EndOfStreamException("The client disconnected before it opened a WebSocket");
                }

                request.Append((char)next[0]);
            }

            return request.ToString().Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        }

        // Answers the HTTP request that opens a WebSocket
        public static async Task<MockConnection> Open(TcpClient tcp, Stream stream)
        {
            string[] lines = await ReadRequest(stream);
            Dictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (string line in lines[1..])
            {
                string[] header = line.Split(':', 2);
                headers[header[0]] = header[1].Trim();
            }

            // RFC 6455, section 4.2.2
            string key = headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            string accept = Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key)));

            await stream.WriteAsync(Encoding.ASCII.GetBytes(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" +
                "Sec-WebSocket-Accept: " + accept + "\r\n\r\n"));

            WebSocket webSocket = WebSocket.CreateFromStream(stream, true, null, Timeout.InfiniteTimeSpan);

            return new MockConnection(tcp, webSocket, lines[0].Split(' ')[1], headers);
        }

        public async Task<JsonElement> Receive(CancellationToken cancel)
        {
            byte[] buffer = new byte[1024];
            using MemoryStream message = new MemoryStream();
            WebSocketReceiveResult result;

            do
            {
                result = await webSocket.ReceiveAsync(new ArraySegment<byte>(buffer), cancel);

                if (result.MessageType == WebSocketMessageType.Close)
                {
                    throw new EndOfStreamException("The client closed the connection");
                }

                message.Write(buffer, 0, result.Count);
            }
            while (!result.EndOfMessage);

            return JsonSerializer.Deserialize<JsonElement>(message.ToArray());
        }

        public Task Send(object message) => SendText(JsonSerializer.Serialize(message));

        public Task SendText(string text)
        {
            return webSocket.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, true, CancellationToken.None);
        }

        // Sends a message in parts, one each interval
        public async Task SendSlowly(object message, int parts, TimeSpan interval)
        {
            byte[] content = JsonSerializer.SerializeToUtf8Bytes(message);
            int size = (content.Length + parts - 1) / parts;

            for (int sent = 0; sent < content.Length; sent += size)
            {
                int length = Math.Min(size, content.Length - sent);
                bool last = sent + length == content.Length;
                await webSocket.SendAsync(new ArraySegment<byte>(content, sent, length), WebSocketMessageType.Text, last, CancellationToken.None);

                if (!last)
                {
                    await Task.Delay(interval);
                }
            }
        }

        public Task Close(int code, string reason)
        {
            return webSocket.CloseOutputAsync((WebSocketCloseStatus)code, reason, CancellationToken.None);
        }

        // Without a closing handshake, as when the network fails
        public void Drop() => tcp.Dispose();
    }
}
